import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { inflateRawSync } from 'node:zlib';
import config from '../src/config.js';
import { effectiveConfig } from '../src/core/runtime-config.js';
import { clearTenantCache } from '../src/core/tenant.js';
import { mockRequest } from './helpers.mjs';
import { responseProvider } from '../src/main.js';
import { IDP_ITEM, ekvVars, gate, samlLogin } from './samlflow.mjs';
import { store } from './setup/stubs/edgekv.mjs';

beforeEach(() => {
  store.clear();
  clearTenantCache();
  store.set('saml/shared/acme-idp', IDP_ITEM);
});

const vars = (extra = {}) => ekvVars('shared/acme-idp', extra);

test('no overrides: the base config is used as is', () => {
  const req = mockRequest({ host: 'app.test', vars: vars() });
  assert.equal(effectiveConfig(req, config), config);
});

test('auth path prefix override moves every endpoint and the defaults that derive from it', async () => {
  const v = vars({ PMUSER_AUTH_PATH_PREFIX: '/sso' });
  const { res, location, session } = await samlLogin({ vars: v, prefix: '/sso' });
  assert.equal(res.status, 302, res.body);
  assert.ok(session);
  // The ACS URL sent to the IdP follows the prefix.
  const authnRequest = inflateRawSync(Buffer.from(location.searchParams.get('SAMLRequest'), 'base64')).toString();
  assert.match(authnRequest, /AssertionConsumerServiceURL="https:\/\/app\.test\/sso\/saml\/acs"/);

  // /auth/* is no longer an auth path: it is an ordinary protected path.
  const old = await gate({ path: '/auth/saml/acs', method: 'POST', vars: v });
  assert.equal(old.response.status, 401);
  // /sso/* is an auth path: the gate leaves it to the responseProvider.
  const sso = await gate({ path: '/sso/login', vars: v });
  assert.equal(sso.response, null);
  assert.equal(sso.getVariable('PMUSER_BYPASS_EW_RP_EVENT'), 'false');
  // The login page link on a rejected sign-in uses the new prefix.
  const failed = await responseProvider(mockRequest({ method: 'POST', path: '/sso/saml/acs', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'SAMLResponse=x', vars: { ...v } }));
  assert.equal(failed.status, 403);
  assert.match(failed.body, /href="\/sso\/login"/);
});

test('cookie names override: state and session cookies use them', async () => {
  const v = vars({ PMUSER_AUTH_COOKIE_NAME: 'my_session', PMUSER_AUTH_STATE_COOKIE_NAME: 'my_state' });
  const { stateCookie, session } = await samlLogin({ vars: v });
  assert.match(stateCookie, /^my_state=/);
  assert.match(session, /^my_session=/);
  const authed = await gate({ headers: { Cookie: session }, vars: v });
  assert.equal(authed.response, null);
  assert.deepEqual(authed.getHeader('X-Auth-User'), ['alice@example.com']);
  // The old default names are not accepted.
  const renamed = await gate({ headers: { Cookie: session.replace('my_session', '__Host-auth_session') }, vars: v });
  assert.equal(renamed.response?.status, 302);
});

test('cookie Domain, Path and SameSite apply to set and clear', async () => {
  const v = vars({
    PMUSER_AUTH_COOKIE_NAME: 'sso_session',
    PMUSER_AUTH_STATE_COOKIE_NAME: 'sso_state',
    PMUSER_AUTH_COOKIE_DOMAIN: '.example.com',
    PMUSER_AUTH_COOKIE_PATH: '/',
    PMUSER_AUTH_COOKIE_SAMESITE: 'strict',
  });
  const { stateCookie, setCookies } = await samlLogin({ host: 'www.example.com', vars: v });
  assert.match(stateCookie, /Domain=example\.com;/);
  assert.match(stateCookie, /SameSite=None/); // the state cookie must survive the cross-site callback POST
  const session = setCookies.find((c) => c.startsWith('sso_session='));
  assert.match(session, /Path=\/; Domain=example\.com; Secure; HttpOnly; SameSite=Strict/);
  // The callback also expires the state cookie, with the same scope.
  assert.match(setCookies.find((c) => c.startsWith('sso_state=')), /Domain=example\.com;.*Max-Age=0/);

  const logout = await responseProvider(mockRequest({ path: '/auth/logout', host: 'www.example.com', vars: { ...v } }));
  assert.equal(logout.status, 302);
  assert.match(logout.headers['Set-Cookie'][0], /^sso_session=; Path=\/; Domain=example\.com; Secure; HttpOnly; SameSite=Strict; Max-Age=0$/);
});

test('base URL and post-logout URL overrides', async () => {
  const v = vars({ PMUSER_AUTH_BASE_URL: 'https://www.example.com', PMUSER_AUTH_AFTER_LOGOUT_URL: '/bye' });
  const g = await gate({ host: 'origin-alias.test', vars: v });
  const location = new URL(g.response.headers.Location[0]);
  const authnRequest = inflateRawSync(Buffer.from(location.searchParams.get('SAMLRequest'), 'base64')).toString();
  assert.match(authnRequest, /AssertionConsumerServiceURL="https:\/\/www\.example\.com\/auth\/saml\/acs"/);
  const logout = await responseProvider(mockRequest({ path: '/auth/logout', vars: { ...v } }));
  assert.equal(logout.headers.Location[0], '/bye');
});

test('invalid overrides fail closed with a 500', async () => {
  const bad = [
    ['PMUSER_AUTH_PATH_PREFIX', 'sso'],
    ['PMUSER_AUTH_PATH_PREFIX', '/sso/'],
    ['PMUSER_AUTH_COOKIE_NAME', 'bad name;'],
    ['PMUSER_AUTH_COOKIE_DOMAIN', 'other.com'], // not the host or a parent of it
    ['PMUSER_AUTH_COOKIE_DOMAIN', 'com'],
    ['PMUSER_AUTH_COOKIE_SAMESITE', 'sometimes'],
    ['PMUSER_AUTH_BASE_URL', 'http://app.test'],
    ['PMUSER_AUTH_AFTER_LOGOUT_URL', '//evil.test'],
    ['PMUSER_AUTH_UNAUTHENTICATED_MODE', 'maybe'],
    ['PMUSER_AUTH_CORS_PREFLIGHT', 'allow'],
    ['PMUSER_AUTH_STATUS_PATHS', 'api'],
  ];
  for (const [name, value] of bad) {
    const g = await gate({ host: 'app.test', vars: vars({ [name]: value }) });
    assert.equal(g.response?.status, 500, `${name}=${value}`);
  }
});

test('cookie combinations that browsers would reject or that clash are refused', async () => {
  const cases = [
    { PMUSER_AUTH_COOKIE_DOMAIN: 'app.test' }, // __Host- default name forbids a Domain
    { PMUSER_AUTH_COOKIE_PATH: '/app' }, // __Host- requires Path=/
    { PMUSER_AUTH_COOKIE_NAME: 'same', PMUSER_AUTH_STATE_COOKIE_NAME: 'same' },
  ];
  for (const extra of cases) {
    const g = await gate({ vars: vars(extra) });
    assert.equal(g.response?.status, 500, JSON.stringify(extra));
  }
  // Renaming away from __Host- makes the Domain legal.
  const ok = await gate({ vars: vars({ PMUSER_AUTH_COOKIE_DOMAIN: 'app.test', PMUSER_AUTH_COOKIE_NAME: 's', PMUSER_AUTH_STATE_COOKIE_NAME: 't' }) });
  assert.equal(ok.response?.status, 302);
});

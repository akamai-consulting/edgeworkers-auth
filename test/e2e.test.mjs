import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inflateRawSync } from 'node:zlib';
import { ACS, IDP, KEYS, SP, buildResponse, cookiePair, loginCookie, mockRequest, sign } from './helpers.mjs';
import config from '../src/config.js';
import { onClientRequest, responseProvider } from '../src/main.js';
import { parseXml } from '../src/protocols/saml/xml.js';

const SECRET = 'test-secret-0123456789abcdef0123456789';
const BYPASS = 'PMUSER_BYPASS_EW_RP_EVENT';
// Fresh variables per request, as Property Manager would provide them.
// Property Manager variables as the property would provide them. The cert is
// given as a single line, the way it would be pasted into Property Manager.
const oneLine = (pem) => pem.replace(/\s+/g, ' ').trim();
const varsFor = (overrides = {}) => ({
  PMUSER_SAML_SESSION_SECRET: SECRET,
  PMUSER_SAML_IDP_ENTITY_ID: IDP,
  PMUSER_SAML_IDP_SSO_URL: 'https://idp.test/sso',
  PMUSER_SAML_IDP_CERT: oneLine(KEYS.idp.cert),
  [BYPASS]: 'true',
  ...overrides,
});

config.headers.attributes = { groups: 'X-Auth-Groups' };

const form = (o) => Object.entries(o).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&');
const FORM_CT = { 'Content-Type': 'application/x-www-form-urlencoded' };

async function login(path = '/app/page', query = 'x=1') {
  const req = mockRequest({ path, query, vars: varsFor() });
  await onClientRequest(req);
  assert.equal(req.response.status, 302);
  const location = new URL(req.response.headers.Location[0]);
  assert.equal(req.response.headers['Set-Cookie'], undefined, 'the redirect itself carries no cookie');
  const stateCookie = await loginCookie(req);
  assert.match(stateCookie, /^__Host-auth_state=.*; Path=\/; Secure; HttpOnly; SameSite=None/);

  const authnXml = inflateRawSync(Buffer.from(location.searchParams.get('SAMLRequest'), 'base64')).toString();
  const { root } = parseXml(authnXml);
  return {
    location,
    root,
    requestId: root.getAttribute('ID'),
    relayState: location.searchParams.get('RelayState'),
    stateCookie: cookiePair(stateCookie),
  };
}

test('full SP-initiated login flow', async () => {
  const { location, root, requestId, relayState, stateCookie } = await login();
  assert.equal(`${location.origin}${location.pathname}`, 'https://idp.test/sso');
  assert.equal(root.localName, 'AuthnRequest');
  assert.equal(root.getAttribute('AssertionConsumerServiceURL'), ACS);
  assert.equal(root.elements('urn:oasis:names:tc:SAML:2.0:assertion', 'Issuer')[0].textContent, SP);

  // IdP posts the signed response back to the ACS.
  const samlResponse = Buffer.from(sign(buildResponse({ inResponseTo: requestId }))).toString('base64');
  const acsReq = mockRequest({
    method: 'POST',
    path: '/saml/acs',
    headers: { ...FORM_CT, Cookie: stateCookie },
    body: form({ SAMLResponse: samlResponse, RelayState: relayState }),
    vars: varsFor(),
  });
  const acsRes = await responseProvider(acsReq);
  assert.equal(acsRes.status, 302, acsRes.body);
  assert.equal(acsRes.headers.Location[0], '/app/page?x=1');
  const [sessionSetCookie, clearState] = acsRes.headers['Set-Cookie'];
  assert.match(sessionSetCookie, /^__Host-auth_session=[\w-]+\.[\w-]+; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=\d+$/);
  assert.match(clearState, /^__Host-auth_state=; .*Max-Age=0$/);

  // Authenticated request: forwarded with identity headers; spoofed values replaced.
  const appReq = mockRequest({
    path: '/app/page',
    headers: { Cookie: `other=1; ${cookiePair(sessionSetCookie)}`, 'X-Auth-User': 'mallory', 'X-Auth-Groups': 'root' },
    vars: varsFor(),
  });
  await onClientRequest(appReq);
  assert.equal(appReq.response, null);
  assert.deepEqual(appReq.getHeader('X-Auth-User'), ['alice@example.com']);
  assert.deepEqual(appReq.getHeader('X-Auth-Groups'), ['admins,staff%20%26%20co']);

  // Replaying the same SAMLResponse without the (now cleared) state cookie fails.
  const replay = await responseProvider(mockRequest({
    method: 'POST', path: '/saml/acs', headers: FORM_CT, body: form({ SAMLResponse: samlResponse, RelayState: relayState }), vars: varsFor(),
  }));
  assert.equal(replay.status, 403);
});

test('ACS rejects response bound to a different login state', async () => {
  const a = await login();
  const b = await login();
  const samlResponse = Buffer.from(sign(buildResponse({ inResponseTo: a.requestId }))).toString('base64');
  const res = await responseProvider(mockRequest({
    method: 'POST',
    path: '/saml/acs',
    headers: { ...FORM_CT, Cookie: b.stateCookie },
    body: form({ SAMLResponse: samlResponse, RelayState: b.relayState }),
    vars: varsFor(),
  }));
  assert.equal(res.status, 403);
});

test('forged / tampered session cookie triggers login', async () => {
  const req = mockRequest({ path: '/app', headers: { Cookie: '__Host-auth_session=eyJ0eXAiOiJzZXNzaW9uIn0.AAAA' }, vars: varsFor() });
  await onClientRequest(req);
  assert.equal(req.response.status, 302);
});

test('state token cannot be used as a session token', async () => {
  const { stateCookie } = await login();
  const req = mockRequest({ path: '/app', headers: { Cookie: stateCookie.replace('saml_state', 'saml_session') }, vars: varsFor() });
  await onClientRequest(req);
  assert.equal(req.response.status, 302);
});

test('unauthenticated non-GET gets 401', async () => {
  const req = mockRequest({ method: 'POST', path: '/app', vars: varsFor() });
  await onClientRequest(req);
  assert.equal(req.response.status, 401);
});

test('excluded paths pass through, with identity headers still stripped', async () => {
  const req = mockRequest({ path: '/public/logo.png', headers: { 'X-Auth-User': 'mallory' }, vars: varsFor() });
  await onClientRequest(req);
  assert.equal(req.response, null);
  assert.equal(req.getHeader('X-Auth-User'), null);
});

test('missing secret fails closed', async () => {
  const req = mockRequest({ path: '/app', vars: {} });
  await onClientRequest(req);
  assert.equal(req.response.status, 500);
});

test('/saml/login sanitises returnTo (no open redirect)', async () => {
  for (const [returnTo, expected] of [['/ok?a=b', '/ok?a=b'], ['//evil.test', '/'], ['https://evil.test', '/'], ['/\\evil.test', '/']]) {
    const res = await responseProvider(mockRequest({ path: '/saml/login', query: `returnTo=${encodeURIComponent(returnTo)}`, vars: varsFor() }));
    assert.equal(res.status, 302);
    const payload = JSON.parse(Buffer.from(cookiePair(res.headers['Set-Cookie'][0]).split('=')[1].split('.')[0], 'base64url'));
    assert.equal(payload.rt, expected);
  }
});

test('/saml/metadata and /saml/logout', async () => {
  const md = await responseProvider(mockRequest({ path: '/saml/metadata', vars: varsFor() }));
  assert.equal(md.status, 200);
  const { root } = parseXml(md.body);
  assert.equal(root.getAttribute('entityID'), SP);
  assert.match(md.body, new RegExp(`Location="${ACS}"`));

  const out = await responseProvider(mockRequest({ path: '/saml/logout', vars: varsFor() }));
  assert.equal(out.status, 302);
  assert.match(out.headers['Set-Cookie'][0], /^__Host-auth_session=; .*Max-Age=0$/);
});

test('ACS rejects GET and wrong content type', async () => {
  assert.equal((await responseProvider(mockRequest({ path: '/saml/acs', vars: varsFor() }))).status, 405);
  const res = await responseProvider(mockRequest({ method: 'POST', path: '/saml/acs', headers: { 'Content-Type': 'text/plain' }, body: 'x', vars: varsFor() }));
  assert.equal(res.status, 403);
});

test('onClientRequest bypasses responseProvider for application traffic', async () => {
  for (const path of ['/app', '/public/logo.png', '/samlish']) {
    const v = { ...varsFor(), [BYPASS]: 'false' };
    await onClientRequest(mockRequest({ path, vars: v }));
    assert.equal(v[BYPASS], 'true', path);
  }
});

test('onClientRequest enables responseProvider for SAML endpoints', async () => {
  const v = varsFor(); // property initial value "true"
  const req = mockRequest({ method: 'POST', path: '/saml/acs', headers: { 'X-Auth-User': 'mallory' }, vars: v });
  await onClientRequest(req);
  assert.equal(req.response, null);
  assert.equal(v[BYPASS], 'false');
  assert.equal(req.getHeader('X-Auth-User'), null);
});

test('responseProvider refuses non-SAML paths if bypass is misconfigured', async () => {
  const res = await responseProvider(mockRequest({ path: '/app', vars: varsFor() }));
  assert.equal(res.status, 500);
});

test('IdP settings come from PMUSER variables', async () => {
  // Rollover: an untrusted cert plus the real one, comma-separated, bare base64.
  const bare = (pem) => pem.replace(/-----[^-]+-----|\s/g, '');
  const { requestId, relayState, stateCookie } = await login();
  const post = (vars) => responseProvider(mockRequest({
    method: 'POST',
    path: '/saml/acs',
    headers: { ...FORM_CT, Cookie: stateCookie },
    body: form({ SAMLResponse: Buffer.from(sign(buildResponse({ inResponseTo: requestId }))).toString('base64'), RelayState: relayState }),
    vars,
  }));

  const ok = await post(varsFor({ PMUSER_SAML_IDP_CERT: `${bare(KEYS.attacker.cert)}, ${bare(KEYS.idp.cert)}` }));
  assert.equal(ok.status, 302);

  assert.equal((await post(varsFor({ PMUSER_SAML_IDP_CERT: bare(KEYS.attacker.cert) }))).status, 403);
  assert.equal((await post(varsFor({ PMUSER_SAML_IDP_ENTITY_ID: 'https://other-idp.test' }))).status, 403);
  assert.equal((await post(varsFor({ PMUSER_SAML_IDP_CERT: 'not-a-cert' }))).status, 500);
  assert.equal((await post(varsFor({ PMUSER_SAML_IDP_CERT: '' }))).status, 500);

  // The redirect goes to whatever SSO URL the variable holds.
  const req = mockRequest({ path: '/app', vars: varsFor({ PMUSER_SAML_IDP_SSO_URL: 'https://idp2.test/sso?x=1' }) });
  await onClientRequest(req);
  assert.match(req.response.headers.Location[0], /^https:\/\/idp2\.test\/sso\?x=1&SAMLRequest=/);
});

test('missing or invalid IdP variables fail closed', async () => {
  for (const overrides of [{ PMUSER_SAML_IDP_ENTITY_ID: undefined }, { PMUSER_SAML_IDP_SSO_URL: 'http://idp.test/sso' }]) {
    const req = mockRequest({ path: '/app', vars: varsFor(overrides) });
    await onClientRequest(req);
    assert.equal(req.response.status, 500);
  }
});

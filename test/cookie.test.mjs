import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { IDP, KEYS, cookiePair, loginCookie, mockRequest } from './helpers.mjs';
import { onClientRequest, onClientResponse, responseProvider } from '../src/main.js';
import { clearTenantCache } from '../src/core/tenant.js';
import { logs } from './setup/stubs/log.mjs';

// The login-state cookie is set in onClientResponse: a Set-Cookie on a response built in
// onClientRequest can be dropped by the edge's cookie policy, and the fix must not depend
// on relaxing that policy (cookie.pass-set-cookie-policy = ALWAYS).

const HOST = 'a.test';
const PENDING = 'PMUSER_AUTH_PENDING_STATE';
const bare = (pem) => pem.replace(/-----[^-]+-----|\s/g, '');
const TENANT = { protocol: 'saml', entityId: IDP, ssoUrl: 'https://idp.test/sso', certificates: [bare(KEYS.idp.cert)] };
const vars = () => ({
  PMUSER_AUTH_SESSION_SECRET: 'test-secret-0123456789abcdef0123456789',
  PMUSER_BYPASS_EW_RP_EVENT: 'true',
  PMUSER_AUTH_IDP_JSON: JSON.stringify(TENANT),
});

beforeEach(() => clearTenantCache());

async function startLoginRequest(path = '/app', query = '') {
  const req = mockRequest({ path, query, host: HOST, vars: vars() });
  await onClientRequest(req);
  return req;
}

const respond = (req) => {
  const headers = {};
  onClientResponse(req, { addHeader: (n, v) => (headers[n] ??= []).push(v) });
  return headers;
};

test('the login redirect carries no cookie; onClientResponse adds the state cookie', async () => {
  const req = await startLoginRequest();
  assert.equal(req.response.status, 302);
  assert.equal(req.response.headers['Set-Cookie'], undefined);
  assert.match(req.getVariable(PENDING), /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);

  const headers = respond(req);
  assert.equal(headers['Set-Cookie'].length, 1);
  assert.match(headers['Set-Cookie'][0], /^__Host-auth_state=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+; Path=\/; Secure; HttpOnly; SameSite=None; Max-Age=600$/);
});

test('onClientResponse does nothing when no login was started', () => {
  const req = mockRequest({ path: '/public/x', host: HOST, vars: vars() });
  assert.deepEqual(respond(req), {});
  req.setVariable(PENDING, '   ');
  assert.deepEqual(respond(req), {});
});

test('onClientResponse ignores a malformed pending value instead of emitting a header', () => {
  for (const bad of ['x', 'a.b\r\nSet-Cookie: evil=1', 'a b.c', 'a.b; Domain=evil.test']) {
    const req = mockRequest({ path: '/app', host: HOST, vars: { ...vars(), [PENDING]: bad } });
    assert.deepEqual(respond(req), {}, JSON.stringify(bad));
    assert.match(logs.at(-1), /malformed pending state token/);
  }
});

test('an oversized return path falls back to "/" so the token fits in a property variable', async () => {
  const short = await startLoginRequest('/app', 'x=1');
  assert.ok(short.getVariable(PENDING).length < 900);

  const long = await startLoginRequest('/app', `q=${'a'.repeat(3000)}`);
  assert.ok(long.getVariable(PENDING).length <= 900, `${long.getVariable(PENDING).length} chars`);
  assert.equal(long.response.status, 302);
});

test('the cookie set by onClientResponse completes the login', async () => {
  const req = await startLoginRequest('/app', 'x=1');
  const cookie = cookiePair(await loginCookie(req));
  assert.match(cookie, /^__Host-auth_state=/);
  // A callback with no cookie is rejected; with the cookie the state is found (the
  // SAMLResponse itself is bogus, so it fails later, for a different reason).
  const callback = (c) => responseProvider(mockRequest({
    method: 'POST', path: '/auth/saml/acs', host: HOST,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...(c ? { Cookie: c } : {}) },
    body: 'SAMLResponse=bogus', vars: vars(),
  }));
  assert.equal((await callback(null)).status, 403);
  assert.match(logs.at(-1), /no pending login state/);
  assert.equal((await callback(cookie)).status, 403);
  assert.doesNotMatch(logs.at(-1), /no pending login state/);
});

test('/auth/login (responseProvider) still sets the state cookie on its own response', async () => {
  const res = await responseProvider(mockRequest({ path: '/auth/login', query: 'returnTo=/x', host: HOST, vars: vars() }));
  assert.equal(res.status, 302);
  assert.match(res.headers['Set-Cookie'][0], /^__Host-auth_state=.*SameSite=None/);
});

test('if the pending variable cannot be set, the cookie is set on the redirect and the cause is logged', async () => {
  const req = mockRequest({ path: '/app', host: HOST, vars: vars() });
  const original = req.setVariable;
  req.setVariable = (n, v) => {
    if (n === PENDING) throw new Error('variable not defined');
    original(n, v);
  };
  await onClientRequest(req);
  assert.equal(req.response.status, 302);
  assert.match(req.response.headers['Set-Cookie'][0], /^__Host-auth_state=/);
  assert.ok(logs.some((l) => /cannot set PMUSER_AUTH_PENDING_STATE \(variable not defined\)/.test(l)));
  assert.deepEqual(respond(req), {}); // nothing pending, so no duplicate cookie
});

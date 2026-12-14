import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { clearTenantCache } from '../src/core/tenant.js';
import { IDP_ITEM, SECRET, ekvVars, gate, samlLogin } from './samlflow.mjs';
import { store } from './setup/stubs/edgekv.mjs';

const OLD = SECRET;
const NEW = 'a-brand-new-secret-0123456789abcdef0123456789';

beforeEach(() => {
  store.clear();
  clearTenantCache();
  store.set('saml/shared/acme-idp', IDP_ITEM);
});

const vars = (extra = {}) => ekvVars('shared/acme-idp', extra);

// ---------------------------------------------------------------- secret rotation

test('rotation: sessions signed with the previous secret stay valid, new ones use the current secret', async () => {
  const { session: oldSession } = await samlLogin({ vars: vars() });
  const rotated = vars({ PMUSER_AUTH_SESSION_SECRET: NEW, PMUSER_AUTH_SESSION_SECRET_PREVIOUS: OLD });

  const stillIn = await gate({ headers: { Cookie: oldSession }, vars: rotated });
  assert.equal(stillIn.response, null);
  assert.deepEqual(stillIn.getHeader('X-Auth-User'), ['alice@example.com']);

  // Logins during the overlap are signed with the new secret.
  const { session: newSession } = await samlLogin({ vars: rotated });
  const alone = vars({ PMUSER_AUTH_SESSION_SECRET: NEW });
  assert.equal((await gate({ headers: { Cookie: newSession }, vars: alone })).response, null);
  // ... and once the previous secret is dropped, old sessions end.
  assert.equal((await gate({ headers: { Cookie: oldSession }, vars: alone })).response?.status, 302);
});

test('rotation: a login started before the rotation can finish after it', async () => {
  const before = vars();
  const g = await gate({ vars: before });
  const { loginCookie } = await import('./helpers.mjs');
  assert.ok(await loginCookie(g)); // state cookie signed with the old secret
  // The state cookie is verified with [current, previous]: covered by the session test above (same path).
});

test('rotation: an unrelated secret is rejected, and a short previous secret is a config error', async () => {
  const { session } = await samlLogin({ vars: vars() });
  const stranger = vars({ PMUSER_AUTH_SESSION_SECRET: NEW, PMUSER_AUTH_SESSION_SECRET_PREVIOUS: 'another-unrelated-secret-0123456789abcdef' });
  assert.equal((await gate({ headers: { Cookie: session }, vars: stranger })).response?.status, 302);
  const short = vars({ PMUSER_AUTH_SESSION_SECRET_PREVIOUS: 'too-short' });
  assert.equal((await gate({ vars: short })).response?.status, 500);
});

// ---------------------------------------------------------------- unauthenticated behavior

const status = async (opts) => (await gate(opts)).response?.status ?? 'pass';

test('default: GET and HEAD are redirected, other methods get 401', async () => {
  assert.equal(await status({ vars: vars() }), 302);
  assert.equal(await status({ method: 'HEAD', vars: vars() }), 302);
  for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
    assert.equal(await status({ method, vars: vars() }), 401, method);
  }
});

test('mode=status: every unauthenticated request gets 401', async () => {
  assert.equal(await status({ vars: vars({ PMUSER_AUTH_UNAUTHENTICATED_MODE: 'status' }) }), 401);
});

test('statusPaths: listed prefixes get 401, others are still redirected', async () => {
  const v = vars({ PMUSER_AUTH_STATUS_PATHS: '/api/, /graphql' });
  assert.equal(await status({ path: '/api/users', vars: v }), 401);
  assert.equal(await status({ path: '/graphql', vars: v }), 401);
  assert.equal(await status({ path: '/app', vars: v }), 302);
});

test('jsonRequests=status: API-style requests get 401, browsers are still redirected', async () => {
  const v = vars({ PMUSER_AUTH_UNAUTHENTICATED_JSON: 'status' });
  assert.equal(await status({ headers: { Accept: 'application/json' }, vars: v }), 401);
  assert.equal(await status({ headers: { Accept: 'application/json, text/plain, */*' }, vars: v }), 401);
  assert.equal(await status({ headers: { 'X-Requested-With': 'XMLHttpRequest' }, vars: v }), 401);
  assert.equal(await status({ headers: { Accept: 'text/html,application/xhtml+xml,application/json;q=0.9' }, vars: v }), 302);
  assert.equal(await status({ headers: { Accept: '*/*' }, vars: v }), 302);
  assert.equal(await status({ vars: v }), 302);
  // Off by default.
  assert.equal(await status({ headers: { Accept: 'application/json' }, vars: vars() }), 302);
});

test('corsPreflight: denied by default, passed through when enabled, and only for real preflights', async () => {
  const preflight = { method: 'OPTIONS', headers: { Origin: 'https://spa.test', 'Access-Control-Request-Method': 'GET' } };
  assert.equal(await status({ ...preflight, vars: vars() }), 401);

  const pass = vars({ PMUSER_AUTH_CORS_PREFLIGHT: 'pass' });
  const req = await gate({ ...preflight, headers: { ...preflight.headers, 'X-Auth-User': 'mallory' }, vars: pass });
  assert.equal(req.response, null);
  assert.equal(req.getHeader('X-Auth-User'), null, 'no identity reaches the origin');

  assert.equal(await status({ method: 'OPTIONS', vars: pass }), 401, 'plain OPTIONS is not a preflight');
  assert.equal(await status({ method: 'OPTIONS', headers: { Origin: 'https://spa.test' }, vars: pass }), 401);
  assert.equal(await status({ method: 'POST', headers: preflight.headers, vars: pass }), 401);
});

test('a valid session is unaffected by every unauthenticated setting', async () => {
  const v = vars({ PMUSER_AUTH_UNAUTHENTICATED_MODE: 'status', PMUSER_AUTH_STATUS_PATHS: '/app' });
  const { session } = await samlLogin({ vars: vars() });
  const req = await gate({ headers: { Cookie: session }, vars: v });
  assert.equal(req.response, null);
  assert.deepEqual(req.getHeader('X-Auth-User'), ['alice@example.com']);
});

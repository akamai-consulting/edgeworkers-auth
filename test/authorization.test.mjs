import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { clearTenantCache } from '../src/core/tenant.js';
import { IDP_ITEM, ekvVars, gate, samlLogin } from './samlflow.mjs';
import { store } from './setup/stubs/edgekv.mjs';

beforeEach(() => {
  store.clear();
  clearTenantCache();
});

const tenant = (authorization) => {
  store.set('saml/shared/a', { ...IDP_ITEM, authorization });
  clearTenantCache();
  return ekvVars('shared/a');
};
const attempt = (vars, opts = {}) => samlLogin({ vars, ...opts });

test('no authorization block: any authenticated user is accepted', async () => {
  const { res, session } = await attempt(tenant(undefined));
  assert.equal(res.status, 302);
  assert.ok(session);
});

test('allowedEmailDomains: attribute, NameID fallback, case-insensitive, exact domain', async () => {
  const vars = tenant({ allowedEmailDomains: ['Example.com', 'corp.test'] });
  assert.equal((await attempt(vars, { attributes: { email: ['a@example.com'] } })).res.status, 302);
  assert.equal((await attempt(vars, { attributes: { email: ['a@CORP.test'] } })).res.status, 302);
  assert.equal((await attempt(vars, { nameId: 'a@example.com', attributes: { other: ['x'] } })).res.status, 302, 'falls back to an email NameID');
  for (const email of ['a@evil.test', 'a@sub.example.com', 'a@example.com.evil.test', 'noatsign', '@example.com']) {
    const r = await attempt(vars, { attributes: { email: [email] } });
    assert.equal(r.res.status, 403, email);
    assert.equal(r.session, null);
    assert.equal(r.setCookies.some((c) => c.startsWith('__Host-auth_session=') && !/Max-Age=0/.test(c)), false, 'no session cookie is issued');
  }
});

test('emailClaim selects another attribute', async () => {
  const vars = tenant({ allowedEmailDomains: ['example.com'], emailClaim: 'mail' });
  assert.equal((await attempt(vars, { nameId: 'x', attributes: { mail: ['a@example.com'] } })).res.status, 302);
  assert.equal((await attempt(vars, { nameId: 'x', attributes: { email: ['a@example.com'] } })).res.status, 403);
});

test('requireClaims: at least one wanted value per claim, all claims required', async () => {
  const vars = tenant({ requireClaims: { groups: ['admins', 'ops'], dept: ['eng'] } });
  assert.equal((await attempt(vars, { attributes: { groups: ['staff', 'ops'], dept: ['eng'] } })).res.status, 302);
  assert.equal((await attempt(vars, { attributes: { groups: ['staff'], dept: ['eng'] } })).res.status, 403);
  assert.equal((await attempt(vars, { attributes: { groups: ['admins'] } })).res.status, 403);
  assert.equal((await attempt(vars, { attributes: { groups: ['Admins'], dept: ['eng'] } })).res.status, 403, 'values are case-sensitive');
});

test('rejections are logged without the user\'s values', async () => {
  const { logger } = await import('./setup/stubs/log.mjs');
  const lines = [];
  const orig = logger.log;
  logger.log = (m) => lines.push(m);
  try {
    await attempt(tenant({ allowedEmailDomains: ['example.com'] }), { attributes: { email: ['secret.person@evil.test'] } });
  } finally {
    logger.log = orig;
  }
  const rejected = lines.find((l) => l.includes('auth rejected'));
  assert.ok(rejected?.includes('email domain is not allowed'), String(rejected));
  assert.ok(!lines.join('\n').includes('secret.person'));
});

test('invalid authorization settings fail closed', async () => {
  const bad = [
    'x',
    { allowedEmailDomains: [] },
    { allowedEmailDomains: ['not a domain'] },
    { allowedEmailDomains: 'example.com' },
    { requireClaims: {} },
    { requireClaims: { groups: 'admins' } },
    { requireClaims: { groups: [] } },
    { requireEmailVerified: true }, // OIDC only
    { emailClaim: '' },
    { unknownRule: true },
  ];
  for (const authorization of bad) {
    const g = await gate({ vars: tenant(authorization) });
    assert.equal(g.response?.status, 500, JSON.stringify(authorization));
  }
});

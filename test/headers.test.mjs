import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { clearTenantCache } from '../src/core/tenant.js';
import { IDP_ITEM, ekvVars, gate, samlLogin } from './samlflow.mjs';
import { store } from './setup/stubs/edgekv.mjs';

const ATTRS = { email: ['alice@example.com'], groups: ['admins', 'staff'], dept: ['eng'] };

beforeEach(() => {
  store.clear();
  clearTenantCache();
});

const login = async (item, extra = {}) => {
  const vars = ekvVars(`shared/${item}`, extra);
  const { session, res } = await samlLogin({ vars, attributes: ATTRS });
  return { vars, session, res };
};

test('each tenant maps its own attributes and user header', async () => {
  store.set('saml/shared/a', { ...IDP_ITEM, headers: { user: 'X-Auth-Id', attributes: { email: 'X-Auth-Mail', groups: 'X-Auth-Roles' } } });
  store.set('saml/shared/b', { ...IDP_ITEM, headers: { attributes: { dept: 'X-Auth-Dept' } } });

  const a = await login('a');
  const seenA = await gate({ headers: { Cookie: a.session }, vars: a.vars });
  assert.equal(seenA.response, null);
  assert.deepEqual(seenA.getHeader('X-Auth-Id'), ['alice@example.com']);
  assert.deepEqual(seenA.getHeader('X-Auth-Mail'), ['alice@example.com']);
  assert.deepEqual(seenA.getHeader('X-Auth-Roles'), ['admins,staff']);
  assert.equal(seenA.getHeader('X-Auth-User'), null, 'the default user header is replaced, not added');
  assert.equal(seenA.getHeader('X-Auth-Dept'), null);

  const b = await login('b');
  const seenB = await gate({ headers: { Cookie: b.session }, vars: b.vars });
  assert.deepEqual(seenB.getHeader('X-Auth-User'), ['alice@example.com']); // global default user header
  assert.deepEqual(seenB.getHeader('X-Auth-Dept'), ['eng']);
  assert.equal(seenB.getHeader('X-Auth-Mail'), null);
});

test('authenticated requests need no tenant lookup (headers live in the session)', async () => {
  store.set('saml/shared/a', { ...IDP_ITEM, headers: { attributes: { email: 'X-Auth-Mail' } } });
  const a = await login('a');
  store.clear(); // EdgeKV item gone, and no tenant cache left
  clearTenantCache();
  const seen = await gate({ headers: { Cookie: a.session }, vars: a.vars });
  assert.equal(seen.response, null);
  assert.deepEqual(seen.getHeader('X-Auth-Mail'), ['alice@example.com']);
});

test('user header can be disabled for a tenant', async () => {
  store.set('saml/shared/a', { ...IDP_ITEM, headers: { user: '', attributes: { email: 'X-Auth-Mail' } } });
  const a = await login('a');
  const seen = await gate({ headers: { Cookie: a.session }, vars: a.vars });
  assert.equal(seen.getHeader('X-Auth-User'), null);
  assert.deepEqual(seen.getHeader('X-Auth-Mail'), ['alice@example.com']);
});

test('every header with a strip prefix is removed, on protected and unprotected paths', async () => {
  store.set('saml/shared/a', IDP_ITEM);
  const a = await login('a');
  const spoof = { 'X-Auth-Anything': 'x', 'x-auth-groups': 'admin', 'X-Authority': 'keep', 'X-Other': 'keep' };

  const protectedReq = await gate({ headers: { Cookie: a.session, ...spoof }, vars: a.vars });
  assert.equal(protectedReq.getHeader('X-Auth-Anything'), null);
  assert.equal(protectedReq.getHeader('X-Auth-Groups'), null);
  assert.deepEqual(protectedReq.getHeader('X-Other'), ['keep']);
  assert.deepEqual(protectedReq.getHeader('X-Authority'), ['keep'], 'only the prefix X-Auth- is stripped, not X-Authority');

  const publicReq = await gate({ path: '/public/logo.png', headers: spoof, vars: a.vars });
  assert.equal(publicReq.response, null);
  assert.equal(publicReq.getHeader('X-Auth-Anything'), null);
  assert.equal(publicReq.getHeader('X-Auth-Groups'), null);
});

test('tenant header names must start with a strip prefix and be valid', async () => {
  const bad = [
    { user: 'X-User' }, // outside the stripped prefix: a client could spoof it
    { attributes: { email: 'Authorization' } },
    { attributes: { email: 'X-Auth-Bad Name' } },
    { attributes: ['X-Auth-Mail'] },
    { unknown: true },
    'nope',
  ];
  for (const headers of bad) {
    store.set('saml/shared/a', { ...IDP_ITEM, headers });
    clearTenantCache();
    const g = await gate({ vars: ekvVars('shared/a') });
    assert.equal(g.response?.status, 500, JSON.stringify(headers));
  }
});

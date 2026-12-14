import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import { ALG, IDP, KEYS, buildResponse, cookiePair, loginCookie, mockRequest, sign } from './helpers.mjs';
import { onClientRequest, responseProvider } from '../src/main.js';
import { clearTenantCache } from '../src/core/tenant.js';
import { clearReplayCache } from '../src/core/replay.js';
import { parseXml } from '../src/protocols/saml/xml.js';
import { store, calls, failingNamespaces } from './setup/stubs/edgekv.mjs';
import { logs } from './setup/stubs/log.mjs';

const SECRET = 'test-secret-0123456789abcdef0123456789';
const HOST = 'a.test';
const bare = (pem) => pem.replace(/-----[^-]+-----|\s/g, '');
const SAML_TENANT = { protocol: 'saml', entityId: IDP, ssoUrl: 'https://idp.test/sso', certificates: [bare(KEYS.idp.cert)] };
const FORM = { 'Content-Type': 'application/x-www-form-urlencoded' };

const vars = (ref, extra = {}) => ({
  PMUSER_AUTH_SESSION_SECRET: SECRET,
  PMUSER_BYPASS_EW_RP_EVENT: 'true',
  PMUSER_AUTH_IDP_EKV: ref,
  ...extra,
});
const REPLAY = { PMUSER_AUTH_REPLAY_EKV_NAMESPACE: 'auth-replay' };

beforeEach(() => {
  store.clear();
  calls.length = 0;
  failingNamespaces.clear();
  clearTenantCache();
  clearReplayCache();
  store.set('saml/t/default', SAML_TENANT);
});

// ---------------------------------------------------------------- SAML helpers

async function samlStart(v) {
  const req = mockRequest({ path: '/app', host: HOST, vars: { ...v } });
  await onClientRequest(req);
  assert.equal(req.response.status, 302, req.response.body);
  const location = new URL(req.response.headers.Location[0]);
  const { root } = parseXml(inflateRawSync(Buffer.from(location.searchParams.get('SAMLRequest'), 'base64')).toString());
  return {
    requestId: root.getAttribute('ID'),
    relayState: location.searchParams.get('RelayState'),
    stateCookie: cookiePair(await loginCookie(req)),
  };
}

const samlXml = (inResponseTo, signOpts = {}, extra = {}) => sign(buildResponse({
  inResponseTo,
  audience: `https://${HOST}/auth/saml/metadata`,
  recipient: `https://${HOST}/auth/saml/acs`,
  destination: `https://${HOST}/auth/saml/acs`,
  ...extra,
}), signOpts);

function acs(v, xml, relayState, cookie) {
  const fields = { SAMLResponse: Buffer.from(xml).toString('base64') };
  if (relayState) fields.RelayState = relayState;
  return responseProvider(mockRequest({
    method: 'POST',
    path: '/auth/saml/acs',
    host: HOST,
    headers: { ...FORM, ...(cookie ? { Cookie: cookie } : {}) },
    body: new URLSearchParams(fields).toString(),
    vars: { ...v },
  }));
}

/** Solicited login, then the attacker replays the exact same POST (response + state cookie). */
async function loginAndReplay(v) {
  const s = await samlStart(v);
  const xml = samlXml(s.requestId);
  const first = await acs(v, xml, s.relayState, s.stateCookie);
  const replay = () => acs(v, xml, s.relayState, s.stateCookie);
  return { first, replay };
}

// ---------------------------------------------------------------- replay cache

test('replay cache is optional: without the variables, no EdgeKV calls are made', async () => {
  const v = vars('t/default');
  const { first, replay } = await loginAndReplay(v);
  assert.equal(first.status, 302);
  assert.equal((await replay()).status, 302); // pre-existing behaviour (state-cookie binding only)
  assert.ok(calls.every((c) => !c.key.startsWith('auth-replay/')));
});

test('replay cache rejects a replayed SAML assertion (local cache, then EdgeKV)', async () => {
  const v = vars('t/default', REPLAY);
  const { first, replay } = await loginAndReplay(v);
  assert.equal(first.status, 302, first.body);
  const entries = [...store.keys()].filter((k) => k.startsWith('auth-replay/replay/'));
  assert.equal(entries.length, 1);
  assert.ok(store.get(entries[0]).exp * 1000 > Date.now());

  assert.equal((await replay()).status, 403);
  assert.match(logs.at(-1), /replay detected/);

  clearReplayCache(); // simulate another edge server: only EdgeKV knows
  assert.equal((await replay()).status, 403);
  assert.match(logs.at(-1), /replay detected/);
});

test('replay cache group comes from its own variable', async () => {
  const v = vars('t/default', { ...REPLAY, PMUSER_AUTH_REPLAY_EKV_GROUP: 'tenant-a' });
  const { first } = await loginAndReplay(v);
  assert.equal(first.status, 302);
  assert.ok([...store.keys()].some((k) => k.startsWith('auth-replay/tenant-a/')));
});

test('expired replay entries are treated as absent', async () => {
  const v = vars('t/default', REPLAY);
  const { first, replay } = await loginAndReplay(v);
  assert.equal(first.status, 302);
  for (const k of store.keys()) if (k.startsWith('auth-replay/')) store.set(k, { exp: 1 });
  clearReplayCache();
  assert.equal((await replay()).status, 302);
});

test('replay cache failure policy: closed (default) -> 503, open -> proceed', async () => {
  failingNamespaces.add('auth-replay');
  let { first } = await loginAndReplay(vars('t/default', REPLAY));
  assert.equal(first.status, 503);

  store.set('saml/t/open', { ...SAML_TENANT, security: { replayCacheFailure: 'open' } });
  ({ first } = await loginAndReplay(vars('t/open', REPLAY)));
  assert.equal(first.status, 302);
  assert.ok(logs.some((l) => /failing open/.test(l)));
});

test('replayCache "required" without configuration fails closed', async () => {
  store.set('saml/t/req', { ...SAML_TENANT, security: { replayCache: 'required' } });
  const { first } = await loginAndReplay(vars('t/req'));
  assert.equal(first.status, 500);
  assert.match(logs.at(-1), /replay cache required/);
});

test('unsolicited SAML requires the replay cache unless explicitly turned off', async () => {
  const xml = samlXml(null);
  store.set('saml/t/idp-init', { ...SAML_TENANT, security: { allowUnsolicited: true } });
  assert.equal((await acs(vars('t/idp-init'), xml)).status, 500);

  const withCache = vars('t/idp-init', REPLAY);
  assert.equal((await acs(withCache, xml)).status, 302);
  assert.equal((await acs(withCache, xml)).status, 403);

  store.set('saml/t/idp-init-off', { ...SAML_TENANT, security: { allowUnsolicited: true, replayCache: 'off' } });
  assert.equal((await acs(vars('t/idp-init-off'), xml)).status, 302);

  // Default tenant still refuses unsolicited responses outright.
  assert.equal((await acs(vars('t/default', REPLAY), xml)).status, 403);
});

// ---------------------------------------------------------------- per-tenant settings

test('security settings are per tenant', async () => {
  store.set('saml/t/legacy', { ...SAML_TENANT, security: { allowSha1: true, requireSignedAssertion: false } });
  const sha1ResponseOnly = { target: 'Response', signatureAlgorithm: ALG.rsaSha1, digestAlgorithm: ALG.sha1 };

  let s = await samlStart(vars('t/default'));
  assert.equal((await acs(vars('t/default'), samlXml(s.requestId, sha1ResponseOnly), s.relayState, s.stateCookie)).status, 403);

  s = await samlStart(vars('t/legacy'));
  assert.equal((await acs(vars('t/legacy'), samlXml(s.requestId, sha1ResponseOnly), s.relayState, s.stateCookie)).status, 302);
});

test('sessionTtlSeconds and forceAuthn are per tenant', async () => {
  store.set('saml/t/short', { ...SAML_TENANT, security: { sessionTtlSeconds: 600, forceAuthn: true } });
  const v = vars('t/short');
  const req = mockRequest({ path: '/app', host: HOST, vars: { ...v } });
  await onClientRequest(req);
  const authn = inflateRawSync(Buffer.from(new URL(req.response.headers.Location[0]).searchParams.get('SAMLRequest'), 'base64')).toString();
  assert.match(authn, /ForceAuthn="true"/);

  const s = await samlStart(v);
  const res = await acs(v, samlXml(s.requestId), s.relayState, s.stateCookie);
  assert.match(res.headers['Set-Cookie'][0], /Max-Age=600$/);
});

test('invalid or unknown security settings fail closed', async () => {
  const bad = [
    { security: { allowSha1: 'yes' } },
    { security: { sessionTtlSeconds: 10 } },
    { security: { replayCache: 'sometimes' } },
    { security: { maxAge: 60 } }, // OIDC-only
    { security: { requireSignedAsertion: false } }, // typo
    { security: [] },
    { certificate: 'typo-at-top-level' },
  ];
  for (const extra of bad) {
    clearTenantCache();
    store.set('saml/t/bad', { ...SAML_TENANT, ...extra });
    const req = mockRequest({ path: '/app', host: HOST, vars: vars('t/bad') });
    await onClientRequest(req);
    assert.equal(req.response.status, 500, JSON.stringify(extra));
  }
});

// ---------------------------------------------------------------- OIDC max_age / acr_values / form_post replay

const { privateKey: OIDC_KEY, publicKey: OIDC_PUB } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const ISSUER = 'https://op.test';
const OIDC_TENANT = {
  protocol: 'oidc',
  issuer: ISSUER,
  clientId: 'cid',
  flow: 'form_post',
  authorizationEndpoint: `${ISSUER}/authorize`,
  jwks: { keys: [{ ...OIDC_PUB.export({ format: 'jwk' }), kid: 'k1' }] },
};

function idToken(claims) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = `${b64({ alg: 'RS256', kid: 'k1' })}.${b64(claims)}`;
  return `${input}.${nodeSign('sha256', Buffer.from(input), OIDC_KEY).toString('base64url')}`;
}

async function oidcStart(v) {
  const req = mockRequest({ path: '/app', host: HOST, vars: { ...v } });
  await onClientRequest(req);
  assert.equal(req.response.status, 302, req.response.body);
  const p = new URL(req.response.headers.Location[0]).searchParams;
  return { params: p, state: p.get('state'), nonce: p.get('nonce'), stateCookie: cookiePair(await loginCookie(req)) };
}

function oidcCallback(v, token, state, cookie) {
  return responseProvider(mockRequest({
    method: 'POST',
    path: '/auth/oidc/callback',
    host: HOST,
    headers: { ...FORM, Cookie: cookie },
    body: new URLSearchParams({ id_token: token, state }).toString(),
    vars: { ...v },
  }));
}

const now = () => Math.floor(Date.now() / 1000);
const baseClaims = (nonce, extra = {}) => ({ iss: ISSUER, aud: 'cid', sub: 'u1', iat: now(), exp: now() + 300, nonce, ...extra });

test('OIDC max_age is requested and auth_time enforced', async () => {
  store.set('saml/t/oidc', { ...OIDC_TENANT, security: { maxAge: 300 } });
  const v = vars('t/oidc');
  const cases = [
    [(n) => baseClaims(n, { auth_time: now() - 10 }), 302],
    [(n) => baseClaims(n), 403, /no auth_time/],
    [(n) => baseClaims(n, { auth_time: now() - 3600 }), 403, /older than max_age/],
  ];
  for (const [claims, status, reason] of cases) {
    const s = await oidcStart(v);
    assert.equal(s.params.get('max_age'), '300');
    const res = await oidcCallback(v, idToken(claims(s.nonce)), s.state, s.stateCookie);
    assert.equal(res.status, status);
    if (reason) assert.match(logs.at(-1), reason);
  }
});

test('OIDC acr_values is requested and acr enforced', async () => {
  store.set('saml/t/oidc-mfa', { ...OIDC_TENANT, security: { acrValues: ['urn:mfa', 'urn:phr'] } });
  const v = vars('t/oidc-mfa');
  const cases = [
    [{ acr: 'urn:phr' }, 302],
    [{ acr: 'urn:pwd' }, 403],
    [{}, 403],
  ];
  for (const [extra, status] of cases) {
    const s = await oidcStart(v);
    assert.equal(s.params.get('acr_values'), 'urn:mfa urn:phr');
    const res = await oidcCallback(v, idToken(baseClaims(s.nonce, extra)), s.state, s.stateCookie);
    assert.equal(res.status, status, JSON.stringify(extra));
    if (status === 403) assert.match(logs.at(-1), /required acr_values/);
  }
});

test('OIDC form_post ID token is single-use with the replay cache', async () => {
  store.set('saml/t/oidc', OIDC_TENANT);
  const v = vars('t/oidc', REPLAY);
  const s = await oidcStart(v);
  const token = idToken(baseClaims(s.nonce));
  assert.equal((await oidcCallback(v, token, s.state, s.stateCookie)).status, 302);
  clearReplayCache();
  assert.equal((await oidcCallback(v, token, s.state, s.stateCookie)).status, 403);
  assert.match(logs.at(-1), /oidc-id-token replay detected/);
});

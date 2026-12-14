import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign as nodeSign } from 'node:crypto';
import { KEYS, cookiePair, loginCookie, mockRequest } from './helpers.mjs';
import config from '../src/config.js';
import { onClientRequest, responseProvider } from '../src/main.js';
import { clearTenantCache } from '../src/core/tenant.js';
import { clearOidcCache } from '../src/protocols/oidc/index.js';
import { mapBackchannelUrl } from '../src/core/backchannel.js';
import { routes, requests } from './setup/stubs/http-request.mjs';
import { store, calls } from './setup/stubs/edgekv.mjs';
import { logs } from './setup/stubs/log.mjs';

config.headers.attributes = { email: 'X-Auth-Email', groups: 'X-Auth-Groups' };

const SECRET = 'test-secret-0123456789abcdef0123456789';
const ISSUER = 'https://idp.example';
const CLIENT_ID = 'edge-client';
const CLIENT_SECRET = 'client s3cret:with/specials';
const PROXY = 'https://idp-proxy.test/idp';
const HOST = 'app.test';
const CALLBACK = `https://${HOST}/auth/oidc/callback`;

// ---------------------------------------------------------------- mock IdP keys + JWT signing

function makeKey(kind, kid) {
  const { privateKey, publicKey } = kind === 'rsa'
    ? generateKeyPairSync('rsa', { modulusLength: 2048 })
    : generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { privateKey, kid, alg: kind === 'rsa' ? 'RS256' : 'ES256', jwk: { ...publicKey.export({ format: 'jwk' }), kid, use: 'sig' } };
}
const RSA1 = makeKey('rsa', 'rsa-1');
const RSA2 = makeKey('rsa', 'rsa-2'); // rotation target
const EC1 = makeKey('ec', 'ec-1');
const ATTACKER = makeKey('rsa', 'rsa-1'); // same kid, different key

const b64u = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');

function signJwt(payload, key = RSA1, headerExtra = {}) {
  const header = { alg: key.alg, kid: key.kid, typ: 'JWT', ...headerExtra };
  const input = `${b64u(header)}.${b64u(payload)}`;
  const sig = nodeSign('sha256', Buffer.from(input), key.alg.startsWith('ES') ? { key: key.privateKey, dsaEncoding: 'ieee-p1363' } : key.privateKey);
  return `${input}.${sig.toString('base64url')}`;
}

const claims = (nonce, extra = {}) => {
  const now = Math.floor(Date.now() / 1000);
  return { iss: ISSUER, aud: CLIENT_ID, sub: 'user-123', email: 'alice@example.com', groups: ['admins', 'staff & co'], iat: now, exp: now + 300, nonce, ...extra };
};

// ---------------------------------------------------------------- mock IdP endpoints (via proxy)

let idp; // per-test IdP state
function installIdp({ jwksKeys = [RSA1.jwk], discoveryIssuer = ISSUER, tokenStatus = 200, signWith = RSA1, idTokenExtra = {} } = {}) {
  idp = { codes: new Map(), jwksKeys, jwksFetches: 0 };
  routes.clear();
  routes.set(`${PROXY}/.well-known/openid-configuration`, () => ({
    body: { issuer: discoveryIssuer, authorization_endpoint: `${ISSUER}/authorize`, token_endpoint: `${ISSUER}/token`, jwks_uri: `${ISSUER}/jwks` },
  }));
  routes.set(`${PROXY}/jwks`, () => {
    idp.jwksFetches++;
    return { body: { keys: idp.jwksKeys } };
  });
  routes.set(`${PROXY}/token`, (_url, opts) => {
    const form = new URLSearchParams(opts.body);
    const expectedAuth = `Basic ${Buffer.from(`${encodeURIComponent(CLIENT_ID)}:${encodeURIComponent(CLIENT_SECRET).replace(/%20/g, '+')}`).toString('base64')}`;
    if (opts.headers.Authorization !== expectedAuth) return { status: 401, body: { error: 'invalid_client' } };
    const grant = idp.codes.get(form.get('code'));
    if (!grant || form.get('grant_type') !== 'authorization_code' || form.get('redirect_uri') !== grant.redirectUri) {
      return { status: 400, body: { error: 'invalid_grant' } };
    }
    const challenge = createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url');
    if (challenge !== grant.challenge) return { status: 400, body: { error: 'invalid_grant', error_description: 'PKCE' } };
    if (tokenStatus !== 200) return { status: tokenStatus, body: { error: 'server_error' } };
    idp.codes.delete(form.get('code'));
    return { body: { access_token: 'at', token_type: 'Bearer', id_token: signJwt(claims(grant.nonce, idTokenExtra), idp.signWith ?? signWith) } };
  });
}

/** The IdP's /authorize: validates the request and issues a code. */
function authorize(location) {
  const url = new URL(location);
  assert.equal(`${url.origin}${url.pathname}`, `${ISSUER}/authorize`);
  const p = url.searchParams;
  assert.equal(p.get('client_id'), CLIENT_ID);
  assert.equal(p.get('redirect_uri'), CALLBACK);
  assert.equal(p.get('code_challenge_method'), 'S256');
  assert.match(p.get('scope'), /\bopenid\b/);
  const code = randomBytes(16).toString('hex');
  idp.codes.set(code, { challenge: p.get('code_challenge'), nonce: p.get('nonce'), redirectUri: p.get('redirect_uri') });
  return { code, state: p.get('state'), params: p };
}

// ---------------------------------------------------------------- tenants

const CODE_TENANT = {
  protocol: 'oidc',
  issuer: ISSUER,
  clientId: CLIENT_ID,
  userClaim: 'email',
  authParams: { prompt: 'select_account' },
  backchannel: { [ISSUER]: PROXY },
};
const FORM_POST_TENANT = {
  protocol: 'oidc',
  issuer: ISSUER,
  clientId: CLIENT_ID,
  flow: 'form_post',
  authorizationEndpoint: `${ISSUER}/authorize`,
  jwks: { keys: [EC1.jwk, RSA1.jwk] },
};

const varsFor = (extra = {}) => ({
  PMUSER_AUTH_SESSION_SECRET: SECRET,
  PMUSER_BYPASS_EW_RP_EVENT: 'true',
  PMUSER_AUTH_OIDC_CLIENT_SECRET: CLIENT_SECRET,
  ...extra,
});
const ekvVars = (extra) => varsFor({ PMUSER_AUTH_IDP_EKV: 'tenants/acme-oidc', ...extra });
const jsonVars = (tenant, extra) => varsFor({ PMUSER_AUTH_IDP_JSON: JSON.stringify(tenant), ...extra });

beforeEach(() => {
  store.clear();
  calls.length = 0;
  requests.length = 0;
  clearTenantCache();
  clearOidcCache();
  store.set('saml/tenants/acme-oidc', CODE_TENANT);
  installIdp();
});

async function startLogin(vars, path = '/app', query = 'x=1') {
  const req = mockRequest({ path, query, host: HOST, vars: { ...vars } });
  await onClientRequest(req);
  assert.equal(req.response?.status, 302, req.response?.body);
  return { location: req.response.headers.Location[0], stateCookie: cookiePair(await loginCookie(req)) };
}

function callbackGet(vars, query, cookie) {
  return responseProvider(mockRequest({ path: '/auth/oidc/callback', query, host: HOST, headers: cookie ? { Cookie: cookie } : {}, vars: { ...vars } }));
}

function callbackPost(vars, fields, cookie) {
  return responseProvider(mockRequest({
    method: 'POST',
    path: '/auth/oidc/callback',
    host: HOST,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...(cookie ? { Cookie: cookie } : {}) },
    body: new URLSearchParams(fields).toString(),
    vars: { ...vars },
  }));
}

// ---------------------------------------------------------------- code flow

test('code flow: discovery, PKCE, Basic client auth via backchannel proxy, session', async () => {
  const vars = ekvVars();
  const { location, stateCookie } = await startLogin(vars);
  const { code, state, params } = authorize(location);
  assert.equal(params.get('prompt'), 'select_account');
  assert.equal(params.get('response_type'), 'code');

  const res = await callbackGet(vars, `code=${code}&state=${state}`, stateCookie);
  assert.equal(res.status, 302, res.body);
  assert.equal(res.headers.Location[0], '/app?x=1');
  const session = cookiePair(res.headers['Set-Cookie'][0]);
  assert.match(session, /^__Host-auth_session=/);

  // Every backchannel call went through the Akamai-served proxy.
  assert.ok(requests.length >= 3 && requests.every((r) => r.url.startsWith(PROXY)), JSON.stringify(requests.map((r) => r.url)));

  const app = mockRequest({ path: '/app', host: HOST, headers: { Cookie: session, 'X-Auth-User': 'mallory' }, vars: { ...vars } });
  await onClientRequest(app);
  assert.equal(app.response, null);
  assert.deepEqual(app.getHeader('X-Auth-User'), ['alice@example.com']);
  assert.deepEqual(app.getHeader('X-Auth-Email'), ['alice@example.com']);
  assert.deepEqual(app.getHeader('X-Auth-Groups'), ['admins,staff%20%26%20co']);
});

test('code flow: code cannot be redeemed with another browser\'s state, nor replayed', async () => {
  const vars = ekvVars();
  const a = await startLogin(vars);
  const b = await startLogin(vars);
  const { code, state } = authorize(a.location);
  assert.equal((await callbackGet(vars, `code=${code}&state=${state}`, b.stateCookie)).status, 403); // state mismatch
  assert.equal((await callbackGet(vars, `code=${code}&state=${state}`, null)).status, 403); // no state cookie
  assert.equal((await callbackGet(vars, `code=${code}&state=${state}`, a.stateCookie)).status, 302);
  assert.equal((await callbackGet(vars, `code=${code}&state=${state}`, a.stateCookie)).status, 403); // code consumed
});

test('code flow: IdP error, token endpoint failures, missing client secret', async () => {
  const vars = ekvVars();
  let s = await startLogin(vars);
  let { state } = authorize(s.location);
  assert.equal((await callbackGet(vars, `error=access_denied&state=${state}`, s.stateCookie)).status, 403);

  s = await startLogin(vars);
  ({ state } = authorize(s.location));
  assert.equal((await callbackGet(vars, `code=bogus&state=${state}`, s.stateCookie)).status, 403); // invalid_grant

  installIdp({ tokenStatus: 503 });
  s = await startLogin(vars);
  let auth = authorize(s.location);
  assert.equal((await callbackGet(vars, `code=${auth.code}&state=${auth.state}`, s.stateCookie)).status, 503);

  installIdp();
  s = await startLogin(vars);
  auth = authorize(s.location);
  const noSecret = { ...vars, PMUSER_AUTH_OIDC_CLIENT_SECRET: '' };
  assert.equal((await callbackGet(noSecret, `code=${auth.code}&state=${auth.state}`, s.stateCookie)).status, 500);

  s = await startLogin(vars);
  auth = authorize(s.location);
  assert.equal((await callbackGet(vars, `code=${auth.code}&state=${auth.state}&iss=https://evil.test`, s.stateCookie)).status, 403);
});

test('code flow: JWKS rotation refetches once per interval', async () => {
  const vars = ekvVars();
  // Warm caches with key 1.
  let s = await startLogin(vars);
  let auth = authorize(s.location);
  assert.equal((await callbackGet(vars, `code=${auth.code}&state=${auth.state}`, s.stateCookie)).status, 302);
  assert.equal(idp.jwksFetches, 1);

  // IdP rotates to key 2; cached JWKS is older than jwksMinRefreshSeconds -> refetch.
  idp.jwksKeys = [RSA1.jwk, RSA2.jwk];
  idp.signWith = RSA2;
  const realNow = Date.now;
  Date.now = () => realNow() + 61_000;
  try {
    s = await startLogin(vars);
    auth = authorize(s.location);
    assert.equal((await callbackGet(vars, `code=${auth.code}&state=${auth.state}`, s.stateCookie)).status, 302);
    assert.equal(idp.jwksFetches, 2);
  } finally {
    Date.now = realNow;
  }

  // Unknown kid again immediately: no refetch storm, sign-in rejected.
  idp.signWith = makeKey('rsa', 'rsa-unknown');
  s = await startLogin(vars);
  auth = authorize(s.location);
  assert.equal((await callbackGet(vars, `code=${auth.code}&state=${auth.state}`, s.stateCookie)).status, 403);
  assert.equal(idp.jwksFetches, 2);
});

test('code flow: discovery issuer mismatch and unmapped IdP host fail closed', async () => {
  installIdp({ discoveryIssuer: 'https://evil.test' });
  const req = mockRequest({ path: '/app', host: HOST, vars: ekvVars() });
  await onClientRequest(req);
  assert.equal(req.response.status, 500);

  clearOidcCache();
  store.set('saml/tenants/acme-oidc', { ...CODE_TENANT, backchannel: undefined }); // direct to non-Akamai host -> 400
  clearTenantCache();
  const req2 = mockRequest({ path: '/app', host: HOST, vars: ekvVars() });
  await onClientRequest(req2);
  assert.equal(req2.response.status, 500);
});

test('OIDC callback route is 404 for a SAML tenant and SAML ACS is 404 for an OIDC tenant', async () => {
  assert.equal((await responseProvider(mockRequest({ method: 'POST', path: '/auth/saml/acs', host: HOST, vars: ekvVars() }))).status, 404);
  const samlVars = varsFor({ PMUSER_SAML_IDP_ENTITY_ID: 'https://idp.test', PMUSER_SAML_IDP_SSO_URL: 'https://idp.test/sso', PMUSER_SAML_IDP_CERT: KEYS.idp.cert.replace(/\s+/g, ' ') });
  const res = await responseProvider(mockRequest({ path: '/auth/oidc/callback', host: HOST, vars: samlVars }));
  assert.equal(res.status, 404);
});

// ---------------------------------------------------------------- form_post flow (inline JWKS, no backchannel)

async function formPostLogin(tenant = FORM_POST_TENANT) {
  const vars = jsonVars(tenant);
  const { location, stateCookie } = await startLogin(vars);
  const p = new URL(location).searchParams;
  assert.equal(p.get('response_type'), 'id_token');
  assert.equal(p.get('response_mode'), 'form_post');
  assert.equal(p.get('code_challenge'), null);
  return { vars, stateCookie, state: p.get('state'), nonce: p.get('nonce') };
}

test('form_post flow with inline JWKS needs no backchannel (ES256 and RS256)', async () => {
  for (const key of [EC1, RSA1]) {
    const { vars, stateCookie, state, nonce } = await formPostLogin();
    const res = await callbackPost(vars, { id_token: signJwt(claims(nonce), key), state }, stateCookie);
    assert.equal(res.status, 302, res.body);
  }
  assert.equal(requests.length, 0);
});

test('form_post flow: ID token validation rejects bad tokens', async () => {
  const now = Math.floor(Date.now() / 1000);
  const forge = (alg, payload) => `${b64u({ alg, typ: 'JWT' })}.${b64u(payload)}.AAAA`;
  const hs256 = (payload) => {
    // Classic confusion attack: HMAC "signed" with the public key.
    const input = `${b64u({ alg: 'HS256', kid: 'rsa-1' })}.${b64u(payload)}`;
    return `${input}.${createHmac('sha256', JSON.stringify(RSA1.jwk)).update(input).digest('base64url')}`;
  };
  const cases = {
    'wrong nonce': (n) => signJwt(claims('other')),
    'wrong audience': (n) => signJwt(claims(n, { aud: 'someone-else' })),
    'wrong issuer': (n) => signJwt(claims(n, { iss: 'https://evil.test' })),
    expired: (n) => signJwt(claims(n, { exp: now - 600 })),
    'issued in the future': (n) => signJwt(claims(n, { iat: now + 600 })),
    'not yet valid': (n) => signJwt(claims(n, { nbf: now + 600 })),
    'multi-aud without azp': (n) => signJwt(claims(n, { aud: [CLIENT_ID, 'other'] })),
    'azp mismatch': (n) => signJwt(claims(n, { azp: 'other' })),
    'missing sub': (n) => signJwt(claims(n, { sub: '' })),
    'alg none': (n) => forge('none', claims(n)),
    'HS256 key confusion': (n) => hs256(claims(n)),
    'untrusted key, same kid': (n) => signJwt(claims(n), ATTACKER),
    'unknown kid': (n) => signJwt(claims(n), makeKey('rsa', 'nope')),
    tampered: (n) => {
      const [h, , s] = signJwt(claims(n)).split('.');
      return `${h}.${b64u(claims(n, { email: 'admin@example.com' }))}.${s}`;
    },
    'crit header': (n) => signJwt(claims(n), RSA1, { crit: ['exp'] }),
    malformed: () => 'not.a.jwt!',
  };
  const expected = {
    'wrong nonce': /nonce mismatch/,
    'wrong audience': /audience mismatch/,
    'wrong issuer': /issuer mismatch/,
    expired: /expired/,
    'issued in the future': /iat invalid/,
    'not yet valid': /not yet valid/,
    'multi-aud without azp': /azp mismatch/,
    'azp mismatch': /azp mismatch/,
    'missing sub': /no sub/,
    'alg none': /algorithm "none" not allowed/,
    'HS256 key confusion': /algorithm "HS256" not allowed/,
    'untrusted key, same kid': /signature invalid/,
    'unknown kid': /No JWKS key matches/,
    tampered: /signature invalid/,
    'crit header': /crit header/,
    malformed: /Malformed JWT/,
  };
  for (const [name, make] of Object.entries(cases)) {
    const { vars, stateCookie, state, nonce } = await formPostLogin();
    const res = await callbackPost(vars, { id_token: make(nonce), state }, stateCookie);
    assert.equal(res.status, 403, name);
    assert.match(logs.at(-1), expected[name], name);
  }
});

test('form_post flow: GET callback and missing state are rejected', async () => {
  const { vars, stateCookie, state, nonce } = await formPostLogin();
  const token = signJwt(claims(nonce));
  assert.equal((await callbackGet(vars, `id_token=${token}&state=${state}`, stateCookie)).status, 403);
  assert.equal((await callbackPost(vars, { id_token: token, state: 'wrong' }, stateCookie)).status, 403);
  assert.equal((await callbackPost(vars, { id_token: token, state }, null)).status, 403);
});

test('OIDC session is bound to the tenant', async () => {
  const { vars, stateCookie, state, nonce } = await formPostLogin();
  const res = await callbackPost(vars, { id_token: signJwt(claims(nonce)), state }, stateCookie);
  const session = cookiePair(res.headers['Set-Cookie'][0]);
  // Same host, different OIDC client -> different tenant binding.
  const other = jsonVars({ ...FORM_POST_TENANT, clientId: 'other-client' });
  const req = mockRequest({ path: '/app', host: HOST, headers: { Cookie: session }, vars: other });
  await onClientRequest(req);
  assert.equal(req.response.status, 302);
});

test('OIDC tenant config validation', async () => {
  const bad = [
    { ...CODE_TENANT, issuer: 'http://idp.example' },
    { ...CODE_TENANT, clientId: '' },
    { ...CODE_TENANT, flow: 'implicit' },
    { ...CODE_TENANT, authParams: { redirect_uri: 'https://evil.test' } },
    { ...CODE_TENANT, security: { algorithms: ['HS256'] } },
    { ...CODE_TENANT, algorithms: ['RS256'] }, // must live under security
    { ...CODE_TENANT, security: { maxAge: -1 } },
    { ...CODE_TENANT, security: { acrValues: [] } },
    { ...CODE_TENANT, security: { allowSha1: true } }, // SAML-only setting
    { ...CODE_TENANT, authParams: { max_age: '0' } }, // must use security.maxAge (enforced)
    { ...CODE_TENANT, authParams: { acr_values: 'mfa' } },
    { ...CODE_TENANT, backchannel: { [ISSUER]: 'http://insecure' } },
    { ...FORM_POST_TENANT, jwks: { keys: [] } },
    { protocol: 'ldap', issuer: ISSUER },
  ];
  for (const tenant of bad) {
    clearTenantCache();
    const req = mockRequest({ path: '/app', host: HOST, vars: jsonVars(tenant) });
    await onClientRequest(req);
    assert.equal(req.response.status, 500, JSON.stringify(tenant));
  }
});

test('backchannel URL mapping', () => {
  const map = { 'https://idp.example': 'https://proxy.test/a', 'https://idp.example/oauth2/v1/': 'https://proxy.test/b/' };
  assert.equal(mapBackchannelUrl('https://idp.example/token', map), 'https://proxy.test/a/token');
  assert.equal(mapBackchannelUrl('https://idp.example/oauth2/v1/keys?x=1', map), 'https://proxy.test/b/keys?x=1');
  assert.equal(mapBackchannelUrl('https://idp.example.evil.test/token', map), 'https://idp.example.evil.test/token');
  assert.equal(mapBackchannelUrl('https://other.test/x', map), 'https://other.test/x');
});

test('client secret: EdgeKV item supplies it (no property variable needed) and takes precedence', async () => {
  // Secret only in EdgeKV.
  store.set('saml/tenants/acme-oidc', { ...CODE_TENANT, clientSecret: CLIENT_SECRET });
  clearTenantCache();
  const vars = ekvVars({ PMUSER_AUTH_OIDC_CLIENT_SECRET: '' });
  let s = await startLogin(vars);
  let auth = authorize(s.location);
  assert.equal((await callbackGet(vars, `code=${auth.code}&state=${auth.state}`, s.stateCookie)).status, 302);

  // EdgeKV wins over a (correct) property variable: a wrong EdgeKV secret fails at the IdP.
  store.set('saml/tenants/acme-oidc', { ...CODE_TENANT, clientSecret: 'wrong' });
  clearTenantCache();
  s = await startLogin(ekvVars());
  auth = authorize(s.location);
  assert.equal((await callbackGet(ekvVars(), `code=${auth.code}&state=${auth.state}`, s.stateCookie)).status, 403);
});

test('client secret: rejected in inline property JSON and when not a string', async () => {
  const inline = jsonVars({ ...CODE_TENANT, clientSecret: CLIENT_SECRET });
  const req = mockRequest({ path: '/app', host: HOST, vars: { ...inline } });
  await onClientRequest(req);
  assert.equal(req.response?.status, 500);

  store.set('saml/tenants/acme-oidc', { ...CODE_TENANT, clientSecret: 42 });
  clearTenantCache();
  const bad = mockRequest({ path: '/app', host: HOST, vars: ekvVars() });
  await onClientRequest(bad);
  assert.equal(bad.response?.status, 500);
});

// ---------------------------------------------------------------- authorization rules

async function oidcLogin(authorization, idTokenExtra = {}) {
  store.set('saml/tenants/acme-oidc', { ...CODE_TENANT, authorization });
  clearTenantCache();
  installIdp({ idTokenExtra });
  const vars = ekvVars();
  const s = await startLogin(vars);
  const { code, state } = authorize(s.location);
  return callbackGet(vars, `code=${code}&state=${state}`, s.stateCookie);
}

test('authorization: requireEmailVerified and allowedEmailDomains', async () => {
  assert.equal((await oidcLogin({ requireEmailVerified: true }, { email_verified: true })).status, 302);
  assert.equal((await oidcLogin({ requireEmailVerified: true }, { email_verified: 'true' })).status, 302);
  assert.equal((await oidcLogin({ requireEmailVerified: true }, { email_verified: false })).status, 403);
  assert.equal((await oidcLogin({ requireEmailVerified: true })).status, 403, 'a missing claim is not verified');

  assert.equal((await oidcLogin({ allowedEmailDomains: ['example.com'] })).status, 302); // alice@example.com
  assert.equal((await oidcLogin({ allowedEmailDomains: ['other.test'] })).status, 403);
  assert.equal((await oidcLogin({ allowedEmailDomains: ['example.com'] }, { email: 'a@example.com.evil.test' })).status, 403);
});

test('authorization: requireClaims on a claim list, and a rejected login sets no session', async () => {
  assert.equal((await oidcLogin({ requireClaims: { groups: ['admins'] } })).status, 302); // groups: admins, staff & co
  const denied = await oidcLogin({ requireClaims: { groups: ['finance'] } });
  assert.equal(denied.status, 403);
  assert.ok(!(denied.headers['Set-Cookie'] || []).some((c) => c.startsWith('__Host-auth_session=') && !/Max-Age=0/.test(c)));
  // Hosted-domain style restriction.
  assert.equal((await oidcLogin({ requireClaims: { hd: ['example.com'] } }, { hd: 'example.com' })).status, 302);
  assert.equal((await oidcLogin({ requireClaims: { hd: ['example.com'] } }, { hd: 'other.test' })).status, 403);
});

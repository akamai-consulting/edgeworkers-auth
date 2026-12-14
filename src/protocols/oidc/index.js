/**
 * OpenID Connect (RP side).
 *   login:    redirect to the authorization endpoint
 *   callback: <prefix>/oidc/callback
 *
 * Flows:
 *   "code" (default)  authorization code + PKCE (S256) + nonce. The code is
 *                     exchanged at the token endpoint over the backchannel.
 *   "form_post"       response_type=id_token, response_mode=form_post + nonce.
 *                     No backchannel needed when "jwks" is inlined.
 *
 * Tenant config:
 *   { "protocol": "oidc", "issuer", "clientId",
 *     "flow"?: "code" | "form_post",
 *     "clientAuth"?: "client_secret_basic" | "client_secret_post" | "none",
 *     "scopes"?: [...], "userClaim"?: "sub",
 *     "authParams"?: { "prompt": "select_account", ... },
 *     "authorizationEndpoint"?, "tokenEndpoint"?, "jwksUri"?,   (else discovery)
 *     "jwks"?: { "keys": [...] },                                (else jwksUri)
 *     "backchannel"?: { "<IdP URL prefix>": "<Akamai-served URL>" },
 *     "redirectPath"?: path (default <prefix>/oidc/callback),
 *     "security"?: { algorithms, maxAge, acrValues, + common settings } }
 *
 * security.maxAge / security.acrValues are both requested (max_age,
 * acr_values) and enforced on the ID token (auth_time, acr).
 * The client secret is read from a Property Manager variable, never from EdgeKV.
 */

import { LRUCache } from 'lru-cache';
import { crypto } from 'crypto';
import { AuthError, ConfigError } from '../../core/errors.js';
import { base64Encode, base64UrlEncode, utf8Encode } from '../../core/encoding.js';
import { randomBase64Url } from '../../core/tokens.js';
import { readVariable, variableLabel } from '../../core/http.js';
import { backchannelJson, normalizeBackchannel } from '../../core/backchannel.js';
import { JWS_ALGORITHMS, decodeJwt, verifyJwtSignature } from './jwt.js';
import { validators } from '../../core/settings.js';

const RESERVED_AUTH_PARAMS = new Set([
  'response_type', 'response_mode', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce',
  'code_challenge', 'code_challenge_method', 'request', 'request_uri',
  // Enforced settings: set via security.maxAge / security.acrValues instead.
  'max_age', 'acr_values', 'claims',
]);
const HTTPS = /^https:\/\/\S+$/;

// ---------------------------------------------------------------- config

function optionalUrl(data, field, source) {
  const v = data[field];
  if (v === undefined || v === null) return null;
  if (typeof v !== 'string' || !HTTPS.test(v)) throw new ConfigError(`${source}: ${field} must be an https URL`);
  return v;
}

function normalizeConfig(data, source) {
  const issuer = typeof data.issuer === 'string' ? data.issuer.trim() : '';
  if (!HTTPS.test(issuer)) throw new ConfigError(`${source}: issuer must be an https URL`);
  const clientId = typeof data.clientId === 'string' ? data.clientId.trim() : '';
  if (!clientId) throw new ConfigError(`${source}: clientId is required`);

  const flow = data.flow ?? 'code';
  if (flow !== 'code' && flow !== 'form_post') throw new ConfigError(`${source}: flow must be "code" or "form_post"`);
  const clientSecret = data.clientSecret ?? null;
  if (clientSecret !== null && (typeof clientSecret !== 'string' || clientSecret === '')) {
    throw new ConfigError(`${source}: clientSecret must be a non-empty string`);
  }
  const clientAuth = data.clientAuth ?? 'client_secret_basic';
  if (!['client_secret_basic', 'client_secret_post', 'none'].includes(clientAuth)) {
    throw new ConfigError(`${source}: clientAuth must be client_secret_basic, client_secret_post or none`);
  }

  const scopes = data.scopes ?? null;
  if (scopes !== null && (!Array.isArray(scopes) || !scopes.every((s) => typeof s === 'string' && /^\S+$/.test(s)))) {
    throw new ConfigError(`${source}: scopes must be an array of strings`);
  }

  const authParams = data.authParams ?? {};
  if (typeof authParams !== 'object' || Array.isArray(authParams) ||
      !Object.entries(authParams).every(([k, v]) => typeof v === 'string' && !RESERVED_AUTH_PARAMS.has(k))) {
    throw new ConfigError(`${source}: authParams must map non-reserved parameter names to strings`);
  }

  let jwks = null;
  if (data.jwks !== undefined && data.jwks !== null) {
    if (!Array.isArray(data.jwks?.keys) || data.jwks.keys.length === 0) throw new ConfigError(`${source}: jwks must be {"keys":[...]}`);
    jwks = Object.freeze(data.jwks.keys.map((k) => Object.freeze({ ...k })));
  }

  const redirectPath = data.redirectPath ?? null;
  if (redirectPath !== null && (typeof redirectPath !== 'string' || !/^\/\S*$/.test(redirectPath))) {
    throw new ConfigError(`${source}: redirectPath must be a path`);
  }
  const userClaim = data.userClaim ?? 'sub';
  if (typeof userClaim !== 'string' || !userClaim) throw new ConfigError(`${source}: userClaim must be a string`);

  return {
    issuer,
    clientId,
    clientSecret,
    flow,
    clientAuth: flow === 'code' ? clientAuth : 'none',
    scopes: scopes && Object.freeze([...scopes]),
    authParams: Object.freeze({ ...authParams }),
    authorizationEndpoint: optionalUrl(data, 'authorizationEndpoint', source),
    tokenEndpoint: optionalUrl(data, 'tokenEndpoint', source),
    jwksUri: optionalUrl(data, 'jwksUri', source),
    jwks,
    backchannel: normalizeBackchannel(data.backchannel, source),
    redirectPath,
    userClaim,
  };
}

const securitySchema = {
  // Accepted ID token signature algorithms (asymmetric only).
  algorithms: validators.stringList({ allowed: Object.keys(JWS_ALGORITHMS) }),
  // Max seconds since the user actually authenticated (max_age; checks auth_time).
  maxAge: validators.nullable(validators.int(0, 365 * 24 * 3600)),
  // Required authentication context(s) (acr_values; the acr claim must be one of them).
  acrValues: validators.nullable(validators.stringList()),
};

// ---------------------------------------------------------------- discovery / JWKS

let metadataCache = null; // discovery documents and JWKS, per EdgeWorker instance

function getCache(config) {
  metadataCache ??= new LRUCache({
    max: 200,
    ttl: config.oidc.metadataCacheSeconds * 1000,
    fetchMethod: (_key, _stale, { context }) => context(),
  });
  return metadataCache;
}

/** Exposed for tests. */
export const clearOidcCache = () => metadataCache?.clear();

async function fetchJsonOrFail(url, tenant, config, what) {
  const { status, json, target } = await backchannelJson(url, tenant.backchannel, { timeoutMs: config.oidc.backchannelTimeoutMs });
  if (status !== 200 || !json || typeof json !== 'object') {
    throw new ConfigError(`${what} fetch from ${target} failed (HTTP ${status})`, status >= 500 || status === 0 ? 503 : 500);
  }
  return json;
}

async function endpoints(ctx, tenant) {
  const need = !tenant.authorizationEndpoint || (tenant.flow === 'code' && !tenant.tokenEndpoint) || (!tenant.jwks && !tenant.jwksUri);
  let doc = {};
  if (need) {
    const url = `${tenant.issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`;
    doc = await getCache(ctx.config).fetch(`disc:${url}`, {
      context: async () => {
        const d = await fetchJsonOrFail(url, tenant, ctx.config, 'OIDC discovery');
        if (d.issuer !== tenant.issuer) throw new ConfigError(`OIDC discovery issuer ${JSON.stringify(d.issuer)} does not match ${tenant.issuer}`);
        return Object.freeze(d);
      },
    });
  }
  const pick = (explicit, discovered, name) => {
    const v = explicit ?? discovered;
    if (v !== undefined && v !== null && (typeof v !== 'string' || !HTTPS.test(v))) throw new ConfigError(`OIDC ${name} must be an https URL`);
    return v ?? null;
  };
  const eps = {
    authorizationEndpoint: pick(tenant.authorizationEndpoint, doc.authorization_endpoint, 'authorization endpoint'),
    tokenEndpoint: pick(tenant.tokenEndpoint, doc.token_endpoint, 'token endpoint'),
    jwksUri: pick(tenant.jwksUri, doc.jwks_uri, 'jwks_uri'),
  };
  if (!eps.authorizationEndpoint) throw new ConfigError('OIDC authorization endpoint unknown');
  if (tenant.flow === 'code' && !eps.tokenEndpoint) throw new ConfigError('OIDC token endpoint unknown');
  if (!tenant.jwks && !eps.jwksUri) throw new ConfigError('OIDC jwks_uri unknown');
  return eps;
}

async function getJwks(ctx, tenant, eps, { refresh = false } = {}) {
  if (tenant.jwks) return tenant.jwks;
  const cache = getCache(ctx.config);
  const key = `jwks:${eps.jwksUri}`;
  if (refresh) {
    // Unknown kid: allow a refetch (key rotation), but at most once per interval.
    const current = cache.peek(key);
    if (!current || Date.now() - current.fetchedAt < ctx.config.oidc.jwksMinRefreshSeconds * 1000) return null;
    cache.delete(key);
  }
  const entry = await cache.fetch(key, {
    context: async () => {
      const doc = await fetchJsonOrFail(eps.jwksUri, tenant, ctx.config, 'JWKS');
      if (!Array.isArray(doc.keys)) throw new ConfigError('JWKS document has no keys array');
      return Object.freeze({ keys: Object.freeze(doc.keys.map((k) => Object.freeze({ ...k }))), fetchedAt: Date.now() });
    },
  });
  return entry.keys;
}

// ---------------------------------------------------------------- login

const redirectUri = (ctx, tenant) => (tenant.redirectPath ? `${ctx.baseUrl}${tenant.redirectPath}` : ctx.authUrl('oidc/callback'));

const formEncode = (obj) =>
  Object.entries(obj).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');

async function beginLogin(ctx, tenant, relayState) {
  const eps = await endpoints(ctx, tenant);
  const nonce = randomBase64Url(16);
  const params = {
    response_type: tenant.flow === 'code' ? 'code' : 'id_token',
    client_id: tenant.clientId,
    redirect_uri: redirectUri(ctx, tenant),
    scope: (tenant.scopes ?? ctx.config.oidc.defaultScopes).join(' '),
    state: relayState,
    nonce,
  };
  const state = { n: nonce };
  if (tenant.flow === 'code') {
    const verifier = randomBase64Url(32);
    const challenge = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8Encode(verifier)));
    params.code_challenge = base64UrlEncode(challenge);
    params.code_challenge_method = 'S256';
    state.v = verifier;
  } else {
    params.response_mode = 'form_post';
  }
  Object.assign(params, tenant.authParams);
  if (tenant.security.maxAge !== null) params.max_age = String(tenant.security.maxAge);
  if (tenant.security.acrValues !== null) params.acr_values = tenant.security.acrValues.join(' ');
  const sep = eps.authorizationEndpoint.includes('?') ? '&' : '?';
  return { location: `${eps.authorizationEndpoint}${sep}${formEncode(params)}`, state };
}

// ---------------------------------------------------------------- callback

/** RFC 6749 2.3.1: client credentials are form-encoded before Basic encoding. */
const basicComponent = (s) => encodeURIComponent(s).replace(/%20/g, '+');

async function exchangeCode(ctx, tenant, eps, code, verifier) {
  const body = {
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri(ctx, tenant),
    code_verifier: verifier,
  };
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (tenant.clientAuth === 'none') {
    body.client_id = tenant.clientId;
  } else {
    // Per-tenant secret from the EdgeKV item wins; the property variable is the fallback.
    const secretVar = ctx.config.variables.oidcClientSecret;
    const secret = tenant.clientSecret || readVariable(ctx.request, secretVar);
    if (!secret) throw new ConfigError(`No OIDC client secret: set clientSecret in the EdgeKV tenant item or ${variableLabel(secretVar)}`);
    if (tenant.clientAuth === 'client_secret_basic') {
      headers.Authorization = `Basic ${base64Encode(utf8Encode(`${basicComponent(tenant.clientId)}:${basicComponent(secret)}`))}`;
    } else {
      body.client_id = tenant.clientId;
      body.client_secret = secret;
    }
  }
  const { status, json } = await backchannelJson(eps.tokenEndpoint, tenant.backchannel, {
    method: 'POST',
    headers,
    body: formEncode(body),
    timeoutMs: ctx.config.oidc.backchannelTimeoutMs,
  });
  if (status >= 500 || status === 0) throw new ConfigError(`token endpoint unavailable (HTTP ${status})`, 503);
  if (status !== 200 || !json) throw new AuthError(`token endpoint returned HTTP ${status}${json?.error ? ` ${json.error}` : ''}`);
  if (typeof json.id_token !== 'string') throw new AuthError('token response has no id_token');
  return json.id_token;
}

async function verifyIdToken(ctx, tenant, eps, idToken, expectedNonce) {
  const jwt = decodeJwt(idToken);
  const { algorithms, maxAge, acrValues, clockSkewSeconds: skew } = tenant.security;
  let ok = await verifyJwtSignature(jwt, await getJwks(ctx, tenant, eps), algorithms);
  if (!ok) {
    const refreshed = await getJwks(ctx, tenant, eps, { refresh: true });
    if (refreshed) ok = await verifyJwtSignature(jwt, refreshed, algorithms);
  }
  if (!ok) throw new AuthError('No JWKS key matches the ID token');

  const c = jwt.payload;
  const now = Date.now() / 1000;
  if (c.iss !== tenant.issuer) throw new AuthError('ID token issuer mismatch');
  const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
  if (!aud.includes(tenant.clientId)) throw new AuthError('ID token audience mismatch');
  if ((aud.length > 1 || c.azp !== undefined) && c.azp !== tenant.clientId) throw new AuthError('ID token azp mismatch');
  if (typeof c.exp !== 'number' || now >= c.exp + skew) throw new AuthError('ID token expired');
  if (typeof c.iat !== 'number' || c.iat > now + skew) throw new AuthError('ID token iat invalid');
  if (c.nbf !== undefined && (typeof c.nbf !== 'number' || now < c.nbf - skew)) throw new AuthError('ID token not yet valid');
  if (typeof c.nonce !== 'string' || c.nonce !== expectedNonce) throw new AuthError('ID token nonce mismatch');
  if (typeof c.sub !== 'string' || !c.sub) throw new AuthError('ID token has no sub');
  if (maxAge !== null) {
    // OIDC Core 3.1.2.1: auth_time is REQUIRED when max_age was requested.
    if (typeof c.auth_time !== 'number') throw new AuthError('ID token has no auth_time (max_age requested)');
    if (now > c.auth_time + maxAge + skew) throw new AuthError('Authentication is older than max_age');
  }
  if (acrValues !== null && (typeof c.acr !== 'string' || !acrValues.includes(c.acr))) {
    throw new AuthError(`ID token acr ${JSON.stringify(c.acr ?? null)} is not one of the required acr_values`);
  }
  return c;
}

/** Flatten claims into string arrays (objects are skipped). */
function claimsToAttributes(claims) {
  const attrs = {};
  for (const [name, value] of Object.entries(claims)) {
    const list = Array.isArray(value) ? value : [value];
    const strings = list.filter((v) => ['string', 'number', 'boolean'].includes(typeof v)).map(String);
    if (strings.length) attrs[name] = strings;
  }
  return attrs;
}

async function handleCallback(params, ctx, tenant, loginState, method) {
  if (!loginState) throw new AuthError('No pending login state');
  const error = params.get('error');
  if (error) throw new AuthError(`IdP returned error ${error}${params.get('error_description') ? `: ${params.get('error_description')}` : ''}`);

  // RFC 9207: if the IdP identifies itself, it must be the expected issuer.
  const iss = params.get('iss');
  if (iss !== undefined && iss !== tenant.issuer) throw new AuthError('Authorization response iss mismatch');

  const eps = await endpoints(ctx, tenant);
  let idToken;
  if (tenant.flow === 'code') {
    if (method !== 'GET') throw new AuthError('Code flow callback must be a GET');
    const code = params.get('code');
    if (!code) throw new AuthError('Authorization response has no code');
    idToken = await exchangeCode(ctx, tenant, eps, code, loginState.s.v);
  } else {
    if (method !== 'POST') throw new AuthError('form_post callback must be a POST');
    idToken = params.get('id_token');
    if (!idToken) throw new AuthError('Authorization response has no id_token');
  }

  const claims = await verifyIdToken(ctx, tenant, eps, idToken, loginState.s.n);
  const user = claims[tenant.userClaim];
  if ((typeof user !== 'string' && typeof user !== 'number') || user === '') {
    throw new AuthError(`ID token has no usable ${tenant.userClaim} claim`);
  }
  return {
    // Code flow: the IdP enforces single use of the code. form_post: the ID
    // token itself is the bearer artifact, so it may be consumed only once.
    replay: tenant.flow === 'form_post'
      ? { kind: 'oidc-id-token', id: idToken, expiresAtMs: (claims.exp + tenant.security.clockSkewSeconds) * 1000 }
      : null,
    unsolicited: false,
    sub: String(user),
    attrs: claimsToAttributes(claims),
    sessionNotOnOrAfter: null,
    sidx: claims.sid ?? null,
  };
}

export default {
  normalizeConfig,
  configKeys: [
    'issuer', 'clientId', 'clientSecret', 'flow', 'clientAuth', 'scopes', 'userClaim', 'authParams',
    'authorizationEndpoint', 'tokenEndpoint', 'jwksUri', 'jwks', 'backchannel', 'redirectPath',
  ],
  securitySchema,
  beginLogin,
  handleCallback,
  allowsUnsolicited: () => false,
  relayStateParam: 'state',
  routes: {
    'oidc/callback': { methods: ['GET', 'POST'], callback: true },
  },
};

/**
 * Per-request context, login state and session cookies.
 *
 * All tenants share one signing secret, so every token is bound to the site
 * (base URL) and tenant binding id and rejected anywhere else.
 */

import { ConfigError } from './errors.js';
import { clearCookie, getCookie, identityHeadersFor, readVariable, sanitizeReturnTo, serializeCookie, variableLabel } from './http.js';
import { randomBase64Url, signToken, verifyToken } from './tokens.js';
import { resolveTenantSource } from './tenant.js';
import { PROTOCOLS } from '../protocols/index.js';

const MAX_COOKIE_BYTES = 3800;

/**
 * Resolve per-request settings. Performs no I/O: tenant config is loaded on
 * demand via ctx.getTenant(). Throws ConfigError when misconfigured.
 */
export function loadContext(request, config) {
  const secret = readVariable(request, config.variables.sessionSecret);
  if (secret.length < 32) {
    throw new ConfigError(`${variableLabel(config.variables.sessionSecret)} must be set to a random value of at least 32 characters`);
  }
  const previous = readVariable(request, config.variables.sessionSecretPrevious);
  if (previous && previous.length < 32) {
    throw new ConfigError(`${variableLabel(config.variables.sessionSecretPrevious)} must be at least 32 characters when set`);
  }
  const source = resolveTenantSource(request, config);
  const baseUrl = (config.baseUrl || `https://${request.host}`).replace(/\/+$/, '');
  let tenantPromise = null;
  return {
    config,
    request,
    secret, // signs new tokens
    secrets: previous && previous !== secret ? [secret, previous] : [secret], // verify with any of these
    baseUrl,
    tenantId: source.id,
    /** Absolute URL for a path under the auth prefix, e.g. url('oidc/callback'). */
    authUrl: (route) => `${baseUrl}${config.paths.pathPrefix}/${route}`,
    getTenant() {
      tenantPromise ??= source.load();
      return tenantPromise;
    },
  };
}

const bound = (payload, ctx) =>
  payload && payload.aud === ctx.baseUrl && payload.tid === ctx.tenantId ? payload : null;

const nowSec = (nowMs) => Math.floor(nowMs / 1000);

const cookieScope = ({ cookieDomain, cookiePath }) => ({ domain: cookieDomain, path: cookiePath });

/** The state cookie for a signed state token. SameSite=None: SAML and OIDC form_post deliver the callback via cross-site POST. */
export const serializeStateCookie = (config, token) =>
  serializeCookie(config.session.stateCookieName, token, { maxAge: config.session.stateTtlSeconds, sameSite: 'None', ...cookieScope(config.session) });

export const clearStateCookie = (config) =>
  clearCookie(config.session.stateCookieName, { sameSite: 'None', ...cookieScope(config.session) });

export const clearSessionCookie = (config) =>
  clearCookie(config.session.cookieName, { sameSite: config.session.sameSite, ...cookieScope(config.session) });

/**
 * Begin a login with the tenant's protocol. Returns the IdP redirect URL and the
 * signed state token that binds the eventual callback to this browser. The caller
 * delivers the token as a cookie (see serializeStateCookie).
 *
 * The token must fit in a Property Manager variable, so an unusually long return
 * path falls back to "/" rather than producing an oversized token.
 */
export async function startLogin(ctx, returnTo, nowMs = Date.now()) {
  const { session } = ctx.config;
  const tenant = await ctx.getTenant();
  const relayState = randomBase64Url(16);
  const { location, state } = await PROTOCOLS[tenant.protocol].beginLogin(ctx, tenant, relayState);
  const sign = (rt) =>
    signToken(
      {
        typ: 'state',
        aud: ctx.baseUrl,
        tid: ctx.tenantId,
        p: tenant.protocol,
        rs: relayState,
        rt,
        s: state,
        exp: nowSec(nowMs) + session.stateTtlSeconds,
      },
      ctx.secret,
    );
  let stateToken = await sign(sanitizeReturnTo(returnTo));
  if (stateToken.length > session.maxStateTokenChars) stateToken = await sign('/');
  return { location, stateToken };
}

export async function readLoginState(request, ctx, nowMs = Date.now()) {
  const { session } = ctx.config;
  return bound(await verifyToken(getCookie(request, session.stateCookieName), ctx.secrets, 'state', nowMs), ctx);
}

/**
 * @param {{ sub: string, attrs: Record<string,string[]>, sessionNotOnOrAfter?: number|null, sidx?: string|null }} identity
 */
export async function createSessionCookie(identity, ctx, tenant, nowMs = Date.now()) {
  const { session } = ctx.config;
  const protocol = tenant.protocol;
  let exp = nowSec(nowMs) + tenant.security.sessionTtlSeconds;
  if (identity.sessionNotOnOrAfter) exp = Math.min(exp, nowSec(identity.sessionNotOnOrAfter));

  // The identity headers are resolved now, with this tenant's header map, so authenticated
  // requests need no tenant lookup.
  const hdrs = identityHeadersFor(identity, tenant.headers);
  const token = await signToken(
    { typ: 'session', aud: ctx.baseUrl, tid: ctx.tenantId, p: protocol, sub: identity.sub, sidx: identity.sidx ?? null, hdrs, iat: nowSec(nowMs), exp },
    ctx.secret,
  );
  if (token.length > MAX_COOKIE_BYTES) {
    throw new ConfigError('Session cookie too large; reduce the attributes mapped in headers.attributes');
  }
  return serializeCookie(session.cookieName, token, {
    maxAge: Math.max(0, exp - nowSec(nowMs)),
    sameSite: session.sameSite,
    ...cookieScope(session),
  });
}

export async function readSession(request, ctx, nowMs = Date.now()) {
  const { session } = ctx.config;
  return bound(await verifyToken(getCookie(request, session.cookieName), ctx.secrets, 'session', nowMs), ctx);
}

/**
 * Edge authentication EdgeWorker: SAML 2.0 and OpenID Connect, multi-tenant.
 *
 * onClientRequest — every request
 *   - auth endpoints (<prefix>/*, legacy /saml/*): enable responseProvider
 *   - everything else: bypass responseProvider (origin is used as normal)
 *   - protected paths: valid session -> forward with identity headers;
 *     no session -> 302 to the tenant's IdP, or 401 (see config.unauthenticated)
 *
 * onClientResponse — sets the login-state cookie on that 302 (via a property variable)
 *
 * responseProvider — auth endpoints only
 *   GET      <prefix>/login?returnTo=/path   start login
 *   GET|POST <prefix>/logout                 clear local session
 *   POST     <prefix>/saml/acs               SAML callback
 *   GET      <prefix>/saml/metadata          SAML SP metadata
 *   GET|POST <prefix>/oidc/callback          OIDC callback
 *
 * The tenant (protocol + IdP) is chosen per request from Property Manager
 * variables; see core/tenant.js.
 */

import { createResponse } from 'create-response';
import { logger } from 'log';
import config from './config.js';
import { parseForm, xmlEscape } from './core/encoding.js';
import { ConfigError } from './core/errors.js';
import {
  applyIdentityHeaders,
  authRoute,
  decideUnauthenticated,
  isAuthPath,
  isProtectedPath,
  sanitizeReturnTo,
  stripIdentityHeaders,
} from './core/http.js';
import { authorize } from './core/identity-config.js';
import { effectiveConfig } from './core/runtime-config.js';
import {
  clearSessionCookie,
  clearStateCookie,
  createSessionCookie,
  loadContext,
  readLoginState,
  readSession,
  serializeStateCookie,
  startLogin,
} from './core/session.js';
import { consumeOnce } from './core/replay.js';
import { PROTOCOLS } from './protocols/index.js';

const NO_STORE = ['no-store'];

/** Log a configuration problem and map it to [status, public message]. Rethrows other errors. */
function configFailure(e) {
  if (!(e instanceof ConfigError)) throw e;
  logger.log(`auth config error: ${e.message}`);
  return e.status === 503
    ? [503, 'Authentication is temporarily unavailable']
    : [500, 'Authentication is misconfigured'];
}

function setResponseProviderBypass(request, bypass) {
  try {
    request.setVariable(config.variables.bypassResponseProvider, bypass ? 'true' : 'false');
  } catch (e) {
    // Variable not defined on the property (its initial value should be "true").
    logger.log(`auth could not set ${config.variables.bypassResponseProvider}: ${e.message}`);
  }
}

// ---------------------------------------------------------------- onClientRequest

export async function onClientRequest(request) {
  stripIdentityHeaders(request, config);

  const fail = (e) => {
    const [status, message] = configFailure(e);
    request.respondWith(status, { 'Cache-Control': NO_STORE }, message);
  };

  // Settings from config.js plus any property-variable overrides (invalid overrides fail closed).
  let cfg;
  try {
    cfg = effectiveConfig(request, config);
  } catch (e) {
    fail(e);
    return;
  }

  const auth = isAuthPath(request.path, cfg);
  setResponseProviderBypass(request, !auth);
  if (auth) return; // served by responseProvider

  if (!isProtectedPath(request.path, cfg)) return;

  let ctx;
  try {
    ctx = loadContext(request, cfg);
  } catch (e) {
    fail(e);
    return;
  }

  // Valid session: no tenant config (and no EdgeKV read) needed.
  const session = await readSession(request, ctx);
  if (session) {
    applyIdentityHeaders(request, session, cfg);
    return;
  }

  const action = decideUnauthenticated(request, cfg.unauthenticated);
  if (action === 'pass') return; // CORS preflight, when the property allows it
  if (action === 'status') {
    request.respondWith(401, { 'Cache-Control': NO_STORE }, 'Authentication required');
    return;
  }

  let login;
  try {
    login = await startLogin(ctx, request.url);
  } catch (e) {
    fail(e);
    return;
  }
  // The state cookie is not set here: a Set-Cookie on a response built in onClientRequest
  // can be dropped by the edge's cookie policy. Hand the token to onClientResponse instead.
  const headers = { Location: [login.location], 'Cache-Control': NO_STORE };
  try {
    request.setVariable(config.variables.pendingStateCookie, login.stateToken);
  } catch (e) {
    // Variable not declared in the property (or too long): set the cookie directly. The edge
    // may drop it; the log line says why sign-in would then fail with "no pending login state".
    logger.log(`auth: cannot set ${config.variables.pendingStateCookie} (${e && e.message ? e.message : e}); setting the state cookie on the redirect`);
    headers['Set-Cookie'] = [serializeStateCookie(cfg, login.stateToken)];
  }
  request.respondWith(302, headers, '');
}

// ---------------------------------------------------------------- onClientResponse

const TOKEN_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

/** Sets the login-state cookie for a redirect built by onClientRequest; does nothing otherwise. */
export function onClientResponse(request, response) {
  const token = (request.getVariable(config.variables.pendingStateCookie) || '').trim();
  if (!token) return;
  if (!TOKEN_SHAPE.test(token)) {
    logger.log('auth: ignoring malformed pending state token');
    return;
  }
  let cfg;
  try {
    cfg = effectiveConfig(request, config);
  } catch (e) {
    logger.log(`auth config error: ${e.message}`);
    return;
  }
  response.addHeader('Set-Cookie', serializeStateCookie(cfg, token));
}

// ---------------------------------------------------------------- responseProvider

function html(status, title, message, extraHeaders = {}) {
  const body = `<!doctype html><meta charset="utf-8"><title>${xmlEscape(title)}</title>` +
    `<h1>${xmlEscape(title)}</h1><p>${message}</p>`;
  return createResponse(status, { 'Content-Type': ['text/html; charset=utf-8'], 'Cache-Control': NO_STORE, ...extraHeaders }, body);
}

function redirect(location, setCookies = []) {
  return createResponse(302, { Location: [location], 'Set-Cookie': setCookies, 'Cache-Control': NO_STORE }, '');
}

const configErrorPage = (e) => {
  const [status, message] = configFailure(e);
  return html(status, 'Sign-in unavailable', `${xmlEscape(message)}.`);
};

async function readCallbackParams(request, cfg) {
  if (request.method === 'GET') return parseForm(request.query || '');
  const contentType = (request.getHeader('Content-Type') || [''])[0].toLowerCase();
  if (!contentType.startsWith('application/x-www-form-urlencoded')) throw new Error('unexpected content type');
  const body = await request.text();
  if (body.length > cfg.security.maxCallbackBytes) throw new Error('callback body too large');
  return parseForm(body);
}

async function handleCallback(request, ctx, tenant, protocol) {
  const cfg = ctx.config;
  const clearState = clearStateCookie(cfg);
  const fail = (reason) => {
    logger.log(`auth rejected ${tenant.protocol} callback: ${reason}`);
    return html(403, 'Sign-in failed', `We could not verify your sign-in. <a href="${xmlEscape(cfg.paths.pathPrefix)}/login">Try again</a>.`, {
      'Set-Cookie': [clearState],
    });
  };

  let params;
  try {
    params = await readCallbackParams(request, cfg);
  } catch (e) {
    return fail(`malformed callback: ${e.message}`);
  }

  const state = await readLoginState(request, ctx);
  if (state && state.p !== tenant.protocol) return fail('login state is for a different protocol');
  const relayState = params.get(protocol.relayStateParam) ?? null;
  if (state && relayState !== state.rs) return fail('state/RelayState does not match login state');
  if (!state && !protocol.allowsUnsolicited(tenant)) return fail('no pending login state');

  let identity;
  try {
    identity = await protocol.handleCallback(params, ctx, tenant, state, request.method);
    authorize(identity, tenant); // the tenant's authorization rules, if any
    // Validated bearer artifacts (SAML assertion, form_post ID token) are single-use.
    if (identity.replay) await consumeOnce(ctx, tenant, identity.replay, { unsolicited: identity.unsolicited });
  } catch (e) {
    if (e instanceof ConfigError) return configErrorPage(e);
    return fail(`${e.name}: ${e.message}`);
  }

  let sessionCookie;
  try {
    sessionCookie = await createSessionCookie(identity, ctx, tenant);
  } catch (e) {
    return configErrorPage(e);
  }
  logger.log(`auth ${tenant.protocol} login ok`);
  return redirect(state ? state.rt : sanitizeReturnTo(relayState), [sessionCookie, clearState]);
}

export async function responseProvider(request) {
  let cfg;
  try {
    cfg = effectiveConfig(request, config);
  } catch (e) {
    return configErrorPage(e);
  }
  if (!isAuthPath(request.path, cfg)) {
    // Unreachable unless PMUSER_BYPASS_EW_RP_EVENT is misconfigured.
    logger.log(`auth responseProvider invoked for ${request.path}; check ${config.variables.bypassResponseProvider}`);
    return html(500, 'Configuration error', 'Request was routed to the authentication handler unexpectedly.');
  }
  const route = authRoute(request.path, cfg);
  const method = request.method;

  // Logout needs no tenant configuration.
  if (route === 'logout' && (method === 'GET' || method === 'POST')) {
    return redirect(sanitizeReturnTo(cfg.afterLogoutUrl), [clearSessionCookie(cfg)]);
  }

  let ctx;
  let tenant;
  try {
    ctx = loadContext(request, cfg);
    if (route === 'login' && method === 'GET') {
      const { location, stateToken } = await startLogin(ctx, parseForm(request.query || '').get('returnTo'));
      return redirect(location, [serializeStateCookie(cfg, stateToken)]);
    }
    tenant = await ctx.getTenant();
  } catch (e) {
    return configErrorPage(e);
  }

  const protocol = PROTOCOLS[tenant.protocol];
  const spec = protocol.routes[route];
  if (!spec) return html(404, 'Not found', 'Unknown authentication endpoint.');
  if (!spec.methods.includes(method)) {
    return html(405, 'Method not allowed', 'Method not allowed.', { Allow: [spec.methods.join(', ')] });
  }
  if (spec.callback) return handleCallback(request, ctx, tenant, protocol);
  const res = spec.handle(ctx, tenant);
  return createResponse(res.status, res.headers, res.body);
}

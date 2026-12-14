/**
 * Per-request settings: config.js supplies the defaults, and optional Property Manager variables
 * override some of them (so each property or hostname can differ without rebuilding the bundle).
 * Every override is validated; an invalid value is a ConfigError, so a typo fails closed.
 */

import { ConfigError } from './errors.js';
import { readVariable, sanitizeReturnTo, variableLabel } from './http.js';

const PATH_PREFIX_RE = /^\/[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/;
const COOKIE_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/; // RFC 6265 token
const DOMAIN_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/;
const COOKIE_PATH_RE = /^\/[A-Za-z0-9._~!$&'()*+=:@/%-]*$/;
const BASE_URL_RE = /^https:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?$/;
const STATUS_PATH_RE = /^\/[^\s,]*$/;

/** Derived configs are reused: the same override values (and host) give the same result. */
const derived = new Map();
const MAX_DERIVED = 64;

function oneOf(label, value, options) {
  if (!options.includes(value)) throw new ConfigError(`${label} must be one of ${options.join(', ')}`);
  return value;
}

/**
 * @param request  EdgeWorkers request (reads variables, and the host to check a cookie Domain)
 * @param base     config.js
 * @returns the base config itself when no override is set, else a derived copy
 */
export function effectiveConfig(request, base) {
  const v = base.variables;
  const raw = {
    pathPrefix: readVariable(request, v.pathPrefix),
    cookieName: readVariable(request, v.sessionCookieName),
    stateCookieName: readVariable(request, v.stateCookieName),
    cookieDomain: readVariable(request, v.cookieDomain),
    cookiePath: readVariable(request, v.cookiePath),
    sameSite: readVariable(request, v.cookieSameSite),
    baseUrl: readVariable(request, v.baseUrl),
    afterLogoutUrl: readVariable(request, v.afterLogoutUrl),
    mode: readVariable(request, v.unauthenticatedMode),
    json: readVariable(request, v.unauthenticatedJson),
    statusPaths: readVariable(request, v.unauthenticatedPaths),
    cors: readVariable(request, v.corsPreflight),
  };
  if (Object.values(raw).every((x) => x === '')) return base;

  const key = JSON.stringify([raw, request.host]);
  const hit = derived.get(key);
  if (hit) return hit;

  const out = {
    ...base,
    paths: { ...base.paths },
    session: { ...base.session },
    unauthenticated: { ...base.unauthenticated },
  };

  if (raw.pathPrefix) {
    if (!PATH_PREFIX_RE.test(raw.pathPrefix)) {
      throw new ConfigError(`${variableLabel(v.pathPrefix)} must be a path such as /auth, without a trailing slash`);
    }
    out.paths.pathPrefix = raw.pathPrefix;
  }
  if (raw.cookieName) {
    if (!COOKIE_NAME_RE.test(raw.cookieName)) throw new ConfigError(`${variableLabel(v.sessionCookieName)} is not a valid cookie name`);
    out.session.cookieName = raw.cookieName;
  }
  if (raw.stateCookieName) {
    if (!COOKIE_NAME_RE.test(raw.stateCookieName)) throw new ConfigError(`${variableLabel(v.stateCookieName)} is not a valid cookie name`);
    out.session.stateCookieName = raw.stateCookieName;
  }
  if (raw.cookieDomain) {
    const domain = raw.cookieDomain.replace(/^\./, '').toLowerCase();
    const host = String(request.host || '').replace(/:\d+$/, '').toLowerCase();
    if (!DOMAIN_RE.test(domain)) throw new ConfigError(`${variableLabel(v.cookieDomain)} must be a domain such as example.com`);
    if (host !== domain && !host.endsWith(`.${domain}`)) {
      throw new ConfigError(`${variableLabel(v.cookieDomain)} (${domain}) must be the request host or a parent of it`);
    }
    out.session.cookieDomain = domain;
  }
  if (raw.cookiePath) {
    if (!COOKIE_PATH_RE.test(raw.cookiePath)) throw new ConfigError(`${variableLabel(v.cookiePath)} must be a path such as /`);
    out.session.cookiePath = raw.cookiePath;
  }
  if (raw.sameSite) {
    const canonical = { lax: 'Lax', strict: 'Strict', none: 'None' }[raw.sameSite.toLowerCase()];
    if (!canonical) throw new ConfigError(`${variableLabel(v.cookieSameSite)} must be Lax, Strict or None`);
    out.session.sameSite = canonical;
  }
  if (raw.baseUrl) {
    if (!BASE_URL_RE.test(raw.baseUrl)) throw new ConfigError(`${variableLabel(v.baseUrl)} must be an https origin such as https://www.example.com`);
    out.baseUrl = raw.baseUrl;
  }
  if (raw.afterLogoutUrl) {
    if (sanitizeReturnTo(raw.afterLogoutUrl) !== raw.afterLogoutUrl) {
      throw new ConfigError(`${variableLabel(v.afterLogoutUrl)} must be a local path such as /`);
    }
    out.afterLogoutUrl = raw.afterLogoutUrl;
  }
  if (raw.mode) out.unauthenticated.mode = oneOf(variableLabel(v.unauthenticatedMode), raw.mode, ['redirect', 'status']);
  if (raw.json) out.unauthenticated.jsonRequests = oneOf(variableLabel(v.unauthenticatedJson), raw.json, ['redirect', 'status']);
  if (raw.cors) out.unauthenticated.corsPreflight = oneOf(variableLabel(v.corsPreflight), raw.cors, ['deny', 'pass']);
  if (raw.statusPaths) {
    const paths = raw.statusPaths.split(',').map((p) => p.trim()).filter(Boolean);
    if (paths.length === 0 || !paths.every((p) => STATUS_PATH_RE.test(p))) {
      throw new ConfigError(`${variableLabel(v.unauthenticatedPaths)} must be comma-separated path prefixes such as /api/`);
    }
    out.unauthenticated.statusPaths = paths;
  }

  const { cookieName, stateCookieName, cookieDomain, cookiePath } = out.session;
  if (cookieName === stateCookieName) throw new ConfigError('The session and state cookies need different names');
  for (const name of [cookieName, stateCookieName]) {
    if (name.startsWith('__Host-') && (cookieDomain || cookiePath !== '/')) {
      throw new ConfigError(`Cookie ${name} uses the __Host- prefix, which forbids a Domain and requires Path=/: rename the cookie`);
    }
  }

  if (derived.size >= MAX_DERIVED) derived.clear();
  const frozen = Object.freeze(out);
  derived.set(key, frozen);
  return frozen;
}

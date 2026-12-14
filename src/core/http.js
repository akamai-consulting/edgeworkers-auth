/** Cookies, paths, redirects and identity headers. */

// ---------------------------------------------------------------- cookies

export function getCookie(request, name) {
  for (const header of request.getHeader('Cookie') || []) {
    for (const part of header.split(';')) {
      const eq = part.indexOf('=');
      if (eq !== -1 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
    }
  }
  return null;
}

export function serializeCookie(name, value, { maxAge, sameSite = 'Lax', domain = null, path = '/' }) {
  return `${name}=${value}; Path=${path};${domain ? ` Domain=${domain};` : ''} Secure; HttpOnly; SameSite=${sameSite}; Max-Age=${maxAge}`;
}

/** Expires a cookie. Domain and Path must match the ones it was set with. */
export const clearCookie = (name, opts = {}) => serializeCookie(name, '', { ...opts, maxAge: 0 });

// ---------------------------------------------------------------- variables

/** First non-empty value among one or more Property Manager variable names. */
export function readVariable(request, names) {
  for (const name of Array.isArray(names) ? names : [names]) {
    const v = (request.getVariable(name) || '').trim();
    if (v) return v;
  }
  return '';
}

export const variableLabel = (names) => (Array.isArray(names) ? names[0] : names);

// ---------------------------------------------------------------- paths

/**
 * Map a request path to an auth route name ('login', 'logout', 'saml/acs',
 * 'oidc/callback', ...) or null. Legacy '/saml/<x>' paths map to 'saml/<x>'
 * (and '/saml/login|logout' to 'login|logout') for SAML-only deployments that
 * registered the original endpoints with their IdP.
 */
export function authRoute(path, config) {
  const { pathPrefix, legacySamlPrefix } = config.paths;
  if (path.startsWith(`${pathPrefix}/`)) return path.slice(pathPrefix.length + 1) || null;
  if (legacySamlPrefix && path.startsWith(`${legacySamlPrefix}/`)) {
    const rest = path.slice(legacySamlPrefix.length + 1);
    return rest === 'login' || rest === 'logout' ? rest : `saml/${rest}`;
  }
  return null;
}

export function isAuthPath(path, config) {
  const { pathPrefix, legacySamlPrefix } = config.paths;
  return path === pathPrefix || path.startsWith(`${pathPrefix}/`) ||
    (!!legacySamlPrefix && (path === legacySamlPrefix || path.startsWith(`${legacySamlPrefix}/`)));
}

export function isProtectedPath(path, config) {
  const { include = ['/'], exclude = [] } = config.protect;
  if (isAuthPath(path, config)) return false;
  if (exclude.some((p) => path.startsWith(p))) return false;
  return include.some((p) => path.startsWith(p));
}

/** Only allow local, path-absolute redirect targets (no open redirects). */
export function sanitizeReturnTo(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') ||
      value.includes('\\') || /[\u0000-\u001f\u007f]/.test(value) || value.length > 2048) {
    return '/';
  }
  return value;
}

// ---------------------------------------------------------------- identity headers

function identityHeaderNames(config) {
  return [config.headers.user, ...Object.values(config.headers.attributes || {})].filter(Boolean);
}

const startsWithPrefix = (name, prefixes) => {
  const lower = name.toLowerCase();
  return prefixes.some((p) => lower.startsWith(p.toLowerCase()));
};

/**
 * Header-safe value encoding. Values made only of "safe" characters pass
 * through; anything else is percent-encoded, so origins can always apply
 * decodeURIComponent() to each comma-separated element.
 */
export function headerValue(v) {
  return /^[A-Za-z0-9 ._@+=:/-]*$/.test(v) ? v : encodeURIComponent(v);
}

/**
 * Remove any client-supplied identity headers (anti-spoofing): the configured names, and every
 * header starting with one of headers.stripPrefixes, which also covers per-tenant header names.
 */
export function stripIdentityHeaders(request, config) {
  for (const h of identityHeaderNames(config)) request.removeHeader(h);
  const prefixes = config.headers.stripPrefixes || [];
  if (prefixes.length === 0) return;
  for (const name of Object.keys(request.getHeaders())) {
    if (startsWithPrefix(name, prefixes)) request.removeHeader(name);
  }
}

/**
 * Resolve the headers to forward for a login, per the tenant's header map. The result is stored in
 * the session cookie, so authenticated requests need no tenant lookup.
 * @returns {Record<string,string>} header name -> encoded value
 */
export function identityHeadersFor(identity, headerMap) {
  const out = {};
  if (headerMap.user) out[headerMap.user] = headerValue(identity.sub);
  for (const [attr, header] of Object.entries(headerMap.attributes)) {
    const values = identity.attrs?.[attr];
    if (values && values.length) out[header] = values.map(headerValue).join(',');
  }
  return out;
}

/** Set the identity headers stored in a session. Names outside the strip prefixes are ignored. */
export function applyIdentityHeaders(request, session, config) {
  const prefixes = config.headers.stripPrefixes || [];
  for (const [name, value] of Object.entries(session.hdrs || {})) {
    if (prefixes.length === 0 || startsWithPrefix(name, prefixes)) request.setHeader(name, value);
  }
}

export { startsWithPrefix };

// ---------------------------------------------------------------- unauthenticated requests

function wantsJson(request) {
  const requestedWith = (request.getHeader('X-Requested-With') || [''])[0].toLowerCase();
  if (requestedWith === 'xmlhttprequest') return true;
  const accept = (request.getHeader('Accept') || ['']).join(',').toLowerCase();
  return accept.includes('application/json') && !accept.includes('text/html');
}

/**
 * What to do with a request that has no valid session: 'redirect' to the IdP, answer
 * 'status' (401), or 'pass' it to origin (CORS preflight only).
 */
export function decideUnauthenticated(request, un) {
  if (un.corsPreflight === 'pass' && request.method === 'OPTIONS' &&
      request.getHeader('Access-Control-Request-Method') && request.getHeader('Origin')) {
    return 'pass';
  }
  if (request.method !== 'GET' && request.method !== 'HEAD') return 'status';
  if (un.mode === 'status') return 'status';
  if (un.statusPaths.some((p) => request.path.startsWith(p))) return 'status';
  if (un.jsonRequests === 'status' && wantsJson(request)) return 'status';
  return 'redirect';
}

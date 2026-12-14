/**
 * Per-tenant identity settings:
 *   "headers":       which headers carry the identity to the origin
 *   "authorization": who may sign in once the IdP has authenticated them
 * Unknown keys and invalid values are rejected (a typo must not silently weaken a tenant).
 */

import { AuthError, ConfigError } from './errors.js';
import { startsWithPrefix } from './http.js';

const HEADER_NAME_RE = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

// ---------------------------------------------------------------- headers

/**
 * Tenant "headers" override config.headers. `attributes` replaces the global map rather than
 * merging with it. Names must start with a headers.stripPrefixes entry, so the edge always strips
 * client-supplied copies.
 */
export function resolveHeaders(data, config, source) {
  const defaults = config.headers;
  const given = data.headers ?? {};
  if (!isObject(given)) throw new ConfigError(`${source}: headers must be an object`);
  for (const key of Object.keys(given)) {
    if (key !== 'user' && key !== 'attributes') throw new ConfigError(`${source}: unknown headers setting "${key}"`);
  }
  const prefixes = defaults.stripPrefixes || [];
  const check = (name, what) => {
    if (typeof name !== 'string' || !HEADER_NAME_RE.test(name)) throw new ConfigError(`${source}: ${what} is not a valid header name`);
    if (prefixes.length > 0 && !startsWithPrefix(name, prefixes)) {
      throw new ConfigError(`${source}: ${what} (${name}) must start with ${prefixes.join(' or ')}, so client-supplied copies are stripped`);
    }
    return name;
  };

  let user = defaults.user || null;
  if ('user' in given) user = given.user === null || given.user === '' ? null : check(given.user, 'headers.user');
  else if (user) check(user, 'the default user header');

  const attributes = {};
  const source_ = 'attributes' in given ? given.attributes : defaults.attributes || {};
  if (!isObject(source_)) throw new ConfigError(`${source}: headers.attributes must map attribute names to header names`);
  for (const [attr, header] of Object.entries(source_)) {
    attributes[attr] = check(header, `headers.attributes.${attr}`);
  }
  return Object.freeze({ user, attributes: Object.freeze(attributes) });
}

// ---------------------------------------------------------------- authorization

const AUTHORIZATION_KEYS = ['allowedEmailDomains', 'emailClaim', 'requireEmailVerified', 'requireClaims'];
const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

export function resolveAuthorization(data, protocolName, source) {
  const given = data.authorization;
  if (given === undefined) return null;
  if (!isObject(given)) throw new ConfigError(`${source}: authorization must be an object`);
  for (const key of Object.keys(given)) {
    if (!AUTHORIZATION_KEYS.includes(key)) throw new ConfigError(`${source}: unknown authorization setting "${key}"`);
  }
  const out = { allowedEmailDomains: null, emailClaim: 'email', requireEmailVerified: false, requireClaims: {} };

  if (given.allowedEmailDomains !== undefined) {
    const list = given.allowedEmailDomains;
    if (!Array.isArray(list) || list.length === 0 || !list.every((d) => typeof d === 'string' && DOMAIN_RE.test(d.toLowerCase()))) {
      throw new ConfigError(`${source}: authorization.allowedEmailDomains must be a non-empty array of domains such as "example.com"`);
    }
    out.allowedEmailDomains = Object.freeze(list.map((d) => d.toLowerCase()));
  }
  if (given.emailClaim !== undefined) {
    if (typeof given.emailClaim !== 'string' || given.emailClaim === '') throw new ConfigError(`${source}: authorization.emailClaim must be a non-empty string`);
    out.emailClaim = given.emailClaim;
  }
  if (given.requireEmailVerified !== undefined) {
    if (typeof given.requireEmailVerified !== 'boolean') throw new ConfigError(`${source}: authorization.requireEmailVerified must be true or false`);
    if (given.requireEmailVerified && protocolName !== 'oidc') throw new ConfigError(`${source}: authorization.requireEmailVerified applies to OIDC only`);
    out.requireEmailVerified = given.requireEmailVerified;
  }
  if (given.requireClaims !== undefined) {
    const rc = given.requireClaims;
    if (!isObject(rc) || Object.keys(rc).length === 0) throw new ConfigError(`${source}: authorization.requireClaims must be a non-empty object`);
    for (const [name, values] of Object.entries(rc)) {
      if (!Array.isArray(values) || values.length === 0 || !values.every((x) => typeof x === 'string' && x !== '')) {
        throw new ConfigError(`${source}: authorization.requireClaims.${name} must be a non-empty array of strings`);
      }
      out.requireClaims[name] = Object.freeze([...values]);
    }
    Object.freeze(out.requireClaims);
  }
  return Object.freeze(out);
}

/**
 * Check an authenticated identity against the tenant's authorization rules; every configured rule
 * must pass. Throws AuthError (the sign-in is rejected with 403). Reasons never include the
 * user's values, because they are logged.
 */
export function authorize(identity, tenant) {
  const rules = tenant.authorization;
  if (!rules) return;
  const attrs = identity.attrs || {};

  if (rules.requireEmailVerified && attrs.email_verified?.[0] !== 'true') {
    throw new AuthError('not authorized: email is not verified');
  }
  if (rules.allowedEmailDomains) {
    let email = attrs[rules.emailClaim]?.[0];
    // SAML: the NameID is often the email address.
    if (!email && tenant.protocol === 'saml' && String(identity.sub).includes('@')) email = identity.sub;
    const at = typeof email === 'string' ? email.lastIndexOf('@') : -1;
    if (at < 1 || !rules.allowedEmailDomains.includes(email.slice(at + 1).toLowerCase())) {
      throw new AuthError('not authorized: email domain is not allowed');
    }
  }
  for (const [name, wanted] of Object.entries(rules.requireClaims)) {
    const have = attrs[name] || [];
    if (!wanted.some((w) => have.includes(w))) throw new AuthError(`not authorized: ${name} lacks a required value`);
  }
}

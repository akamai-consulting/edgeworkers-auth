/**
 * Per-tenant security settings: config.tenantDefaults supplies defaults
 * (common + per protocol); a tenant's "security" object overrides them.
 * Unknown keys and invalid values are rejected so a typo can never silently
 * weaken a tenant.
 */

import { ConfigError } from './errors.js';

const fail = (msg) => {
  throw new Error(msg);
};

export const validators = {
  bool: (v) => (typeof v === 'boolean' ? v : fail('must be true or false')),
  int: (min, max) => (v) => (Number.isInteger(v) && v >= min && v <= max ? v : fail(`must be an integer ${min}..${max}`)),
  oneOf: (...options) => (v) => (options.includes(v) ? v : fail(`must be one of ${options.map((o) => JSON.stringify(o)).join(', ')}`)),
  nullable: (inner) => (v) => (v === null ? null : inner(v)),
  stringList: ({ allowed, nonEmpty = true } = {}) => (v) => {
    if (!Array.isArray(v) || (nonEmpty && v.length === 0)) fail(nonEmpty ? 'must be a non-empty array' : 'must be an array');
    for (const s of v) {
      if (typeof s !== 'string' || !/^\S+$/.test(s)) fail('must contain non-empty strings without spaces');
      if (allowed && !allowed.includes(s)) fail(`may only contain ${allowed.join(', ')}`);
    }
    return Object.freeze([...v]);
  },
};

const { bool, int, oneOf } = validators;

/** Settings every tenant has, regardless of protocol. */
export const COMMON_SECURITY_SCHEMA = {
  clockSkewSeconds: int(0, 600),
  sessionTtlSeconds: int(60, 7 * 24 * 3600),
  // auto: use the replay cache if configured (required when the tenant accepts unsolicited logins)
  replayCache: oneOf('auto', 'required', 'off'),
  // What to do when the replay cache (EdgeKV) cannot be reached.
  replayCacheFailure: oneOf('closed', 'open'),
};

/**
 * @param {object} data           tenant JSON
 * @param {string} protocolName
 * @param {object} protocol       protocol module (securitySchema)
 * @param {object} config
 * @param {string} source         label for error messages
 */
export function resolveSecurity(data, protocolName, protocol, config, source) {
  const schema = { ...COMMON_SECURITY_SCHEMA, ...protocol.securitySchema };
  const overrides = data.security ?? {};
  if (typeof overrides !== 'object' || overrides === null || Array.isArray(overrides)) {
    throw new ConfigError(`${source}: security must be an object`);
  }
  for (const key of Object.keys(overrides)) {
    if (!(key in schema)) throw new ConfigError(`${source}: unknown security setting "${key}" for ${protocolName}`);
  }
  const merged = { ...config.tenantDefaults.security, ...config.tenantDefaults[protocolName], ...overrides };
  const out = {};
  for (const [key, validate] of Object.entries(schema)) {
    try {
      out[key] = validate(merged[key]);
    } catch (e) {
      throw new ConfigError(`${source}: security.${key} ${e.message}`);
    }
  }
  return Object.freeze(out);
}

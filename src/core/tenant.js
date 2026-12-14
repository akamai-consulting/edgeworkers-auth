/**
 * Tenant (IdP) configuration, selected per request by Property Manager
 * variables so one EdgeWorker serves many tenants, protocols and IdPs:
 *
 *  1. EdgeKV reference — PMUSER_AUTH_IDP_EKV = "group/item" | "namespace/group/item"
 *  2. Inline JSON      — PMUSER_AUTH_IDP_JSON = same JSON as an EdgeKV item
 *  3. Legacy SAML vars — PMUSER_SAML_IDP_ENTITY_ID / _SSO_URL / _CERT
 *
 * Config JSON: { "protocol": "saml" | "oidc", ...protocol fields }.
 * Loading is lazy (only login start and callbacks need it) and cached in the
 * EdgeWorkers lru-cache.
 */

import { LRUCache } from 'lru-cache';
import { EdgeKV } from '../edgekv.js';
import { ConfigError } from './errors.js';
import { readVariable, variableLabel } from './http.js';
import { PROTOCOLS } from '../protocols/index.js';
import { resolveSecurity } from './settings.js';
import { resolveAuthorization, resolveHeaders } from './identity-config.js';

const REF_RE = /^(?:([A-Za-z0-9_-]{1,32})\/)?([A-Za-z0-9_-]{1,128})\/([A-Za-z0-9_-]{1,512})$/;

/*
 * Parsed tenant configs, shared by all requests handled by this EdgeWorker
 * instance. Values are frozen and stored by reference, so parsed keys are
 * reused across requests. fetch() coalesces concurrent misses; rejected loads
 * are not cached. Created on first use because sizing comes from config.
 */
let tenantCache = null;

function getCache(config) {
  tenantCache ??= new LRUCache({
    max: config.tenants.cacheMaxEntries,
    ttl: config.tenants.cacheTtlSeconds * 1000,
    fetchMethod: (_key, _stale, { context }) => context(),
  });
  return tenantCache;
}

const cached = (config, key, loader) => getCache(config).fetch(key, { context: loader });

/** Exposed for tests. */
export const getTenantCache = () => tenantCache;
export const clearTenantCache = () => tenantCache?.clear();

const COMMON_KEYS = new Set(['protocol', 'security', 'description', 'headers', 'authorization']);

/** Validate tenant JSON: protocol fields, then per-tenant security, header and authorization settings. */
export function normalizeTenant(data, source, config, { allowSecrets = false } = {}) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new ConfigError(`${source}: config must be a JSON object`);
  // Secrets (OIDC clientSecret) may only come from EdgeKV: an inline property variable is
  // visible in the property and in rule-tree exports, and would end up in cache keys.
  if (!allowSecrets && 'clientSecret' in data) {
    throw new ConfigError(`${source}: clientSecret is only accepted in an EdgeKV tenant item (use ${variableLabel(config.variables.oidcClientSecret)} instead)`);
  }
  const name = data.protocol ?? 'saml';
  const protocol = PROTOCOLS[name];
  if (!protocol) throw new ConfigError(`${source}: unsupported protocol ${JSON.stringify(name)}`);
  for (const key of Object.keys(data)) {
    if (!COMMON_KEYS.has(key) && !protocol.configKeys.includes(key)) {
      throw new ConfigError(`${source}: unknown ${name} setting "${key}"`);
    }
  }
  const security = resolveSecurity(data, name, protocol, config, source);
  return Object.freeze({
    ...protocol.normalizeConfig(data, source, config),
    protocol: name,
    security,
    headers: resolveHeaders(data, config, source),
    authorization: resolveAuthorization(data, name, source),
  });
}

/**
 * Determine the tenant source for this request without any I/O.
 * Returns { id, load() }: `id` identifies the tenant binding (sessions and
 * login state are bound to it); `load` resolves the normalised config.
 */
export function resolveTenantSource(request, config) {
  const v = config.variables;

  const ref = readVariable(request, v.idpEdgeKV);
  if (ref) {
    const m = REF_RE.exec(ref);
    if (!m) throw new ConfigError(`${variableLabel(v.idpEdgeKV)} must be "group/item" or "namespace/group/item"`);
    const ekv = config.tenants.edgekv;
    const namespace = m[1] || ekv.defaultNamespace;
    const [, , group, item] = m;
    const id = `ekv:${namespace}/${group}/${item}`;
    return {
      id,
      load: () => cached(config, id, async () => {
        let data;
        try {
          const kv = new EdgeKV({ namespace, group, num_retries_on_timeout: ekv.retriesOnTimeout });
          data = await kv.getJson({ item, timeout: ekv.timeoutMs });
        } catch (e) {
          const detail = e && typeof e === 'object' && 'status' in e ? `status ${e.status}: ${e.body}` : String(e);
          throw new ConfigError(`EdgeKV read of ${namespace}/${group}/${item} failed (${detail})`, 503);
        }
        if (data === null || data === undefined) throw new ConfigError(`EdgeKV item ${namespace}/${group}/${item} not found`);
        return normalizeTenant(data, `EdgeKV ${namespace}/${group}/${item}`, config, { allowSecrets: true });
      }),
    };
  }

  const json = readVariable(request, v.idpJson);
  if (json) {
    const label = variableLabel(v.idpJson);
    let data;
    try {
      data = JSON.parse(json);
    } catch {
      throw new ConfigError(`${label} is not valid JSON`);
    }
    const identity = data && (data.entityId || data.issuer);
    if (typeof identity !== 'string' || !identity) throw new ConfigError(`${label}: entityId (SAML) or issuer (OIDC) is required`);
    return {
      id: `json:${data.protocol ?? 'saml'}:${identity}|${data.clientId ?? ''}`,
      // Keyed by the full value, so edits take effect immediately.
      load: () => cached(config, `json\n${json}`, async () => normalizeTenant(data, label, config)),
    };
  }

  const entityId = readVariable(request, v.samlEntityId);
  if (entityId) {
    const ssoUrl = readVariable(request, v.samlSsoUrl);
    const certificates = readVariable(request, v.samlCertificates);
    const legacy = config.paths.legacySamlPrefix;
    const data = {
      protocol: 'saml',
      entityId,
      ssoUrl,
      certificates,
      // Keep the endpoints these deployments registered with their IdP.
      ...(legacy ? { spEntityId: `${legacy}/metadata`, acsPath: `${legacy}/acs` } : {}),
    };
    return {
      id: `raw:${entityId}`,
      load: () => cached(config, `raw\n${entityId}\n${ssoUrl}\n${certificates}`, async () => normalizeTenant(data, 'SAML IdP variables', config)),
    };
  }

  throw new ConfigError(
    `No IdP configured: set ${variableLabel(v.idpEdgeKV)}, ${variableLabel(v.idpJson)}, or ${variableLabel(v.samlEntityId)} (+ SSO URL and certificate)`,
  );
}

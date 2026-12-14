/**
 * Server-to-server calls to an IdP (OIDC discovery, JWKS, token endpoint).
 *
 * EdgeWorkers httpRequest() can only reach hostnames served by Akamai, so each
 * tenant may supply a "backchannel" map from IdP URL prefixes to Akamai-served
 * proxy URLs, e.g.
 *   { "https://oauth2.googleapis.com": "https://idp-proxy.example.com/google-oauth2" }
 * turns https://oauth2.googleapis.com/token into
 *   https://idp-proxy.example.com/google-oauth2/token
 * URLs without a matching prefix are requested directly.
 */

import { httpRequest } from 'http-request';
import { ConfigError } from './errors.js';

const trimSlash = (s) => s.replace(/\/+$/, '');

export function mapBackchannelUrl(url, map) {
  let best = null;
  for (const prefix of Object.keys(map || {})) {
    const p = trimSlash(prefix);
    if ((url === p || url.startsWith(`${p}/`) || url.startsWith(`${p}?`)) && (!best || p.length > best.length)) best = p;
  }
  if (best === null) return url;
  const target = Object.entries(map).find(([k]) => trimSlash(k) === best)[1];
  return trimSlash(target) + url.slice(best.length);
}

/** Validate a backchannel map from tenant config. */
export function normalizeBackchannel(map, source) {
  if (map === undefined || map === null) return null;
  if (typeof map !== 'object' || Array.isArray(map)) throw new ConfigError(`${source}: backchannel must be an object`);
  const out = {};
  for (const [from, to] of Object.entries(map)) {
    if (!/^https:\/\/[^\s/]+(\/\S*)?$/.test(from) || typeof to !== 'string' || !/^https:\/\/[^\s/]+(\/\S*)?$/.test(to)) {
      throw new ConfigError(`${source}: backchannel entries must map https URL prefixes to https URLs`);
    }
    out[from] = to;
  }
  return Object.freeze(out);
}

/**
 * @returns {Promise<{ status: number, json: any }>} parsed JSON body (null if not JSON)
 * Network/timeouts throw ConfigError(503).
 */
export async function backchannelJson(url, backchannel, { method = 'GET', headers = {}, body, timeoutMs }) {
  const target = mapBackchannelUrl(url, backchannel);
  let res;
  let text;
  try {
    res = await httpRequest(target, { method, headers: { Accept: 'application/json', ...headers }, body, timeout: timeoutMs });
    text = await res.text();
  } catch (e) {
    throw new ConfigError(`backchannel ${method} ${target} failed: ${e?.message ?? e}`, 503);
  }
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // leave null
  }
  return { status: res.status, json, target };
}

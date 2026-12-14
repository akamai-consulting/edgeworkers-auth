/**
 * Optional replay cache for bearer artifacts (SAML assertions, OIDC
 * form_post ID tokens): each may be consumed once.
 *
 * Enabled per property by PMUSER_AUTH_REPLAY_EKV_NAMESPACE (and optionally
 * _GROUP). Checked only when a callback is consumed — never on ordinary
 * authenticated requests.
 *
 *  1. Local lru-cache: catches replays on the same EdgeWorker instance for free.
 *  2. EdgeKV: read, then write { exp }. EdgeKV is eventually consistent and
 *     read-then-write is not atomic, so a replay landing on another edge
 *     server within the propagation window can still succeed; this narrows
 *     the window rather than closing it.
 *
 * Entries carry their own expiry (the artifact's last acceptable instant);
 * expired entries are treated as absent. Set a namespace retention period so
 * EdgeKV purges old items.
 */

import { LRUCache } from 'lru-cache';
import { crypto } from 'crypto';
import { logger } from 'log';
import { EdgeKV } from '../edgekv.js';
import { AuthError, ConfigError } from './errors.js';
import { base64UrlEncode, utf8Encode } from './encoding.js';
import { readVariable, variableLabel } from './http.js';

const NAME_RE = /^[A-Za-z0-9_-]{1,32}$/;
const GROUP_RE = /^[A-Za-z0-9_-]{1,128}$/;
const MAX_TTL_MS = 24 * 60 * 60 * 1000; // lru-cache maximum

const seen = new LRUCache({ max: 10000 });

/** Exposed for tests. */
export const clearReplayCache = () => seen.clear();

/** Replay-cache location for this request, or null when not configured. */
export function replayStore(request, config) {
  const v = config.variables;
  const namespace = readVariable(request, v.replayNamespace);
  if (!namespace) return null;
  const group = readVariable(request, v.replayGroup) || config.replay.defaultGroup;
  if (!NAME_RE.test(namespace)) throw new ConfigError(`${variableLabel(v.replayNamespace)} is not a valid EdgeKV namespace`);
  if (!GROUP_RE.test(group)) throw new ConfigError(`${variableLabel(v.replayGroup)} is not a valid EdgeKV group`);
  return { namespace, group };
}

async function itemKey(ctx, kind, id) {
  const digest = await crypto.subtle.digest('SHA-256', utf8Encode(`${ctx.tenantId}\n${kind}\n${id}`));
  return base64UrlEncode(new Uint8Array(digest));
}

/**
 * Consume a bearer artifact once. Throws AuthError on replay, ConfigError when
 * the cache is required but missing or unavailable (and failure policy is closed).
 *
 * @param {{ kind: string, id: string, expiresAtMs: number }} artifact
 */
export async function consumeOnce(ctx, tenant, artifact, { unsolicited = false } = {}) {
  const { replayCache, replayCacheFailure } = tenant.security;
  if (replayCache === 'off') return;

  const store = replayStore(ctx.request, ctx.config);
  if (!store) {
    if (replayCache === 'required' || unsolicited) {
      throw new ConfigError(
        `replay cache required${unsolicited ? ' for unsolicited logins' : ''} but ${variableLabel(ctx.config.variables.replayNamespace)} is not set`,
      );
    }
    return; // optional feature, not configured
  }

  const now = Date.now();
  const ttl = Math.min(MAX_TTL_MS, artifact.expiresAtMs - now);
  if (ttl <= 0) return; // already unusable
  const key = await itemKey(ctx, artifact.kind, artifact.id);
  if (seen.has(key)) throw new AuthError(`${artifact.kind} replay detected`);

  const { namespace, group } = store;
  const kv = new EdgeKV({ namespace, group });
  const timeout = ctx.config.replay.timeoutMs;
  try {
    const existing = await kv.getJson({ item: key, timeout });
    if (existing && typeof existing.exp === 'number' && existing.exp * 1000 > now) {
      seen.set(key, true, { ttl });
      throw new AuthError(`${artifact.kind} replay detected`);
    }
    await kv.putJson({ item: key, value: { exp: Math.ceil(artifact.expiresAtMs / 1000) }, timeout });
  } catch (e) {
    if (e instanceof AuthError) throw e;
    const detail = e && typeof e === 'object' && 'status' in e ? `status ${e.status}: ${e.body}` : String(e);
    if (replayCacheFailure === 'closed') throw new ConfigError(`replay cache ${namespace}/${group} unavailable (${detail})`, 503);
    // Fail open: proceed without the shared check, but remember locally.
    logger.log(`auth replay cache unavailable, failing open: ${detail}`);
  }
  seen.set(key, true, { ttl });
}

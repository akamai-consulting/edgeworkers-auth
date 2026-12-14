/** HMAC-SHA256 signed tokens (cookie values) and random identifiers. */

import { crypto } from 'crypto';
import { base64Decode, base64UrlEncode, toHex, utf8Decode, utf8Encode } from './encoding.js';

const hmacKeys = new Map();

async function hmacKey(secret) {
  let key = hmacKeys.get(secret);
  if (!key) {
    key = await crypto.subtle.importKey('raw', utf8Encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
    if (hmacKeys.size >= 16) hmacKeys.clear();
    hmacKeys.set(secret, key);
  }
  return key;
}

/** base64url(JSON payload) + "." + base64url(HMAC) */
export async function signToken(payload, secret) {
  const body = base64UrlEncode(utf8Encode(JSON.stringify(payload)));
  const mac = await crypto.subtle.sign('HMAC', await hmacKey(secret), utf8Encode(body));
  return `${body}.${base64UrlEncode(new Uint8Array(mac))}`;
}

/**
 * Returns the payload if the token is authentic, unexpired and of `typ`; else null.
 * `secret` may be a list (current secret first, then previous ones): any may have signed it.
 */
export async function verifyToken(token, secret, typ, nowMs = Date.now()) {
  if (!token || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) return null;
  const [body, mac] = token.split('.');
  try {
    let ok = false;
    for (const s of Array.isArray(secret) ? secret : [secret]) {
      if (await crypto.subtle.verify('HMAC', await hmacKey(s), base64Decode(mac), utf8Encode(body))) {
        ok = true;
        break;
      }
    }
    if (!ok) return null;
    const payload = JSON.parse(utf8Decode(base64Decode(body)));
    if (payload.typ !== typ || typeof payload.exp !== 'number' || nowMs >= payload.exp * 1000) return null;
    return payload;
  } catch {
    return null;
  }
}

export const randomHex = (bytes) => toHex(crypto.getRandomValues(new Uint8Array(bytes)));
export const randomBase64Url = (bytes) => base64UrlEncode(crypto.getRandomValues(new Uint8Array(bytes)));

/** Base64 / base64url / UTF-8 / URL-form helpers (no platform dependencies). */

import { TextEncoder, TextDecoder } from 'encoding';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const LOOKUP = new Int16Array(256).fill(-1);
for (let k = 0; k < ALPHABET.length; k++) LOOKUP[ALPHABET.charCodeAt(k)] = k;
LOOKUP['-'.charCodeAt(0)] = 62;
LOOKUP['_'.charCodeAt(0)] = 63;

export function base64Encode(bytes) {
  let out = '';
  let k = 0;
  for (; k + 2 < bytes.length; k += 3) {
    const n = (bytes[k] << 16) | (bytes[k + 1] << 8) | bytes[k + 2];
    out += ALPHABET[n >> 18] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63] + ALPHABET[n & 63];
  }
  if (k < bytes.length) {
    const n = (bytes[k] << 16) | ((bytes[k + 1] ?? 0) << 8);
    out += ALPHABET[n >> 18] + ALPHABET[(n >> 12) & 63];
    out += k + 1 < bytes.length ? `${ALPHABET[(n >> 6) & 63]}=` : '==';
  }
  return out;
}

/** Decodes standard or url-safe base64; ignores whitespace; strict otherwise. */
export function base64Decode(str) {
  const s = str.replace(/[\s]+/g, '').replace(/=+$/, '');
  if (s.length % 4 === 1) throw new Error('Invalid base64 length');
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let buf = 0;
  let bits = 0;
  let o = 0;
  for (let k = 0; k < s.length; k++) {
    const c = s.charCodeAt(k);
    const v = c < 256 ? LOOKUP[c] : -1;
    if (v < 0) throw new Error('Invalid base64 character');
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (buf >> bits) & 0xff;
    }
  }
  return out;
}

export function base64UrlEncode(bytes) {
  return base64Encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export const utf8Encode = (s) => encoder.encode(s);
export const utf8Decode = (b) => decoder.decode(b);

export function toHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

/** Parse application/x-www-form-urlencoded into a Map (first value wins). */
export function parseForm(body) {
  const map = new Map();
  for (const part of body.split('&')) {
    if (!part) continue;
    const eq = part.indexOf('=');
    const k = decodeFormComponent(eq === -1 ? part : part.slice(0, eq));
    const v = eq === -1 ? '' : decodeFormComponent(part.slice(eq + 1));
    if (!map.has(k)) map.set(k, v);
  }
  return map;
}

function decodeFormComponent(s) {
  return decodeURIComponent(s.replace(/\+/g, ' '));
}

/** Escape a string for inclusion in XML text or double-quoted attributes. */
export function xmlEscape(s) {
  return String(s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );
}

/**
 * JWS (compact) verification against a JWK set using crypto.subtle.
 * Asymmetric algorithms only: "none" and HMAC (HS*) are never accepted.
 */

import { crypto } from 'crypto';
import { base64Decode, utf8Decode, utf8Encode } from '../../core/encoding.js';
import { AuthError } from '../../core/errors.js';

const rsa = (name, hash, verifyExtra = {}) => ({
  kty: 'RSA',
  importParams: { name, hash },
  verifyParams: { name, ...verifyExtra },
});
const ec = (crv, hash) => ({
  kty: 'EC',
  crv,
  importParams: { name: 'ECDSA', namedCurve: crv },
  verifyParams: { name: 'ECDSA', hash },
});

export const JWS_ALGORITHMS = {
  RS256: rsa('RSASSA-PKCS1-v1_5', 'SHA-256'),
  RS384: rsa('RSASSA-PKCS1-v1_5', 'SHA-384'),
  RS512: rsa('RSASSA-PKCS1-v1_5', 'SHA-512'),
  PS256: rsa('RSA-PSS', 'SHA-256', { saltLength: 32 }),
  PS384: rsa('RSA-PSS', 'SHA-384', { saltLength: 48 }),
  PS512: rsa('RSA-PSS', 'SHA-512', { saltLength: 64 }),
  ES256: ec('P-256', 'SHA-256'),
  ES384: ec('P-384', 'SHA-384'),
  ES512: ec('P-521', 'SHA-512'),
};

const SEGMENT = /^[A-Za-z0-9_-]+$/;

function decodeSegment(seg, what) {
  try {
    const value = JSON.parse(utf8Decode(base64Decode(seg)));
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error();
    return value;
  } catch {
    throw new AuthError(`JWT ${what} is not a JSON object`);
  }
}

/** Split and decode a compact JWS. Does not verify anything. */
export function decodeJwt(token) {
  const parts = typeof token === 'string' ? token.split('.') : [];
  if (parts.length !== 3 || !parts.every((p) => SEGMENT.test(p))) throw new AuthError('Malformed JWT');
  const header = decodeSegment(parts[0], 'header');
  const payload = decodeSegment(parts[1], 'payload');
  if (header.crit !== undefined) throw new AuthError('JWT crit header is not supported');
  return {
    header,
    payload,
    signingInput: utf8Encode(`${parts[0]}.${parts[1]}`),
    signature: base64Decode(parts[2]),
  };
}

const keyCache = new WeakMap(); // jwk object -> Map(alg -> CryptoKey)

async function importJwk(jwk, alg, spec) {
  let perJwk = keyCache.get(jwk);
  if (!perJwk) keyCache.set(jwk, (perJwk = new Map()));
  if (!perJwk.has(alg)) {
    // Import only the public key material; avoids alg/key_ops mismatches.
    const material = spec.kty === 'RSA'
      ? { kty: 'RSA', n: jwk.n, e: jwk.e }
      : { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y };
    perJwk.set(alg, await crypto.subtle.importKey('jwk', material, spec.importParams, false, ['verify']));
  }
  return perJwk.get(alg);
}

/**
 * Verify the JWS signature with a key from `keys`.
 * @returns {Promise<boolean>} true if verified; false if no candidate key
 *   exists (caller may refresh the JWKS). Throws AuthError on a bad signature.
 */
export async function verifyJwtSignature(jwt, keys, allowedAlgorithms) {
  const alg = jwt.header.alg;
  const spec = JWS_ALGORITHMS[alg];
  if (!spec || !allowedAlgorithms.includes(alg)) throw new AuthError(`JWT algorithm ${JSON.stringify(alg)} not allowed`);
  const kid = jwt.header.kid;
  const candidates = keys.filter((k) =>
    k && k.kty === spec.kty &&
    (k.use === undefined || k.use === 'sig') &&
    (k.alg === undefined || k.alg === alg) &&
    (spec.crv === undefined || k.crv === spec.crv) &&
    (kid === undefined || k.kid === kid));
  if (candidates.length === 0) return false;
  for (const jwk of candidates) {
    let key;
    try {
      key = await importJwk(jwk, alg, spec);
    } catch {
      continue; // malformed key in the set
    }
    if (await crypto.subtle.verify(spec.verifyParams, key, jwt.signature, jwt.signingInput)) return true;
  }
  throw new AuthError('JWT signature invalid');
}

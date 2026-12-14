/**
 * XML Digital Signature verification for enveloped SAML signatures.
 *
 * Intentionally narrow: exactly one Reference, which must point at the
 * element that envelops the signature (by its unique ID), using only the
 * enveloped-signature + exclusive-c14n transforms. Keys come exclusively from
 * configured IdP certificates — ds:KeyInfo in the message is ignored.
 */

import { crypto } from 'crypto';
import { exclusiveCanonicalizeBytes } from './c14n.js';
import { base64Decode } from '../../core/encoding.js';

export const DSIG_NS = 'http://www.w3.org/2000/09/xmldsig#';
const EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

const SIGNATURE_ALGORITHMS = {
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256': { keyType: 'RSA', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384': { keyType: 'RSA', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' },
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512': { keyType: 'RSA', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256': { keyType: 'EC', name: 'ECDSA', hash: 'SHA-256' },
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384': { keyType: 'EC', name: 'ECDSA', hash: 'SHA-384' },
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512': { keyType: 'EC', name: 'ECDSA', hash: 'SHA-512' },
  'http://www.w3.org/2000/09/xmldsig#rsa-sha1': { keyType: 'RSA', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-1', legacy: true },
};

const DIGEST_ALGORITHMS = {
  'http://www.w3.org/2001/04/xmlenc#sha256': { hash: 'SHA-256' },
  'http://www.w3.org/2001/04/xmldsig-more#sha384': { hash: 'SHA-384' },
  'http://www.w3.org/2001/04/xmlenc#sha512': { hash: 'SHA-512' },
  'http://www.w3.org/2000/09/xmldsig#sha1': { hash: 'SHA-1', legacy: true },
};

export class SignatureError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SignatureError';
  }
}

function onlyChild(parent, ns, localName) {
  const list = parent.elements(ns, localName);
  if (list.length !== 1) throw new SignatureError(`Expected exactly one ${localName} in ${parent.localName}`);
  return list[0];
}

function inclusivePrefixesOf(transformOrMethod) {
  const incl = transformOrMethod.elements(EXC_C14N, 'InclusiveNamespaces');
  if (incl.length > 1) throw new SignatureError('Multiple InclusiveNamespaces');
  const list = incl[0]?.getAttribute('PrefixList');
  return list ? list.trim().split(/\s+/) : [];
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let k = 0; k < a.length; k++) diff |= a[k] ^ b[k];
  return diff === 0;
}

/** Find the (single) ds:Signature that is a direct child of `el`, or null. */
export function findSignature(el) {
  const sigs = el.elements(DSIG_NS, 'Signature');
  if (sigs.length > 1) throw new SignatureError(`Multiple signatures on ${el.localName}`);
  return sigs[0] ?? null;
}

/** Collect every element carrying an ID-like attribute, rejecting duplicates. */
function assertUniqueId(el, id) {
  let root = el;
  while (root.parent) root = root.parent;
  let count = 0;
  const walk = (e) => {
    for (const a of e.attributes) {
      if ((a.name === 'ID' || a.name === 'Id' || a.name === 'id') && a.value === id) count++;
    }
    for (const c of e.children) if (c.type === 'element') walk(c);
  };
  walk(root);
  if (count !== 1) throw new SignatureError('Signed element ID is not unique');
}

const keyCache = new WeakMap();

async function importKey(cert, alg) {
  let perCert = keyCache.get(cert);
  if (!perCert) keyCache.set(cert, (perCert = new Map()));
  const cacheKey = `${alg.name}/${alg.hash}`;
  if (!perCert.has(cacheKey)) {
    const params = alg.keyType === 'RSA'
      ? { name: alg.name, hash: alg.hash }
      : { name: alg.name, namedCurve: cert.namedCurve };
    perCert.set(cacheKey, await crypto.subtle.importKey('spki', cert.spki, params, false, ['verify']));
  }
  return perCert.get(cacheKey);
}

/**
 * Verify that `signature` (a direct child of `el`) is a valid enveloped
 * signature over `el`, made by one of `trustedCerts`.
 *
 * @param {XmlElement} el
 * @param {XmlElement} signature
 * @param {Array<{spki: Uint8Array, keyType: string, namedCurve?: string}>} trustedCerts
 * @param {{ allowSha1?: boolean }} [opts]
 */
export async function verifyEnvelopedSignature(el, signature, trustedCerts, { allowSha1 = false } = {}) {
  if (signature.parent !== el) throw new SignatureError('Signature is not enveloped by the signed element');

  const signedInfo = onlyChild(signature, DSIG_NS, 'SignedInfo');
  const c14nMethod = onlyChild(signedInfo, DSIG_NS, 'CanonicalizationMethod');
  if (c14nMethod.getAttribute('Algorithm') !== EXC_C14N) {
    throw new SignatureError('Unsupported SignedInfo canonicalization method');
  }

  const sigAlg = SIGNATURE_ALGORITHMS[onlyChild(signedInfo, DSIG_NS, 'SignatureMethod').getAttribute('Algorithm')];
  if (!sigAlg || (sigAlg.legacy && !allowSha1)) throw new SignatureError('Unsupported or disallowed signature algorithm');

  const ref = onlyChild(signedInfo, DSIG_NS, 'Reference');
  const id = el.getAttribute('ID');
  if (!id || ref.getAttribute('URI') !== `#${id}`) {
    throw new SignatureError('Signature reference does not point at the enveloping element');
  }
  assertUniqueId(el, id);

  let enveloped = false;
  let excPrefixes = null;
  const transformsEl = ref.elements(DSIG_NS, 'Transforms');
  if (transformsEl.length !== 1) throw new SignatureError('Expected exactly one Transforms element');
  const transforms = transformsEl[0].elements();
  if (transforms.length === 0 || transforms.length > 2) throw new SignatureError('Unexpected number of transforms');
  for (const t of transforms) {
    if (!t.is(DSIG_NS, 'Transform')) throw new SignatureError('Unexpected element in Transforms');
    const alg = t.getAttribute('Algorithm');
    if (alg === ENVELOPED && !enveloped) enveloped = true;
    else if (alg === EXC_C14N && !excPrefixes) excPrefixes = inclusivePrefixesOf(t);
    else throw new SignatureError(`Unsupported transform ${alg}`);
  }
  if (!enveloped) throw new SignatureError('Missing enveloped-signature transform');

  const digestAlg = DIGEST_ALGORITHMS[onlyChild(ref, DSIG_NS, 'DigestMethod').getAttribute('Algorithm')];
  if (!digestAlg || (digestAlg.legacy && !allowSha1)) throw new SignatureError('Unsupported or disallowed digest algorithm');

  // 1. Reference digest over the canonicalised element minus the signature.
  const canonical = exclusiveCanonicalizeBytes(el, { inclusivePrefixes: excPrefixes ?? [], exclude: signature });
  const digest = new Uint8Array(await crypto.subtle.digest(digestAlg.hash, canonical));
  const expected = base64Decode(onlyChild(ref, DSIG_NS, 'DigestValue').textContent);
  if (!constantTimeEqual(digest, expected)) throw new SignatureError('Digest mismatch');

  // 2. Signature over canonicalised SignedInfo.
  const signedInfoBytes = exclusiveCanonicalizeBytes(signedInfo, { inclusivePrefixes: inclusivePrefixesOf(c14nMethod) });
  const signatureValue = base64Decode(onlyChild(signature, DSIG_NS, 'SignatureValue').textContent);
  const verifyParams = sigAlg.name === 'ECDSA' ? { name: 'ECDSA', hash: sigAlg.hash } : { name: sigAlg.name };

  for (const cert of trustedCerts) {
    if (cert.keyType !== sigAlg.keyType) continue;
    const key = await importKey(cert, sigAlg);
    if (await crypto.subtle.verify(verifyParams, key, signatureValue, signedInfoBytes)) return true;
  }
  throw new SignatureError('Signature not valid for any trusted IdP certificate');
}

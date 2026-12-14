/**
 * Just enough DER/X.509 parsing to extract the SubjectPublicKeyInfo from an
 * IdP signing certificate so it can be imported with crypto.subtle (spki).
 */

import { base64Decode } from '../../core/encoding.js';

function readTlv(buf, off) {
  if (off + 2 > buf.length) throw new Error('Truncated DER');
  const tag = buf[off];
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4) throw new Error('Unsupported DER length');
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + buf[off + 2 + k];
    hdr += n;
  }
  const end = off + hdr + len;
  if (end > buf.length) throw new Error('Truncated DER');
  return { tag, start: off, valueStart: off + hdr, end };
}

function children(buf, tlv) {
  const out = [];
  for (let off = tlv.valueStart; off < tlv.end;) {
    const c = readTlv(buf, off);
    out.push(c);
    off = c.end;
  }
  return out;
}

const hex = (buf, tlv) =>
  Array.from(buf.subarray(tlv.valueStart, tlv.end), (b) => b.toString(16).padStart(2, '0')).join('');

const OID_RSA = '2a864886f70d010101';
const OID_EC = '2a8648ce3d0201';
const CURVES = {
  '2a8648ce3d030107': 'P-256',
  '2b81040022': 'P-384',
  '2b81040023': 'P-521',
};

/**
 * @param {string} pemOrBase64  PEM certificate or bare base64 DER
 * @returns {{ spki: Uint8Array, keyType: 'RSA'|'EC', namedCurve?: string }}
 */
export function parseCertificate(pemOrBase64) {
  const b64 = pemOrBase64.replace(/-----(BEGIN|END) CERTIFICATE-----/g, '');
  const der = base64Decode(b64);
  const cert = readTlv(der, 0);
  if (cert.tag !== 0x30) throw new Error('Certificate is not a SEQUENCE');
  const [tbs] = children(der, cert);
  const tbsKids = children(der, tbs);
  const base = tbsKids[0].tag === 0xa0 ? 1 : 0; // optional [0] version
  // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
  const spki = tbsKids[base + 5];
  if (!spki || spki.tag !== 0x30) throw new Error('Could not locate SubjectPublicKeyInfo');
  const [algId] = children(der, spki);
  const [oid, params] = children(der, algId);
  const oidHex = hex(der, oid);

  const result = { spki: der.slice(spki.start, spki.end) };
  if (oidHex === OID_RSA) {
    result.keyType = 'RSA';
  } else if (oidHex === OID_EC) {
    result.keyType = 'EC';
    result.namedCurve = params && params.tag === 0x06 ? CURVES[hex(der, params)] : undefined;
    if (!result.namedCurve) throw new Error('Unsupported EC curve');
  } else {
    throw new Error('Unsupported certificate key algorithm');
  }
  return result;
}

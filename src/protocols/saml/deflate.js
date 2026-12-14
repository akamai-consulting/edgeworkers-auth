/**
 * Raw DEFLATE (RFC 1951) using stored (uncompressed) blocks only. The output
 * is valid DEFLATE that any inflater accepts, which is all the SAML
 * HTTP-Redirect binding requires; AuthnRequests are small so size is a non-issue.
 */
export function deflateRawStored(input) {
  const MAX = 0xffff;
  const blocks = Math.max(1, Math.ceil(input.length / MAX));
  const out = new Uint8Array(input.length + blocks * 5);
  let o = 0;
  for (let b = 0, off = 0; b < blocks; b++, off += MAX) {
    const len = Math.min(MAX, input.length - off);
    out[o++] = b === blocks - 1 ? 1 : 0; // BFINAL, BTYPE=00
    out[o++] = len & 0xff;
    out[o++] = len >> 8;
    out[o++] = ~len & 0xff;
    out[o++] = (~len >> 8) & 0xff;
    out.set(input.subarray(off, off + len), o);
    o += len;
  }
  return out;
}

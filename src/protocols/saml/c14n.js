/**
 * Exclusive XML Canonicalization 1.0 (without comments)
 * https://www.w3.org/TR/xml-exc-c14n/
 *
 * Operates on the element tree from xml.js. Comments are already discarded by
 * the parser, which is exactly the "without comments" behaviour.
 *
 * Memory: output is written straight into one growing UTF-8 buffer (escaping
 * on the fly) instead of building thousands of small strings, joining them and
 * re-encoding the result. Loops are index-based so no iterator objects are
 * allocated per element. EdgeWorkers have a small per-request memory budget.
 */

import { TextDecoder } from 'encoding';

class Utf8Writer {
  constructor() {
    this.buf = new Uint8Array(8192);
    this.n = 0;
  }

  grow(extra) {
    let cap = this.buf.length;
    while (cap < this.n + extra) cap *= 2;
    const next = new Uint8Array(cap);
    next.set(this.buf.subarray(0, this.n));
    this.buf = next;
  }

  /** Append a string; `escape` maps a char code to its replacement entity (or undefined). */
  write(s, escape) {
    const len = s.length;
    let buf = this.buf;
    let n = this.n;
    if (n + len * 3 > buf.length) {
      this.grow(len * 3);
      buf = this.buf;
    }
    for (let i = 0; i < len; i++) {
      let c = s.charCodeAt(i);
      if (escape !== undefined) {
        const e = escape(c);
        if (e !== undefined) {
          // Entities are ASCII and up to 6 bytes for one input char: make sure the
          // rest of the string still fits, then copy the entity in.
          if (n + e.length + (len - i) * 3 > buf.length) {
            this.n = n;
            this.grow(e.length + (len - i) * 3);
            buf = this.buf;
          }
          for (let k = 0; k < e.length; k++) buf[n++] = e.charCodeAt(k);
          continue;
        }
      }
      if (c < 0x80) {
        buf[n++] = c;
      } else if (c < 0x800) {
        buf[n++] = 0xc0 | (c >> 6);
        buf[n++] = 0x80 | (c & 63);
      } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < len && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
        c = 0x10000 + ((c - 0xd800) << 10) + (s.charCodeAt(++i) - 0xdc00);
        buf[n++] = 0xf0 | (c >> 18);
        buf[n++] = 0x80 | ((c >> 12) & 63);
        buf[n++] = 0x80 | ((c >> 6) & 63);
        buf[n++] = 0x80 | (c & 63);
      } else {
        if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd; // lone surrogate, as TextEncoder does
        buf[n++] = 0xe0 | (c >> 12);
        buf[n++] = 0x80 | ((c >> 6) & 63);
        buf[n++] = 0x80 | (c & 63);
      }
    }
    this.n = n;
  }

  bytes() {
    return this.buf.subarray(0, this.n);
  }
}

function textEscape(c) {
  return c === 38 ? '&amp;' : c === 60 ? '&lt;' : c === 62 ? '&gt;' : c === 13 ? '&#xD;' : undefined;
}

function attrEscape(c) {
  return c === 38 ? '&amp;' : c === 60 ? '&lt;' : c === 34 ? '&quot;' : c === 9 ? '&#x9;' : c === 10 ? '&#xA;' : c === 13 ? '&#xD;' : undefined;
}

function cmp(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function renderElement(el, parentScope, rendered, ctx, out) {
  if (el === ctx.exclude) return;

  let scope = parentScope;
  const nsDecls = el.nsDecls;
  if (nsDecls.length) {
    scope = new Map(parentScope);
    for (let k = 0; k < nsDecls.length; k++) scope.set(nsDecls[k][0], nsDecls[k][1]);
  }

  // Namespace prefixes visibly utilised by this element (+ InclusiveNamespaces).
  const attributes = el.attributes;
  const inclusive = ctx.inclusive;
  let used = null; // prefixes beyond the element's own, allocated only when needed
  for (let k = 0; k < attributes.length; k++) {
    const p = attributes[k].prefix;
    if (p && p !== el.prefix && (used === null || !used.includes(p))) (used ??= []).push(p);
  }
  for (let k = 0; k < inclusive.length; k++) {
    const p = inclusive[k];
    if (p !== el.prefix && scope.has(p) && (used === null || !used.includes(p))) (used ??= []).push(p);
  }

  // `rendered` is an immutable linked list of {p, uri, next}: adding a declaration
  // for a child costs one node instead of a copy of a Map.
  let nextRendered = rendered;
  let decls = null;
  const usedCount = used === null ? 0 : used.length;
  for (let k = -1; k < usedCount; k++) {
    const p = k < 0 ? el.prefix : used[k];
    if (p === 'xml') continue;
    const uri = scope.get(p) ?? '';
    let prev;
    for (let r = rendered; r !== null; r = r.next) {
      if (r.p === p) {
        prev = r.uri;
        break;
      }
    }
    if (p === '' ? (uri === '' ? prev === undefined || prev === '' : prev === uri) : prev === uri) continue;
    (decls ??= []).push([p, uri]);
    nextRendered = { p, uri, next: nextRendered };
  }
  if (decls !== null && decls.length > 1) decls.sort((a, b) => cmp(a[0], b[0]));

  const attrs = attributes.length > 1
    ? [...attributes].sort((a, b) => cmp(a.namespaceURI, b.namespaceURI) || cmp(a.localName, b.localName))
    : attributes;

  out.write('<');
  out.write(el.name);
  if (decls !== null) {
    for (let k = 0; k < decls.length; k++) {
      out.write(decls[k][0] ? ` xmlns:${decls[k][0]}="` : ' xmlns="');
      out.write(decls[k][1], attrEscape);
      out.write('"');
    }
  }
  for (let k = 0; k < attrs.length; k++) {
    out.write(' ');
    out.write(attrs[k].name);
    out.write('="');
    out.write(attrs[k].value, attrEscape);
    out.write('"');
  }
  out.write('>');

  const children = el.children;
  for (let k = 0; k < children.length; k++) {
    const c = children[k];
    if (c.type === 'text') out.write(c.value, textEscape);
    else if (c.type === 'element') renderElement(c, scope, nextRendered, ctx, out);
    else if (c.type === 'pi') {
      out.write('<?');
      out.write(c.target);
      if (c.data) out.write(` ${c.data}`);
      out.write('?>');
    }
  }
  out.write('</');
  out.write(el.name);
  out.write('>');
}

/**
 * @param {XmlElement} apex       subtree root to canonicalise
 * @param {object}     [opts]
 * @param {string[]}   [opts.inclusivePrefixes]  InclusiveNamespaces PrefixList
 * @param {XmlElement} [opts.exclude]            element to omit (enveloped signature)
 * @returns {Uint8Array} the canonical form, UTF-8 encoded (a view; do not retain)
 */
export function exclusiveCanonicalizeBytes(apex, { inclusivePrefixes = [], exclude = null } = {}) {
  // In-scope namespaces inherited from ancestors (not including apex's own).
  const chain = [];
  for (let e = apex.parent; e && e.type === 'element'; e = e.parent) chain.push(e);
  const scope = new Map();
  for (let k = chain.length - 1; k >= 0; k--) for (const [p, uri] of chain[k].nsDecls) scope.set(p, uri);

  const ctx = {
    exclude,
    inclusive: inclusivePrefixes.map((p) => (p === '#default' ? '' : p)),
  };
  const out = new Utf8Writer();
  renderElement(apex, scope, null, ctx, out);
  return out.bytes();
}

/** String form of {@link exclusiveCanonicalizeBytes} (tests and diagnostics). */
export function exclusiveCanonicalize(apex, opts) {
  return new TextDecoder().decode(exclusiveCanonicalizeBytes(apex, opts));
}

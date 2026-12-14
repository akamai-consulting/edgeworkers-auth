/**
 * Minimal, strict, namespace-aware XML parser intended for SAML protocol
 * messages. Deliberately unsupported (rejected): DTDs / DOCTYPE, custom
 * entities, unbound prefixes, duplicate attributes, multiple roots.
 *
 * Comments are discarded and adjacent text is merged, so `textContent` always
 * returns the full (signed) text value — this prevents the comment-truncation
 * class of SAML attacks (e.g. CVE-2017-11427).
 */

export const XML_NS = 'http://www.w3.org/XML/1998/namespace';

const MAX_DEPTH = 64;

export class XmlError extends Error {
  constructor(message) {
    super(message);
    this.name = 'XmlError';
  }
}

const NAME_CHARS = 'A-Za-z_\\u00C0-\\uFFFF';
const NAME_RE = new RegExp(
  `[${NAME_CHARS}][${NAME_CHARS}0-9.\\-\\u00B7]*(?::[${NAME_CHARS}][${NAME_CHARS}0-9.\\-\\u00B7]*)?`,
  'y',
);
const ENTITY_RE = /&(?:(lt|gt|amp|quot|apos)|#([0-9]{1,7})|#x([0-9a-fA-F]{1,6}));/g;
const NAMED_ENTITIES = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };

function isXmlChar(cp) {
  return (
    cp === 0x9 || cp === 0xa || cp === 0xd ||
    (cp >= 0x20 && cp <= 0xd7ff) ||
    (cp >= 0xe000 && cp <= 0xfffd) ||
    (cp >= 0x10000 && cp <= 0x10ffff)
  );
}

function decodeEntities(s) {
  if (s.indexOf('&') === -1) return s;
  if (s.replace(ENTITY_RE, '').indexOf('&') !== -1) {
    throw new XmlError('Malformed or unsupported entity reference');
  }
  return s.replace(ENTITY_RE, (_, named, dec, hex) => {
    if (named) return NAMED_ENTITIES[named];
    const cp = dec !== undefined ? parseInt(dec, 10) : parseInt(hex, 16);
    if (!isXmlChar(cp)) throw new XmlError('Invalid character reference');
    return String.fromCodePoint(cp);
  });
}

// Shared immutable empty list: most elements have no attributes / ns declarations,
// so they must not each allocate their own arrays. Never mutate in place.
const EMPTY = Object.freeze([]);

function addChild(parent, child) {
  if (parent.children === EMPTY) parent.children = [child];
  else parent.children.push(child);
}

export class XmlElement {
  constructor(name, parent) {
    this.type = 'element';
    this.name = name;
    const idx = name.indexOf(':');
    this.prefix = idx === -1 ? '' : name.slice(0, idx);
    this.localName = idx === -1 ? name : name.slice(idx + 1);
    this.namespaceURI = '';
    this.attributes = EMPTY; // { name, prefix, localName, namespaceURI, value }
    this.nsDecls = EMPTY; // [prefix, uri] declared on this element ('' = default)
    this.children = EMPTY;
    this.parent = parent;
  }

  /** Value of an attribute by its exact qualified name, or null. */
  getAttribute(name) {
    const attrs = this.attributes;
    for (let k = 0; k < attrs.length; k++) if (attrs[k].name === name) return attrs[k].value;
    return null;
  }

  lookupNamespace(prefix) {
    if (prefix === 'xml') return XML_NS;
    for (let e = this; e && e.type === 'element'; e = e.parent) {
      const decls = e.nsDecls;
      for (let k = 0; k < decls.length; k++) if (decls[k][0] === prefix) return decls[k][1];
    }
    return prefix === '' ? '' : null;
  }

  is(ns, localName) {
    return this.namespaceURI === ns && this.localName === localName;
  }

  /** Direct child elements, optionally filtered by namespace + local name. */
  elements(ns, localName) {
    const out = [];
    const kids = this.children;
    for (let k = 0; k < kids.length; k++) {
      const c = kids[k];
      if (c.type === 'element' && (ns === undefined || c.is(ns, localName))) out.push(c);
    }
    return out;
  }

  /** All descendant elements matching namespace + local name. */
  descendants(ns, localName, out = []) {
    const kids = this.children;
    for (let k = 0; k < kids.length; k++) {
      const c = kids[k];
      if (c.type !== 'element') continue;
      if (c.is(ns, localName)) out.push(c);
      c.descendants(ns, localName, out);
    }
    return out;
  }

  get textContent() {
    let s = '';
    const kids = this.children;
    for (let k = 0; k < kids.length; k++) {
      const c = kids[k];
      if (c.type === 'text') s += c.value;
      else if (c.type === 'element') s += c.textContent;
    }
    return s;
  }
}

/**
 * Parse an XML document. Returns { root: XmlElement }.
 */
export function parseXml(input) {
  if (typeof input !== 'string') throw new XmlError('XML input must be a string');
  const src = input.replace(/\r\n?/g, '\n');
  let i = src.charCodeAt(0) === 0xfeff ? 1 : 0;
  let root = null;
  let cur = null; // current open element
  let depth = 0;

  const fail = (msg) => {
    throw new XmlError(`${msg} (at offset ${i})`);
  };

  const readName = () => {
    NAME_RE.lastIndex = i;
    if (!NAME_RE.test(src)) fail('Expected XML name');
    const name = src.slice(i, NAME_RE.lastIndex);
    i = NAME_RE.lastIndex;
    return name;
  };

  const skipWs = () => {
    const start = i;
    for (let c = src.charCodeAt(i); c === 0x20 || c === 0x09 || c === 0x0a; c = src.charCodeAt(i)) i++;
    return i > start;
  };

  const appendText = (text) => {
    if (!cur) {
      if (/[^ \t\n]/.test(text)) fail('Text outside the document element');
      return;
    }
    if (text === '') return;
    const last = cur.children[cur.children.length - 1];
    if (last && last.type === 'text') last.value += text;
    else addChild(cur, { type: 'text', value: text });
  };

  while (i < src.length) {
    const lt = src.indexOf('<', i);
    if (lt === -1) {
      appendText(decodeEntities(src.slice(i)));
      i = src.length;
      break;
    }
    if (lt > i) appendText(decodeEntities(src.slice(i, lt)));
    i = lt;

    if (src.startsWith('<!--', i)) {
      const end = src.indexOf('-->', i + 4);
      if (end === -1) fail('Unterminated comment');
      i = end + 3;
      continue;
    }

    if (src.startsWith('<![CDATA[', i)) {
      if (!cur) fail('CDATA outside the document element');
      const end = src.indexOf(']]>', i + 9);
      if (end === -1) fail('Unterminated CDATA section');
      appendText(src.slice(i + 9, end));
      i = end + 3;
      continue;
    }

    if (src.startsWith('<!', i)) fail('DTDs and declarations are not allowed');

    if (src.startsWith('<?', i)) {
      const end = src.indexOf('?>', i + 2);
      if (end === -1) fail('Unterminated processing instruction');
      const body = src.slice(i + 2, end);
      const m = /^([^\s?]+)(?:[ \t\n]+([\s\S]*))?$/.exec(body);
      if (!m) fail('Malformed processing instruction');
      if (m[1].toLowerCase() === 'xml') {
        if (i !== (src.charCodeAt(0) === 0xfeff ? 1 : 0)) fail('Misplaced XML declaration');
      } else if (cur) {
        addChild(cur, { type: 'pi', target: m[1], data: m[2] || '' });
      }
      i = end + 2;
      continue;
    }

    if (src.startsWith('</', i)) {
      i += 2;
      const name = readName();
      skipWs();
      if (src[i] !== '>') fail('Expected >');
      i++;
      if (!cur || cur.name !== name) fail(`Mismatched end tag </${name}>`);
      cur = cur.parent;
      depth--;
      continue;
    }

    // Start tag
    i++;
    if (!cur && root) fail('Multiple document elements');
    const el = new XmlElement(readName(), cur);
    let rawAttrs = EMPTY;
    let selfClosing = false;
    for (;;) {
      const hadWs = skipWs();
      if (src[i] === '>') {
        i++;
        break;
      }
      if (src[i] === '/' && src[i + 1] === '>') {
        i += 2;
        selfClosing = true;
        break;
      }
      if (i >= src.length) fail('Unterminated start tag');
      if (!hadWs) fail('Expected whitespace between attributes');
      const name = readName();
      skipWs();
      if (src[i] !== '=') fail('Expected =');
      i++;
      skipWs();
      const q = src[i];
      if (q !== '"' && q !== "'") fail('Expected quoted attribute value');
      const end = src.indexOf(q, i + 1);
      if (end === -1) fail('Unterminated attribute value');
      const raw = src.slice(i + 1, end);
      if (raw.indexOf('<') !== -1) fail('< not allowed in attribute value');
      i = end + 1;
      for (let r = 0; r < rawAttrs.length; r += 2) if (rawAttrs[r] === name) fail(`Duplicate attribute ${name}`);
      // Attribute-value normalisation: literal whitespace -> space, then refs.
      // rawAttrs is a flat [name, value, name, value, ...] list.
      if (rawAttrs === EMPTY) rawAttrs = [];
      rawAttrs.push(name, decodeEntities(raw.replace(/[\t\n]/g, ' ')));
    }

    for (let r = 0; r < rawAttrs.length; r += 2) {
      const name = rawAttrs[r];
      const value = rawAttrs[r + 1];
      if (name === 'xmlns') {
        if (el.nsDecls === EMPTY) el.nsDecls = [];
        el.nsDecls.push(['', value]);
      } else if (name.startsWith('xmlns:')) {
        const p = name.slice(6);
        if (value === '') fail(`Cannot undeclare prefix ${p}`);
        if (p === 'xmlns' || (p === 'xml') !== (value === XML_NS)) fail(`Illegal binding for prefix ${p}`);
        if (el.nsDecls === EMPTY) el.nsDecls = [];
        el.nsDecls.push([p, value]);
      }
    }

    const ns = el.lookupNamespace(el.prefix);
    if (ns === null) fail(`Unbound prefix ${el.prefix}`);
    el.namespaceURI = ns;

    for (let r = 0; r < rawAttrs.length; r += 2) {
      const name = rawAttrs[r];
      if (name === 'xmlns' || name.startsWith('xmlns:')) continue;
      const idx = name.indexOf(':');
      const prefix = idx === -1 ? '' : name.slice(0, idx);
      const localName = idx === -1 ? name : name.slice(idx + 1);
      const aNs = prefix ? el.lookupNamespace(prefix) : '';
      if (aNs === null) fail(`Unbound prefix ${prefix}`);
      // Two attributes with the same expanded name (different prefixes, same URI) are an error.
      for (const o of el.attributes) if (o.namespaceURI === aNs && o.localName === localName) fail(`Duplicate attribute ${name}`);
      if (el.attributes === EMPTY) el.attributes = [];
      el.attributes.push({ name, prefix, localName, namespaceURI: aNs, value: rawAttrs[r + 1] });
    }

    if (cur) addChild(cur, el);
    else root = el;
    if (!selfClosing) {
      if (++depth > MAX_DEPTH) fail('Document nesting too deep');
      cur = el;
    }
  }

  if (cur) throw new XmlError(`Unclosed element <${cur.name}>`);
  if (!root) throw new XmlError('No document element');
  return { root };
}

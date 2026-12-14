import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DOMParser } from '@xmldom/xmldom';
import { ExclusiveCanonicalization } from 'xml-crypto';
import { parseXml, XmlError } from '../src/protocols/saml/xml.js';
import { exclusiveCanonicalize } from '../src/protocols/saml/c14n.js';

/** Reference canonicalisation from xml-crypto for the element matched by `pick`. */
function reference(xml, pick, inclusiveNamespacesPrefixList, ancestorNamespaces) {
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  const node = pick(doc);
  return new ExclusiveCanonicalization().process(node, { inclusiveNamespacesPrefixList, ancestorNamespaces }).toString();
}

const CASES = [
  {
    name: 'namespaces declared on ancestors, unused declarations dropped',
    xml: '<a:root xmlns:a="urn:a" xmlns:b="urn:b" xmlns:unused="urn:u"><b:child a:attr="1" z="2" b:attr="3"><a:leaf/></b:child></a:root>',
    path: [0],
  },
  {
    name: 'default namespace changes and undeclaration',
    xml: '<root xmlns="urn:d"><x><y xmlns=""><z xmlns="urn:e"/></y></x></root>',
    path: [0, 0],
  },
  {
    name: 'escaping in text and attributes',
    xml: '<r xmlns="urn:r"><t a="x&amp;y&lt;&quot;&#9;&#10;&#13;q" b=\'single "quoted"\'>1 &lt; 2 &amp;&amp; 3 &gt; 2 &#13; done</t></r>',
    path: [0],
  },
  {
    name: 'CDATA, comments and PIs',
    xml: '<r><s><![CDATA[<raw & text>]]><!-- gone --><?pi data here?>tail</s></r>',
    path: [0],
  },
  {
    name: 'attribute ordering by namespace URI then local name',
    xml: '<r xmlns:z="urn:a" xmlns:a="urn:z"><e b="1" a="2" z:b="3" a:a="4" z:a="5"/></r>',
    path: [0],
  },
  {
    name: 'redundant redeclaration is not re-emitted',
    xml: '<p:r xmlns:p="urn:p"><p:a xmlns:p="urn:p"><p:b/></p:a></p:r>',
    path: [],
  },
  {
    name: 'whitespace and line endings preserved/normalised',
    xml: '<r>\r\n  <a>  x\r\n y </a>\n</r>',
    path: [],
  },
];

function walk(root, path) {
  let el = root;
  for (const idx of path) el = el.children.filter((c) => c.type === 'element')[idx];
  return el;
}
function walkDom(doc, path) {
  let el = doc.documentElement;
  for (const idx of path) el = Array.from(el.childNodes).filter((c) => c.nodeType === 1)[idx];
  return el;
}

for (const c of CASES) {
  test(`exc-c14n matches xml-crypto: ${c.name}`, () => {
    const { root } = parseXml(c.xml);
    assert.equal(exclusiveCanonicalize(walk(root, c.path)), reference(c.xml, (d) => walkDom(d, c.path)));
  });
}

test('exc-c14n InclusiveNamespaces PrefixList', () => {
  const xml = '<r xmlns:xs="urn:xs" xmlns:xsi="urn:xsi" xmlns="urn:d"><v xsi:type="xs:string">x</v></r>';
  const { root } = parseXml(xml);
  const el = walk(root, [0]);
  const ours = exclusiveCanonicalize(el, { inclusivePrefixes: ['xs', '#default'] });
  assert.equal(ours, reference(xml, (d) => walkDom(d, [0]), ['xs', '#default'], [
    { prefix: 'xs', namespaceURI: 'urn:xs' },
    { prefix: 'xsi', namespaceURI: 'urn:xsi' },
    { prefix: '', namespaceURI: 'urn:d' },
  ]));
  assert.match(ours, /xmlns:xs="urn:xs"/);
});

test('exc-c14n excludes the given element (enveloped signature)', () => {
  const { root } = parseXml('<r ID="1"><Signature>sig</Signature><b>x</b></r>');
  assert.equal(exclusiveCanonicalize(root, { exclude: root.children[0] }), '<r ID="1"><b>x</b></r>');
});

test('parser: textContent concatenates across comments', () => {
  const { root } = parseXml('<n>alice@example.com<!---->.evil.com</n>');
  assert.equal(root.textContent, 'alice@example.com.evil.com');
});

test('parser: rejects dangerous or malformed input', () => {
  const bad = [
    '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "boom">]><r>&x;</r>',
    '<r>&custom;</r>',
    '<r>& </r>',
    '<p:r/>',
    '<r a="1" a="2"/>',
    '<r xmlns:p="urn:x" xmlns:q="urn:x" p:a="1" q:a="2"/>',
    '<r><a></b></r>',
    '<r/><r/>',
    '<r>',
    'text<r/>',
    '<r a="<"/>',
    '<r>&#0;</r>',
    `${'<a>'.repeat(100)}${'</a>'.repeat(100)}`,
  ];
  for (const xml of bad) assert.throws(() => parseXml(xml), XmlError, xml);
});

test('parser: namespace resolution', () => {
  const { root } = parseXml('<a:r xmlns:a="urn:a" xmlns="urn:d"><c x="1" a:y="2"/></a:r>');
  assert.equal(root.namespaceURI, 'urn:a');
  const c = root.elements()[0];
  assert.equal(c.namespaceURI, 'urn:d');
  assert.equal(c.attributes[0].namespaceURI, '');
  assert.equal(c.attributes[1].namespaceURI, 'urn:a');
});

test('large document: byte-buffer output matches the xml-crypto reference (buffer growth, escapes, non-ASCII)', () => {
  const text = 'café 日本 \u{1F600} &amp; &lt;tag&gt; &#13; "q" ';
  const items = Array.from({ length: 3000 }, (_, i) =>
    `<b:item xmlns:x="urn:x" x:n="${i}" v="a&amp;b&quot;&#9;&#10;c">${text}${i}</b:item>`).join('');
  const xml = `<a:root xmlns:a="urn:a" xmlns:b="urn:b">${items}</a:root>`;
  const mine = exclusiveCanonicalize(parseXml(xml).root);
  assert.ok(mine.length > 300_000, 'exercises repeated buffer growth');
  assert.equal(mine, reference(xml, (d) => d.documentElement));
});

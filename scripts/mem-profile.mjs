// Retained-heap profile of each stage of SAML callback handling.
//   node --expose-gc --import ./test/setup/register.mjs scripts/mem-profile.mjs [attrs] [values]
import { buildResponse, sign, KEYS } from '../test/helpers.mjs';
import { parseXml } from '../src/protocols/saml/xml.js';
import { exclusiveCanonicalize } from '../src/protocols/saml/c14n.js';
import { base64Encode, base64Decode, utf8Decode, utf8Encode, parseForm } from '../src/core/encoding.js';

const [nA, nV] = [+(process.argv[2] ?? 200), +(process.argv[3] ?? 8)];
const attributes = {};
for (let i = 0; i < nA; i++) attributes[`claim${i}`] = Array.from({ length: nV }, (_, j) => `value-${i}-${j}-CN=group,OU=Groups,DC=corp`);
const xml = sign(sign(buildResponse({ attributes })), { target: 'Response' });
const body = `SAMLResponse=${encodeURIComponent(base64Encode(utf8Encode(xml)))}&RelayState=x`;
const heap = () => { global.gc(); global.gc(); return process.memoryUsage().heapUsed; };
const mb = (n) => (n / 1048576).toFixed(2).padStart(6);
const keep = [];
let last = heap();
const stage = (name, fn) => { const r = fn(); keep.push(r); const h = heap(); console.log(`${name.padEnd(34)} +${mb(h - last)} MB   (total ${mb(h)} MB)`); last = h; return r; };
console.log(`xml ${(xml.length / 1024).toFixed(0)} KB, body ${(body.length / 1024).toFixed(0)} KB`);
const b = stage('request body string', () => body.slice());
const form = stage('parseForm (decoded b64 string)', () => parseForm(b));
const bytes = stage('base64Decode -> Uint8Array', () => base64Decode(form.get('SAMLResponse')));
const text = stage('utf8Decode -> xml string', () => utf8Decode(bytes));
const doc = stage('parseXml (DOM)', () => parseXml(text));
const assertion = doc.root.descendants('urn:oasis:names:tc:SAML:2.0:assertion', 'Assertion')[0];
stage('c14n output string (Assertion)', () => exclusiveCanonicalize(assertion).toString());
stage('utf8Encode(c14n)', () => utf8Encode(exclusiveCanonicalize(assertion)));

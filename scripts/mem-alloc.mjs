// Allocation (not retained) per stage — GC suppressed with a huge young generation.
//   node --min-semi-space-size=512 --max-semi-space-size=512 --import ./test/setup/register.mjs scripts/mem-alloc.mjs [attrs] [values]
import { buildResponse, sign, KEYS, IDP, SP, ACS } from '../test/helpers.mjs';
import { parseXml } from '../src/protocols/saml/xml.js';
import { exclusiveCanonicalize } from '../src/protocols/saml/c14n.js';
import { validateSamlResponse } from '../src/protocols/saml/response.js';
import { parseCertificate } from '../src/protocols/saml/x509.js';
import { base64Encode, base64Decode, utf8Decode, utf8Encode, parseForm } from '../src/core/encoding.js';

const [nA, nV] = [+(process.argv[2] ?? 200), +(process.argv[3] ?? 8)];
const attributes = {};
for (let i = 0; i < nA; i++) attributes[`claim${i}`] = Array.from({ length: nV }, (_, j) => `value-${i}-${j}-CN=group,OU=Groups,DC=corp`);
const xml = sign(sign(buildResponse({ attributes })), { target: 'Response' });
const body = `SAMLResponse=${encodeURIComponent(base64Encode(utf8Encode(xml)))}&RelayState=x`;
const mb = (n) => (n / 1048576).toFixed(2).padStart(6);
const used = () => process.memoryUsage().heapUsed + process.memoryUsage().arrayBuffers;
let last;
const stage = async (name, fn) => { last = used(); const r = await fn(); console.log(`${name.padEnd(34)} +${mb(used() - last)} MB`); return r; };
const form = await stage('parseForm', () => parseForm(body));
const bytes = await stage('base64Decode', () => base64Decode(form.get('SAMLResponse')));
const text = await stage('utf8Decode', () => utf8Decode(bytes));
const doc = await stage('parseXml', () => parseXml(text));
const a = doc.root.descendants('urn:oasis:names:tc:SAML:2.0:assertion', 'Assertion')[0];
await stage('c14n(Assertion)', () => exclusiveCanonicalize(a));
await stage('c14n(Response)', () => exclusiveCanonicalize(doc.root));
const cert = parseCertificate(KEYS.idp.cert);
const opts = { idpEntityId: IDP, idpCerts: [cert], spEntityId: SP, acsUrl: ACS, expectedInResponseTo: '_req1' };
await stage('validateSamlResponse (whole)', () => validateSamlResponse(text, opts));

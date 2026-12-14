import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inflateRawSync } from 'node:zlib';
import { ACS, ALG, IDP, KEYS, SP, buildResponse, sign, signAssertionEcdsa } from './helpers.mjs';
import { validateSamlResponse } from '../src/protocols/saml/response.js';
import { parseCertificate } from '../src/protocols/saml/x509.js';
import { deflateRawStored } from '../src/protocols/saml/deflate.js';

const NOW = Date.now();
const idpCert = parseCertificate(KEYS.idp.cert);
const attackerCert = parseCertificate(KEYS.attacker.cert);
const ecCert = parseCertificate(KEYS.ec.cert);

const opts = (extra = {}) => ({
  idpEntityId: IDP,
  idpCerts: [idpCert],
  spEntityId: SP,
  acsUrl: ACS,
  expectedInResponseTo: '_req1',
  now: NOW,
  ...extra,
});

const rejects = (xml, pattern, extra) => assert.rejects(validateSamlResponse(xml, opts(extra)), pattern);

test('accepts a valid response with signed assertion', async () => {
  const r = await validateSamlResponse(sign(buildResponse({ now: NOW })), opts());
  assert.equal(r.nameId, 'alice@example.com');
  assert.equal(r.nameIdFormat, 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress');
  assert.equal(r.sessionIndex, '_sess1');
  assert.deepEqual(r.attributes, { email: ['alice@example.com'], groups: ['admins', 'staff & co'] });
});

test('accepts signed response + signed assertion', async () => {
  const xml = sign(sign(buildResponse({ now: NOW })), { target: 'Response' });
  assert.equal((await validateSamlResponse(xml, opts())).nameId, 'alice@example.com');
});

test('signed Response only: rejected by default, accepted when assertion signature not required', async () => {
  const xml = sign(buildResponse({ now: NOW }), { target: 'Response' });
  await rejects(xml, /Assertion is not signed/);
  const r = await validateSamlResponse(xml, opts({ requireSignedAssertion: false }));
  assert.equal(r.nameId, 'alice@example.com');
});

test('InclusiveNamespaces PrefixList (xs) is honoured', async () => {
  const xml = sign(buildResponse({ now: NOW }), { inclusiveNamespacesPrefixList: ['xs'] });
  assert.match(xml, /PrefixList="xs"/);
  assert.equal((await validateSamlResponse(xml, opts())).nameId, 'alice@example.com');
});

test('ECDSA P-256 signatures', async () => {
  const xml = await signAssertionEcdsa(buildResponse({ now: NOW }));
  assert.equal((await validateSamlResponse(xml, opts({ idpCerts: [ecCert] }))).nameId, 'alice@example.com');
  await rejects(xml, /Signature not valid/); // RSA-only trust list
});

test('certificate rollover: any configured cert may sign', async () => {
  const xml = sign(buildResponse({ now: NOW }));
  const r = await validateSamlResponse(xml, opts({ idpCerts: [attackerCert, idpCert] }));
  assert.equal(r.nameId, 'alice@example.com');
});

test('rejects unsigned responses', () => rejects(buildResponse({ now: NOW }), /not signed/));

test('rejects signature from an untrusted key (KeyInfo is ignored)', () =>
  rejects(sign(buildResponse({ now: NOW }), { keys: KEYS.attacker }), /Signature not valid/));

test('rejects tampered NameID', () => {
  const xml = sign(buildResponse({ now: NOW })).replace('alice@example.com</saml:NameID>', 'admin@example.com</saml:NameID>');
  return rejects(xml, /Digest mismatch/);
});

test('rejects tampered SignedInfo', () => {
  const xml = sign(buildResponse({ now: NOW })).replace(/<ds:DigestValue>[^<]+/, '<ds:DigestValue>AAAA');
  return rejects(xml, /Digest mismatch|Signature not valid/);
});

test('comment injection in NameID returns the full signed value', async () => {
  const signed = sign(buildResponse({ now: NOW, nameId: 'alice@example.com.evil.test' }));
  const xml = signed.replace('alice@example.com.evil.test', 'alice@example.com<!---->.evil.test');
  assert.equal((await validateSamlResponse(xml, opts())).nameId, 'alice@example.com.evil.test');
});

test('XSW: evil assertion added, signed one moved elsewhere', () => {
  const signed = sign(buildResponse({ now: NOW }));
  const original = signed.match(/<saml:Assertion[\s\S]*<\/saml:Assertion>/)[0];
  const evil = buildResponse({ now: NOW, nameId: 'admin@example.com', assertionId: '_evil' })
    .match(/<saml:Assertion[\s\S]*<\/saml:Assertion>/)[0];
  const xml = signed.replace(original, `${evil}<samlp:Extensions>${original}</samlp:Extensions>`);
  return rejects(xml, /exactly one top-level Assertion/);
});

test('XSW: evil assertion reusing the signed ID', () => {
  const signed = sign(buildResponse({ now: NOW }));
  const original = signed.match(/<saml:Assertion[\s\S]*<\/saml:Assertion>/)[0];
  const evil = original.replace('alice@example.com</saml:NameID>', 'admin@example.com</saml:NameID>')
    .replace(/<ds:Signature[\s\S]*<\/ds:Signature>/, '');
  const xml = signed.replace(original, `${evil}`).replace('</samlp:Response>', `<x:W xmlns:x="urn:x">${original}</x:W></samlp:Response>`);
  return rejects(xml, /exactly one top-level Assertion|not unique|Unexpected Signature/);
});

test('XSW: signature reference pointing at a different element', () => {
  const signedResponse = sign(buildResponse({ now: NOW }), { target: 'Response' });
  // Move the Response's signature into the Assertion (it still references #_resp1).
  const sig = signedResponse.match(/<ds:Signature[\s\S]*<\/ds:Signature>/)[0];
  const xml = signedResponse.replace(sig, '').replace(/(<saml:Assertion[^>]*>\s*<saml:Issuer>[^<]*<\/saml:Issuer>)/, `$1${sig}`);
  return rejects(xml, /does not point at the enveloping element/);
});

test('rejects wrong audience', () => rejects(sign(buildResponse({ now: NOW, audience: 'https://other.test' })), /Audience/));
test('rejects wrong recipient', () => rejects(sign(buildResponse({ now: NOW, recipient: 'https://evil.test/acs' })), /bearer/));
test('rejects wrong destination', () => rejects(sign(buildResponse({ now: NOW, destination: 'https://evil.test/acs' })), /Destination/));
test('rejects wrong issuer', () => rejects(sign(buildResponse({ now: NOW, issuer: 'https://evil.test' })), /Issuer/));
test('rejects expired assertion', () =>
  rejects(sign(buildResponse({ now: NOW, conditionsNotOnOrAfter: NOW - 300_000 })), /expired/));
test('rejects not-yet-valid assertion', () =>
  rejects(sign(buildResponse({ now: NOW, conditionsNotBefore: NOW + 300_000 })), /not yet valid/));
test('rejects expired subject confirmation', () =>
  rejects(sign(buildResponse({ now: NOW, confirmationNotOnOrAfter: NOW - 300_000 })), /bearer/));
test('rejects InResponseTo mismatch', () =>
  rejects(sign(buildResponse({ now: NOW, inResponseTo: '_other' })), /InResponseTo/));
test('rejects non-success status', () =>
  rejects(sign(buildResponse({ now: NOW, status: 'urn:oasis:names:tc:SAML:2.0:status:Responder' })), /status/));
test('rejects DOCTYPE', () =>
  rejects(`<!DOCTYPE r [<!ENTITY x "y">]>${sign(buildResponse({ now: NOW }))}`, /DTD/));

test('unsolicited responses: rejected by default, accepted when enabled', async () => {
  const xml = sign(buildResponse({ now: NOW, inResponseTo: null }));
  await rejects(xml, /Unsolicited/, { expectedInResponseTo: null });
  const r = await validateSamlResponse(xml, opts({ expectedInResponseTo: null, allowUnsolicited: true }));
  assert.equal(r.nameId, 'alice@example.com');
  // A solicited response can't be replayed into an unsolicited context.
  await rejects(sign(buildResponse({ now: NOW })), /InResponseTo/, { expectedInResponseTo: null, allowUnsolicited: true });
});

test('SHA-1 rejected unless explicitly allowed', async () => {
  const xml = sign(buildResponse({ now: NOW }), { signatureAlgorithm: ALG.rsaSha1, digestAlgorithm: ALG.sha1 });
  await rejects(xml, /disallowed/);
  assert.equal((await validateSamlResponse(xml, opts({ allowSha1: true }))).nameId, 'alice@example.com');
});

test('session expiry honours SessionNotOnOrAfter', async () => {
  const r = await validateSamlResponse(sign(buildResponse({ now: NOW, sessionNotOnOrAfter: NOW + 60_000 })), opts());
  assert.equal(r.sessionNotOnOrAfter, NOW + 60_000);
});

test('rejects encrypted assertions', () => {
  const xml = sign(buildResponse({ now: NOW })).replace('</samlp:Response>', '<saml:EncryptedAssertion/></samlp:Response>');
  return rejects(xml, /Encrypted/);
});

test('raw DEFLATE (stored blocks) round-trips through zlib', () => {
  for (const size of [0, 10, 65535, 65536, 200_000]) {
    const input = new Uint8Array(size).map((_, k) => k * 7);
    assert.deepEqual(new Uint8Array(inflateRawSync(deflateRawStored(input))), input);
  }
});

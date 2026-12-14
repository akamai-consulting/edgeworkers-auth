/**
 * SAML 2.0 Web Browser SSO profile — SP-side Response validation
 * (HTTP-POST binding).
 */

import { parseXml } from './xml.js';
import { DSIG_NS, findSignature, verifyEnvelopedSignature } from './xmldsig.js';

export const SAMLP_NS = 'urn:oasis:names:tc:SAML:2.0:protocol';
export const SAML_NS = 'urn:oasis:names:tc:SAML:2.0:assertion';
const XENC_NS = 'http://www.w3.org/2001/04/xmlenc#';
const STATUS_SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
const CM_BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';

export class SamlError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SamlError';
  }
}

const INSTANT_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function parseInstant(value, what) {
  const m = value === null ? null : INSTANT_RE.exec(value.trim());
  const ms = m ? Date.parse(`${m[1]}${m[2] ? m[2].slice(0, 4).padEnd(4, '0') : ''}${m[3]}`) : NaN;
  if (Number.isNaN(ms)) throw new SamlError(`Invalid ${what}`);
  return ms;
}

function onlyChild(parent, ns, localName) {
  const list = parent.elements(ns, localName);
  if (list.length !== 1) throw new SamlError(`Expected exactly one ${localName} in ${parent.localName}`);
  return list[0];
}

function optionalChild(parent, ns, localName) {
  const list = parent.elements(ns, localName);
  if (list.length > 1) throw new SamlError(`Multiple ${localName} in ${parent.localName}`);
  return list[0] ?? null;
}

/**
 * Validate a decoded SAMLResponse document.
 *
 * @param {string} xml
 * @param {object} o
 * @param {string}   o.idpEntityId
 * @param {object[]} o.idpCerts             parsed certificates (x509.parseCertificate)
 * @param {string}   o.spEntityId
 * @param {string}   o.acsUrl
 * @param {string|null} o.expectedInResponseTo  AuthnRequest ID from the state cookie
 * @param {boolean}  [o.allowUnsolicited=false]
 * @param {boolean}  [o.requireSignedAssertion=true]
 * @param {boolean}  [o.allowSha1=false]
 * @param {number}   [o.clockSkewSeconds=120]
 * @param {number}   [o.now=Date.now()]
 */
export async function validateSamlResponse(xml, o) {
  const now = o.now ?? Date.now();
  const skew = (o.clockSkewSeconds ?? 120) * 1000;
  const expectedIrt = o.expectedInResponseTo ?? null;
  const requireSignedAssertion = o.requireSignedAssertion ?? true;

  if (!expectedIrt && !o.allowUnsolicited) throw new SamlError('Unsolicited response (no pending login state)');

  const { root: response } = parseXml(xml);
  if (!response.is(SAMLP_NS, 'Response')) throw new SamlError('Document is not a samlp:Response');
  if (response.getAttribute('Version') !== '2.0') throw new SamlError('Unsupported SAML version');

  const destination = response.getAttribute('Destination');
  if (destination !== null && destination !== o.acsUrl) throw new SamlError('Response Destination mismatch');

  const responseIrt = response.getAttribute('InResponseTo');
  if (responseIrt !== null && responseIrt !== expectedIrt) throw new SamlError('Response InResponseTo mismatch');

  const responseIssuer = optionalChild(response, SAML_NS, 'Issuer');
  if (responseIssuer && responseIssuer.textContent.trim() !== o.idpEntityId) throw new SamlError('Response Issuer mismatch');

  const statusCode = onlyChild(onlyChild(response, SAMLP_NS, 'Status'), SAMLP_NS, 'StatusCode');
  if (statusCode.getAttribute('Value') !== STATUS_SUCCESS) {
    const sub = statusCode.elements(SAMLP_NS, 'StatusCode')[0]?.getAttribute('Value');
    throw new SamlError(`IdP returned status ${statusCode.getAttribute('Value')}${sub ? ` / ${sub}` : ''}`);
  }

  if (response.descendants(SAML_NS, 'EncryptedAssertion').length ||
      response.descendants(XENC_NS, 'EncryptedData').length) {
    throw new SamlError('Encrypted assertions are not supported');
  }

  // Anti-XSW: exactly one Assertion anywhere, and it must be a direct child.
  const assertions = response.descendants(SAML_NS, 'Assertion');
  if (assertions.length !== 1 || assertions[0].parent !== response) {
    throw new SamlError('Response must contain exactly one top-level Assertion');
  }
  const assertion = assertions[0];

  // Anti-XSW: the only signatures permitted are on the Response and the Assertion.
  const responseSig = findSignature(response);
  const assertionSig = findSignature(assertion);
  for (const s of response.descendants(DSIG_NS, 'Signature')) {
    if (s !== responseSig && s !== assertionSig) throw new SamlError('Unexpected Signature element');
  }
  if (!responseSig && !assertionSig) throw new SamlError('Response is not signed');
  if (requireSignedAssertion && !assertionSig) throw new SamlError('Assertion is not signed');

  const sigOpts = { allowSha1: !!o.allowSha1 };
  if (responseSig) await verifyEnvelopedSignature(response, responseSig, o.idpCerts, sigOpts);
  if (assertionSig) await verifyEnvelopedSignature(assertion, assertionSig, o.idpCerts, sigOpts);

  // ---- Assertion content (everything below is covered by a verified signature)
  if (assertion.getAttribute('Version') !== '2.0') throw new SamlError('Unsupported Assertion version');
  if (onlyChild(assertion, SAML_NS, 'Issuer').textContent.trim() !== o.idpEntityId) {
    throw new SamlError('Assertion Issuer mismatch');
  }

  const subject = onlyChild(assertion, SAML_NS, 'Subject');
  const nameIdEl = optionalChild(subject, SAML_NS, 'NameID');
  if (!nameIdEl) throw new SamlError('Assertion Subject has no NameID');
  const nameId = nameIdEl.textContent.trim();
  if (!nameId) throw new SamlError('Empty NameID');

  // Track the latest instant any valid bearer confirmation allows (replay cache expiry).
  let confirmationValidUntil = -Infinity;
  const bearerOk = subject.elements(SAML_NS, 'SubjectConfirmation').filter((sc) => {
    if (sc.getAttribute('Method') !== CM_BEARER) return false;
    const data = optionalChild(sc, SAML_NS, 'SubjectConfirmationData');
    if (!data) return false;
    if (data.getAttribute('Recipient') !== o.acsUrl) return false;
    const notOnOrAfter = data.getAttribute('NotOnOrAfter');
    if (notOnOrAfter === null) return false;
    const until = parseInstant(notOnOrAfter, 'SubjectConfirmationData NotOnOrAfter') + skew;
    if (now >= until) return false;
    const notBefore = data.getAttribute('NotBefore');
    if (notBefore !== null && now < parseInstant(notBefore, 'SubjectConfirmationData NotBefore') - skew) return false;
    if (data.getAttribute('InResponseTo') !== expectedIrt) return false;
    confirmationValidUntil = Math.max(confirmationValidUntil, until);
    return true;
  }).length > 0;
  if (!bearerOk) throw new SamlError('No valid bearer SubjectConfirmation');

  const conditions = onlyChild(assertion, SAML_NS, 'Conditions');
  const nb = conditions.getAttribute('NotBefore');
  if (nb !== null && now < parseInstant(nb, 'Conditions NotBefore') - skew) throw new SamlError('Assertion not yet valid');
  const noa = conditions.getAttribute('NotOnOrAfter');
  const conditionsValidUntil = noa === null ? Infinity : parseInstant(noa, 'Conditions NotOnOrAfter') + skew;
  if (now >= conditionsValidUntil) throw new SamlError('Assertion expired');

  let audienceRestrictions = 0;
  for (const c of conditions.elements()) {
    if (c.is(SAML_NS, 'AudienceRestriction')) {
      audienceRestrictions++;
      const audiences = c.elements(SAML_NS, 'Audience').map((a) => a.textContent.trim());
      if (!audiences.includes(o.spEntityId)) throw new SamlError('Audience mismatch');
    } else if (!c.is(SAML_NS, 'OneTimeUse') && !c.is(SAML_NS, 'ProxyRestriction')) {
      throw new SamlError(`Unsupported condition ${c.localName}`);
    }
  }
  if (audienceRestrictions === 0) throw new SamlError('Assertion has no AudienceRestriction');

  const authnStatements = assertion.elements(SAML_NS, 'AuthnStatement');
  if (authnStatements.length === 0) throw new SamlError('Assertion has no AuthnStatement');
  let sessionNotOnOrAfter = null;
  for (const s of authnStatements) {
    const v = s.getAttribute('SessionNotOnOrAfter');
    if (v !== null) {
      const t = parseInstant(v, 'SessionNotOnOrAfter');
      sessionNotOnOrAfter = sessionNotOnOrAfter === null ? t : Math.min(sessionNotOnOrAfter, t);
    }
  }

  const attributes = {};
  for (const stmt of assertion.elements(SAML_NS, 'AttributeStatement')) {
    for (const attr of stmt.elements(SAML_NS, 'Attribute')) {
      const name = attr.getAttribute('Name');
      if (!name) continue;
      const values = attr.elements(SAML_NS, 'AttributeValue').map((v) => v.textContent);
      attributes[name] = (attributes[name] ?? []).concat(values);
    }
  }

  return {
    assertionId: assertion.getAttribute('ID'),
    // Last instant at which this assertion could be accepted (replay cache expiry).
    validUntil: Math.min(confirmationValidUntil, conditionsValidUntil),
    nameId,
    nameIdFormat: nameIdEl.getAttribute('Format'),
    sessionIndex: authnStatements[0].getAttribute('SessionIndex'),
    sessionNotOnOrAfter,
    attributes,
  };
}

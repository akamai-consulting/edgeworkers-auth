/** SAML AuthnRequest construction + HTTP-Redirect binding encoding. */

import { base64Encode, utf8Encode, xmlEscape } from '../../core/encoding.js';
import { deflateRawStored } from './deflate.js';

const SAMLP_NS = 'urn:oasis:names:tc:SAML:2.0:protocol';
const SAML_NS = 'urn:oasis:names:tc:SAML:2.0:assertion';
const BINDING_POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';

const isoNow = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');

/**
 * @returns {string} AuthnRequest XML
 */
export function buildAuthnRequest({ id, issueInstantMs, destination, acsUrl, spEntityId, nameIdFormat, forceAuthn }) {
  return (
    `<samlp:AuthnRequest xmlns:samlp="${SAMLP_NS}" xmlns:saml="${SAML_NS}"` +
    ` ID="${xmlEscape(id)}" Version="2.0" IssueInstant="${isoNow(issueInstantMs)}"` +
    ` Destination="${xmlEscape(destination)}" AssertionConsumerServiceURL="${xmlEscape(acsUrl)}"` +
    ` ProtocolBinding="${BINDING_POST}"${forceAuthn ? ' ForceAuthn="true"' : ''}>` +
    `<saml:Issuer>${xmlEscape(spEntityId)}</saml:Issuer>` +
    (nameIdFormat ? `<samlp:NameIDPolicy Format="${xmlEscape(nameIdFormat)}" AllowCreate="true"/>` : '') +
    `</samlp:AuthnRequest>`
  );
}

/** HTTP-Redirect binding: DEFLATE + base64 + URL-encode. */
export function encodeRedirectBinding(ssoUrl, authnRequestXml, relayState) {
  const params = `SAMLRequest=${encodeURIComponent(base64Encode(deflateRawStored(utf8Encode(authnRequestXml))))}` +
    (relayState ? `&RelayState=${encodeURIComponent(relayState)}` : '');
  return ssoUrl + (ssoUrl.includes('?') ? '&' : '?') + params;
}

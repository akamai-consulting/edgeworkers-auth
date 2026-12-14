/**
 * SAML 2.0 Web Browser SSO (SP side).
 *   login:    AuthnRequest via HTTP-Redirect binding
 *   callback: <prefix>/saml/acs  (HTTP-POST binding)
 *   extra:    <prefix>/saml/metadata
 *
 * Tenant config:
 *   { "protocol": "saml", "entityId", "ssoUrl", "certificates": [...],
 *     "spEntityId"?: URL or path (default <prefix>/saml/metadata),
 *     "acsPath"?: path (default <prefix>/saml/acs),
 *     "nameIdFormat"?: string (default config.saml.nameIdFormat),
 *     "security"?: { requireSignedAssertion, allowSha1, allowUnsolicited, forceAuthn,
 *                    + common settings (see core/settings.js) } }
 */

import { ConfigError, AuthError } from '../../core/errors.js';
import { base64Decode, utf8Decode, xmlEscape } from '../../core/encoding.js';
import { randomHex } from '../../core/tokens.js';
import { parseCertificate } from './x509.js';
import { buildAuthnRequest, encodeRedirectBinding } from './authn-request.js';
import { validateSamlResponse } from './response.js';
import { validators } from '../../core/settings.js';

function normalizeConfig(data, source) {
  const entityId = typeof data.entityId === 'string' ? data.entityId.trim() : '';
  const ssoUrl = typeof data.ssoUrl === 'string' ? data.ssoUrl.trim() : '';
  let certificates = data.certificates;
  if (typeof certificates === 'string') certificates = certificates.split(',');
  if (!entityId) throw new ConfigError(`${source}: entityId is required`);
  if (!/^https:\/\/\S+$/.test(ssoUrl)) throw new ConfigError(`${source}: ssoUrl must be an https URL`);
  if (!Array.isArray(certificates)) throw new ConfigError(`${source}: certificates must be an array`);
  const certStrings = certificates.map((c) => (typeof c === 'string' ? c.trim() : '')).filter(Boolean);
  if (certStrings.length === 0) throw new ConfigError(`${source}: at least one certificate is required`);
  let certs;
  try {
    certs = certStrings.map(parseCertificate);
  } catch (e) {
    throw new ConfigError(`${source}: invalid certificate: ${e.message}`);
  }
  const { spEntityId = null, acsPath = null } = data;
  if (spEntityId !== null && (typeof spEntityId !== 'string' || !/^(https:\/\/\S+|\/\S*)$/.test(spEntityId))) {
    throw new ConfigError(`${source}: spEntityId must be an https URL or a path`);
  }
  if (acsPath !== null && (typeof acsPath !== 'string' || !/^\/\S*$/.test(acsPath))) {
    throw new ConfigError(`${source}: acsPath must be a path`);
  }
  const nameIdFormat = data.nameIdFormat ?? null;
  if (nameIdFormat !== null && (typeof nameIdFormat !== 'string' || !/^\S+$/.test(nameIdFormat))) {
    throw new ConfigError(`${source}: nameIdFormat must be a URI string`);
  }
  return { entityId, ssoUrl, certs: Object.freeze(certs), spEntityId, acsPath, nameIdFormat };
}

const securitySchema = {
  // Require the Assertion itself to be signed (a signed Response alone is not enough).
  requireSignedAssertion: validators.bool,
  // Accept legacy SHA-1 signatures/digests.
  allowSha1: validators.bool,
  // Accept IdP-initiated SSO. Requires the replay cache unless replayCache is "off".
  allowUnsolicited: validators.bool,
  forceAuthn: validators.bool,
};

const nameIdFormatOf = (ctx, tenant) => tenant.nameIdFormat ?? ctx.config.saml.nameIdFormat;

/** The SP's identity as registered with the IdP. */
function spEndpoints(ctx, tenant) {
  const sp = tenant.spEntityId;
  return {
    entityId: sp ? (sp.startsWith('/') ? `${ctx.baseUrl}${sp}` : sp) : ctx.authUrl('saml/metadata'),
    acsUrl: tenant.acsPath ? `${ctx.baseUrl}${tenant.acsPath}` : ctx.authUrl('saml/acs'),
  };
}

async function beginLogin(ctx, tenant, relayState) {
  const sp = spEndpoints(ctx, tenant);
  const id = `_${randomHex(20)}`;
  const xml = buildAuthnRequest({
    id,
    issueInstantMs: Date.now(),
    destination: tenant.ssoUrl,
    acsUrl: sp.acsUrl,
    spEntityId: sp.entityId,
    nameIdFormat: nameIdFormatOf(ctx, tenant),
    forceAuthn: tenant.security.forceAuthn,
  });
  return { location: encodeRedirectBinding(tenant.ssoUrl, xml, relayState), state: { id } };
}

async function handleCallback(params, ctx, tenant, loginState) {
  const { security } = tenant;
  let xml;
  try {
    xml = utf8Decode(base64Decode(params.get('SAMLResponse') || ''));
  } catch {
    throw new AuthError('malformed SAMLResponse encoding');
  }
  if (!xml) throw new AuthError('missing SAMLResponse');

  const sp = spEndpoints(ctx, tenant);
  const result = await validateSamlResponse(xml, {
    idpEntityId: tenant.entityId,
    idpCerts: tenant.certs,
    spEntityId: sp.entityId,
    acsUrl: sp.acsUrl,
    expectedInResponseTo: loginState ? loginState.s.id : null,
    allowUnsolicited: security.allowUnsolicited,
    requireSignedAssertion: security.requireSignedAssertion,
    allowSha1: security.allowSha1,
    clockSkewSeconds: security.clockSkewSeconds,
  });
  return {
    replay: { kind: 'saml-assertion', id: `${tenant.entityId}\n${result.assertionId}`, expiresAtMs: result.validUntil },
    unsolicited: !loginState,
    sub: result.nameId,
    attrs: result.attributes,
    sessionNotOnOrAfter: result.sessionNotOnOrAfter,
    sidx: result.sessionIndex,
  };
}

function metadata(ctx, tenant) {
  const sp = spEndpoints(ctx, tenant);
  const nameIdFormat = nameIdFormatOf(ctx, tenant);
  const body = '<?xml version="1.0" encoding="UTF-8"?>\n' +
    `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${xmlEscape(sp.entityId)}">` +
    '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" ' +
    'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">' +
    (nameIdFormat ? `<md:NameIDFormat>${xmlEscape(nameIdFormat)}</md:NameIDFormat>` : '') +
    '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" ' +
    `Location="${xmlEscape(sp.acsUrl)}" index="0" isDefault="true"/>` +
    '</md:SPSSODescriptor></md:EntityDescriptor>\n';
  return { status: 200, headers: { 'Content-Type': ['application/samlmetadata+xml'], 'Cache-Control': ['max-age=300'] }, body };
}

export default {
  normalizeConfig,
  configKeys: ['entityId', 'ssoUrl', 'certificates', 'spEntityId', 'acsPath', 'nameIdFormat'],
  securitySchema,
  beginLogin,
  handleCallback,
  // Unsolicited (IdP-initiated) responses are possible when the tenant allows them.
  allowsUnsolicited: (tenant) => tenant.security.allowUnsolicited,
  relayStateParam: 'RelayState',
  routes: {
    'saml/acs': { methods: ['POST'], callback: true },
    'saml/metadata': { methods: ['GET'], handle: metadata },
  },
};

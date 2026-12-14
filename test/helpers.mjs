import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, sign as nodeSign } from 'node:crypto';
import { SignedXml } from 'xml-crypto';

const fixture = (f) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');

export const KEYS = {
  idp: { key: fixture('idp.key'), cert: fixture('idp.crt') },
  attacker: { key: fixture('attacker.key'), cert: fixture('attacker.crt') },
  ec: { key: fixture('idp-ec.key'), cert: fixture('idp-ec.crt') },
};

export const IDP = 'https://idp.test/metadata';
export const SP = 'https://sp.test/saml/metadata';
export const ACS = 'https://sp.test/saml/acs';

export const ALG = {
  rsaSha256: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
  rsaSha1: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
  sha256: 'http://www.w3.org/2001/04/xmlenc#sha256',
  sha1: 'http://www.w3.org/2000/09/xmldsig#sha1',
  exc: 'http://www.w3.org/2001/10/xml-exc-c14n#',
  env: 'http://www.w3.org/2000/09/xmldsig#enveloped-signature',
};

const iso = (ms) => new Date(ms).toISOString();

/** Build an unsigned SAML Response in the shape typical IdPs emit. */
export function buildResponse({
  now = Date.now(),
  inResponseTo = '_req1',
  nameId = 'alice@example.com',
  audience = SP,
  recipient = ACS,
  destination = ACS,
  issuer = IDP,
  status = 'urn:oasis:names:tc:SAML:2.0:status:Success',
  conditionsNotBefore = now - 60_000,
  conditionsNotOnOrAfter = now + 300_000,
  confirmationNotOnOrAfter = now + 300_000,
  sessionNotOnOrAfter = null,
  attributes = { email: ['alice@example.com'], groups: ['admins', 'staff & co'] },
  assertionId = '_assert1',
} = {}) {
  const irt = inResponseTo ? ` InResponseTo="${inResponseTo}"` : '';
  const attrs = Object.entries(attributes)
    .map(([name, values]) =>
      `<saml:Attribute Name="${name}">` +
      values.map((v) => `<saml:AttributeValue xsi:type="xs:string">${v.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</saml:AttributeValue>`).join('') +
      '</saml:Attribute>')
    .join('');
  return (
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
    ` xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"` +
    ` ID="_resp1" Version="2.0" IssueInstant="${iso(now)}" Destination="${destination}"${irt}>\n` +
    `  <saml:Issuer>${issuer}</saml:Issuer>\n` +
    `  <samlp:Status><samlp:StatusCode Value="${status}"/></samlp:Status>\n` +
    `  <saml:Assertion ID="${assertionId}" Version="2.0" IssueInstant="${iso(now)}">\n` +
    `    <saml:Issuer>${issuer}</saml:Issuer>\n` +
    `    <saml:Subject>\n` +
    `      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${nameId}</saml:NameID>\n` +
    `      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">\n` +
    `        <saml:SubjectConfirmationData NotOnOrAfter="${iso(confirmationNotOnOrAfter)}" Recipient="${recipient}"${irt}/>\n` +
    `      </saml:SubjectConfirmation>\n` +
    `    </saml:Subject>\n` +
    `    <saml:Conditions NotBefore="${iso(conditionsNotBefore)}" NotOnOrAfter="${iso(conditionsNotOnOrAfter)}">\n` +
    `      <saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction>\n` +
    `    </saml:Conditions>\n` +
    `    <saml:AuthnStatement AuthnInstant="${iso(now)}" SessionIndex="_sess1"` +
    (sessionNotOnOrAfter ? ` SessionNotOnOrAfter="${iso(sessionNotOnOrAfter)}"` : '') + `>\n` +
    `      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>\n` +
    `    </saml:AuthnStatement>\n` +
    `    <saml:AttributeStatement>${attrs}</saml:AttributeStatement>\n` +
    `  </saml:Assertion>\n` +
    `</samlp:Response>`
  );
}

/** Sign the Assertion or Response element using xml-crypto (independent implementation). */
export function sign(xml, {
  target = 'Assertion',
  keys = KEYS.idp,
  signatureAlgorithm = ALG.rsaSha256,
  digestAlgorithm = ALG.sha256,
  inclusiveNamespacesPrefixList,
} = {}) {
  const sig = new SignedXml({
    privateKey: keys.key,
    publicCert: keys.cert,
    signatureAlgorithm,
    canonicalizationAlgorithm: ALG.exc,
  });
  sig.addReference({
    xpath: `//*[local-name(.)='${target}']`,
    digestAlgorithm,
    transforms: [ALG.env, ALG.exc],
    inclusiveNamespacesPrefixList,
  });
  sig.computeSignature(xml, {
    prefix: 'ds',
    location: { reference: `//*[local-name(.)='${target}']/*[local-name(.)='Issuer']`, action: 'after' },
  });
  return sig.getSignedXml();
}

/**
 * Hand-rolled ECDSA enveloped signature over the Assertion (xml-crypto lacks
 * ECDSA). Uses our own canonicaliser, so it only exercises the EC key path.
 */
export async function signAssertionEcdsa(xml) {
  const { parseXml } = await import('../src/protocols/saml/xml.js');
  const { exclusiveCanonicalize } = await import('../src/protocols/saml/c14n.js');
  const { root } = parseXml(xml);
  const assertion = root.elements('urn:oasis:names:tc:SAML:2.0:assertion', 'Assertion')[0];
  const digest = createHash('sha256').update(exclusiveCanonicalize(assertion)).digest('base64');
  const ds = 'xmlns:ds="http://www.w3.org/2000/09/xmldsig#"';
  const signedInfo =
    `<ds:SignedInfo ${ds}><ds:CanonicalizationMethod Algorithm="${ALG.exc}"></ds:CanonicalizationMethod>` +
    `<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"></ds:SignatureMethod>` +
    `<ds:Reference URI="#${assertion.getAttribute('ID')}"><ds:Transforms>` +
    `<ds:Transform Algorithm="${ALG.env}"></ds:Transform><ds:Transform Algorithm="${ALG.exc}"></ds:Transform></ds:Transforms>` +
    `<ds:DigestMethod Algorithm="${ALG.sha256}"></ds:DigestMethod><ds:DigestValue>${digest}</ds:DigestValue>` +
    `</ds:Reference></ds:SignedInfo>`;
  const sigValue = nodeSign('sha256', Buffer.from(signedInfo), {
    key: createPrivateKey(KEYS.ec.key),
    dsaEncoding: 'ieee-p1363',
  }).toString('base64');
  const signature = `<ds:Signature ${ds}>${signedInfo.replace(` ${ds}`, '')}<ds:SignatureValue>${sigValue}</ds:SignatureValue></ds:Signature>`;
  return xml.replace(/(<saml:Assertion[^>]*>\s*<saml:Issuer>[^<]*<\/saml:Issuer>)/, `$1${signature}`);
}

export function mockRequest({ method = 'GET', path = '/', query = '', host = 'sp.test', headers = {}, body = '', vars = {} } = {}) {
  const h = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), Array.isArray(v) ? v : [v]]));
  return {
    method,
    path,
    query,
    host,
    url: path + (query ? `?${query}` : ''),
    headers: h,
    response: null,
    getHeader: (n) => h.get(n.toLowerCase()) ?? null,
    getHeaders: () => Object.fromEntries(h),
    setHeader: (n, v) => h.set(n.toLowerCase(), [v]),
    removeHeader: (n) => h.delete(n.toLowerCase()),
    variables: vars,
    getVariable: (n) => vars[n],
    setVariable: (n, v) => {
      vars[n] = v;
    },
    text: async () => body,
    respondWith(status, headers, body) {
      this.response = { status, headers, body };
    },
  };
}

/**
 * Run onClientResponse for a request that onClientRequest answered with a login redirect
 * and return the Set-Cookie header it adds (the login-state cookie), or null.
 */
export async function loginCookie(req) {
  const { onClientResponse } = await import('../src/main.js');
  const headers = {};
  onClientResponse(req, { addHeader: (n, v) => (headers[n] ??= []).push(v) });
  return headers['Set-Cookie']?.[0] ?? null;
}

/** Extract name=value from a Set-Cookie string. */
export const cookiePair = (setCookie) => setCookie.split(';')[0];

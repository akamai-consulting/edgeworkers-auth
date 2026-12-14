// Shared SAML login driver for tests: gate -> IdP -> assertion consumer endpoint.
import assert from 'node:assert/strict';
import { inflateRawSync } from 'node:zlib';
import { IDP, KEYS, buildResponse, cookiePair, loginCookie, mockRequest, sign } from './helpers.mjs';
import { onClientRequest, responseProvider } from '../src/main.js';
import { parseXml } from '../src/protocols/saml/xml.js';

export const SECRET = 'test-secret-0123456789abcdef0123456789';
export const bare = (pem) => pem.replace(/-----[^-]+-----|\s/g, '');
export const IDP_ITEM = { entityId: IDP, ssoUrl: 'https://idp.test/sso', certificates: [bare(KEYS.idp.cert)] };
const FORM_CT = { 'Content-Type': 'application/x-www-form-urlencoded' };
const form = (o) => Object.entries(o).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&');

/** Property variables for a tenant stored in the EdgeKV stub (key saml/<group>/<item>). */
export const ekvVars = (ref, extra = {}) => ({
  PMUSER_AUTH_SESSION_SECRET: SECRET,
  PMUSER_BYPASS_EW_RP_EVENT: 'true',
  PMUSER_AUTH_IDP_EKV: ref,
  ...extra,
});

/**
 * Log in through the gate. Returns the gate request, the ACS response and, when it was a 302,
 * the session cookie pair. `prefix` is the auth path prefix the property uses.
 */
export async function samlLogin({ host = 'app.test', vars, prefix = '/auth', nameId = 'alice@example.com', attributes, path = '/app' }) {
  const gate = mockRequest({ path, host, vars: { ...vars } });
  await onClientRequest(gate);
  assert.equal(gate.response?.status, 302, gate.response?.body);
  const location = new URL(gate.response.headers.Location[0]);
  const { root } = parseXml(inflateRawSync(Buffer.from(location.searchParams.get('SAMLRequest'), 'base64')).toString());

  const acsUrl = `https://${host}${prefix}/saml/acs`;
  const xml = sign(buildResponse({
    inResponseTo: root.getAttribute('ID'),
    audience: `https://${host}${prefix}/saml/metadata`,
    recipient: acsUrl,
    destination: acsUrl,
    nameId,
    ...(attributes ? { attributes } : {}),
  }));
  const stateCookie = await loginCookie(gate);
  const res = await responseProvider(mockRequest({
    method: 'POST',
    path: `${prefix}/saml/acs`,
    host,
    headers: { ...FORM_CT, Cookie: cookiePair(stateCookie) },
    body: form({ SAMLResponse: Buffer.from(xml).toString('base64'), RelayState: location.searchParams.get('RelayState') }),
    vars: { ...vars },
  }));
  const setCookies = res.headers?.['Set-Cookie'] ?? [];
  return { gate, res, location, stateCookie, setCookies, session: res.status === 302 ? cookiePair(setCookies[0]) : null };
}

/** Send a request through the gate and return it (check .response and the headers it now has). */
export async function gate({ host = 'app.test', path = '/app', method = 'GET', headers = {}, vars }) {
  const req = mockRequest({ path, method, host, headers, vars: { ...vars } });
  await onClientRequest(req);
  return req;
}

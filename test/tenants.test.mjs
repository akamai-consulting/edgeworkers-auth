import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { IDP, KEYS, buildResponse, cookiePair, loginCookie, mockRequest, sign } from './helpers.mjs';
import { onClientRequest, responseProvider } from '../src/main.js';
import { clearTenantCache, getTenantCache } from '../src/core/tenant.js';
import { parseXml } from '../src/protocols/saml/xml.js';
import { store, calls, failures } from './setup/stubs/edgekv.mjs';

const SECRET = 'test-secret-0123456789abcdef0123456789';
const bare = (pem) => pem.replace(/-----[^-]+-----|\s/g, '');
const IDP_ITEM = { entityId: IDP, ssoUrl: 'https://idp.test/sso', certificates: [bare(KEYS.idp.cert)] };
const FORM_CT = { 'Content-Type': 'application/x-www-form-urlencoded' };
const form = (o) => Object.entries(o).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&');

const ekvVars = (ref, extra = {}) => ({
  PMUSER_SAML_SESSION_SECRET: SECRET,
  PMUSER_BYPASS_EW_RP_EVENT: 'true',
  PMUSER_SAML_IDP_EKV: ref,
  ...extra,
});

beforeEach(() => {
  store.clear();
  calls.length = 0;
  failures.clear();
  clearTenantCache();
  store.set('saml/shared/acme-idp', IDP_ITEM);
});

/** Run gate -> IdP -> ACS for a host + variables; returns the session cookie pair. */
async function fullLogin(host, vars) {
  const gate = mockRequest({ path: '/app', host, vars: { ...vars } });
  await onClientRequest(gate);
  assert.equal(gate.response.status, 302, gate.response.body);
  const location = new URL(gate.response.headers.Location[0]);
  const { root } = parseXml(inflateRawSync(Buffer.from(location.searchParams.get('SAMLRequest'), 'base64')).toString());

  const acsUrl = `https://${host}/auth/saml/acs`;
  const xml = sign(buildResponse({
    inResponseTo: root.getAttribute('ID'),
    audience: `https://${host}/auth/saml/metadata`,
    recipient: acsUrl,
    destination: acsUrl,
  }));
  const res = await responseProvider(mockRequest({
    method: 'POST',
    path: '/auth/saml/acs',
    host,
    headers: { ...FORM_CT, Cookie: cookiePair(await loginCookie(gate)) },
    body: form({ SAMLResponse: Buffer.from(xml).toString('base64'), RelayState: location.searchParams.get('RelayState') }),
    vars: { ...vars },
  }));
  assert.equal(res.status, 302, res.body);
  return { location, session: cookiePair(res.headers['Set-Cookie'][0]) };
}

async function gateWith(host, vars, cookie) {
  const req = mockRequest({ path: '/app', host, headers: cookie ? { Cookie: cookie } : {}, vars: { ...vars } });
  await onClientRequest(req);
  return req;
}

test('EdgeKV: two tenants (hosts) share one IdP item', async () => {
  const vars = ekvVars('shared/acme-idp');
  const a = await fullLogin('a.test', vars);
  const b = await fullLogin('b.test', vars);
  assert.equal(`${a.location.origin}${a.location.pathname}`, 'https://idp.test/sso');
  assert.equal((await gateWith('a.test', vars, a.session)).response, null);
  assert.equal((await gateWith('b.test', vars, b.session)).response, null);
  // Item read once and cached for both tenants (same isolate).
  assert.equal(calls.filter((c) => c.key === 'saml/shared/acme-idp').length, 1);
  assert.equal(calls[0].timeout, 1000);
});

test('EdgeKV: authenticated requests do not read EdgeKV', async () => {
  const vars = ekvVars('shared/acme-idp');
  const { session } = await fullLogin('a.test', vars);
  clearTenantCache();
  calls.length = 0;
  const req = await gateWith('a.test', vars, session);
  assert.equal(req.response, null);
  assert.deepEqual(req.getHeader('X-Auth-User'), ['alice@example.com']);
  assert.equal(calls.length, 0);
});

test('EdgeKV: explicit namespace in reference', async () => {
  store.set('tenants/acme/idp', IDP_ITEM);
  await fullLogin('a.test', ekvVars('tenants/acme/idp'));
  assert.ok(calls.some((c) => c.key === 'tenants/acme/idp'));
});

test('EdgeKV reference takes precedence over raw variables', async () => {
  const vars = ekvVars('shared/acme-idp', {
    PMUSER_SAML_IDP_ENTITY_ID: 'https://ignored.test',
    PMUSER_SAML_IDP_SSO_URL: 'https://ignored.test/sso',
    PMUSER_SAML_IDP_CERT: bare(KEYS.attacker.cert),
  });
  const { location } = await fullLogin('a.test', vars);
  assert.equal(location.hostname, 'idp.test');
});

test('session cookie is not valid on another tenant host (shared secret)', async () => {
  const vars = ekvVars('shared/acme-idp');
  const { session } = await fullLogin('a.test', vars);
  const req = await gateWith('b.test', vars, session);
  assert.equal(req.response.status, 302);
});

test('session cookie is invalidated when the tenant switches IdP', async () => {
  store.set('saml/shared/other-idp', { ...IDP_ITEM, ssoUrl: 'https://other.test/sso' });
  const { session } = await fullLogin('a.test', ekvVars('shared/acme-idp'));
  const req = await gateWith('a.test', ekvVars('shared/other-idp'), session);
  assert.equal(req.response.status, 302);
  assert.match(req.response.headers.Location[0], /^https:\/\/other\.test\/sso\?/);
});

test('login state from one IdP binding is rejected at the ACS of another', async () => {
  store.set('saml/shared/other-idp', IDP_ITEM); // same IdP data, different binding
  const gate = await gateWith('a.test', ekvVars('shared/acme-idp'));
  const location = new URL(gate.response.headers.Location[0]);
  const { root } = parseXml(inflateRawSync(Buffer.from(location.searchParams.get('SAMLRequest'), 'base64')).toString());
  const xml = sign(buildResponse({
    inResponseTo: root.getAttribute('ID'),
    audience: 'https://a.test/auth/saml/metadata',
    recipient: 'https://a.test/auth/saml/acs',
    destination: 'https://a.test/auth/saml/acs',
  }));
  const res = await responseProvider(mockRequest({
    method: 'POST',
    path: '/auth/saml/acs',
    host: 'a.test',
    headers: { ...FORM_CT, Cookie: cookiePair(await loginCookie(gate)) },
    body: form({ SAMLResponse: Buffer.from(xml).toString('base64'), RelayState: location.searchParams.get('RelayState') }),
    vars: ekvVars('shared/other-idp'),
  }));
  assert.equal(res.status, 403);
});

test('EdgeKV failures fail closed', async () => {
  // missing item -> 500
  assert.equal((await gateWith('a.test', ekvVars('shared/missing'))).response.status, 500);
  // read error -> 503, and not cached
  failures.add('saml/shared/acme-idp');
  assert.equal((await gateWith('a.test', ekvVars('shared/acme-idp'))).response.status, 503);
  failures.clear();
  assert.equal((await gateWith('a.test', ekvVars('shared/acme-idp'))).response.status, 302);
  // malformed reference -> 500
  assert.equal((await gateWith('a.test', ekvVars('no-slash'))).response.status, 500);
  assert.equal((await gateWith('a.test', ekvVars('a/b/c/d'))).response.status, 500);
  // invalid item contents -> 500
  for (const bad of [{ ...IDP_ITEM, ssoUrl: 'http://idp.test/sso' }, { ...IDP_ITEM, certificates: [] }, { ...IDP_ITEM, certificates: ['nope'] }, 'str']) {
    clearTenantCache();
    store.set('saml/shared/bad', bad);
    assert.equal((await gateWith('a.test', ekvVars('shared/bad'))).response.status, 500, JSON.stringify(bad));
  }
});

test('IdP cache: lru-cache with configured TTL, shared parsed objects', async () => {
  const vars = ekvVars('shared/acme-idp');
  await gateWith('a.test', vars);
  await gateWith('b.test', vars);
  assert.equal(calls.length, 1);
  const cache = getTenantCache();
  const remaining = cache.getRemainingTTL('ekv:saml/shared/acme-idp');
  assert.ok(remaining > 0 && remaining <= 60_000, String(remaining));
  const idp = cache.get('ekv:saml/shared/acme-idp');
  assert.ok(Object.isFrozen(idp) && Object.isFrozen(idp.certs));
  // Expiry/eviction -> next login re-reads EdgeKV.
  cache.delete('ekv:saml/shared/acme-idp');
  await gateWith('a.test', vars);
  assert.equal(calls.length, 2);
});

test('IdP cache coalesces concurrent misses into one EdgeKV read', async () => {
  const vars = ekvVars('shared/acme-idp');
  const results = await Promise.all(Array.from({ length: 10 }, (_, i) => gateWith(`t${i}.test`, vars)));
  assert.ok(results.every((r) => r.response.status === 302));
  assert.equal(calls.length, 1);
});

test('raw-variable IdP config is cached by value', async () => {
  const raw = (cert) => ({
    PMUSER_SAML_SESSION_SECRET: SECRET,
    PMUSER_SAML_IDP_ENTITY_ID: IDP,
    PMUSER_SAML_IDP_SSO_URL: 'https://idp.test/sso',
    PMUSER_SAML_IDP_CERT: cert,
  });
  await gateWith('a.test', raw(bare(KEYS.idp.cert)));
  await gateWith('a.test', raw(bare(KEYS.idp.cert)));
  assert.equal(getTenantCache().size, 1);
  await gateWith('a.test', raw(`${bare(KEYS.attacker.cert)},${bare(KEYS.idp.cert)}`)); // edited -> new entry
  assert.equal(getTenantCache().size, 2);
});

test('idp-from-metadata converts IdP metadata', () => {
  const dir = mkdtempSync(join(tmpdir(), 'md-'));
  const file = join(dir, 'md.xml');
  writeFileSync(file, `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="${IDP}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
${bare(KEYS.idp.cert).replace(/(.{64})/g, '$1\n')}
    </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${bare(KEYS.attacker.cert)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.test/post"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`);
  const script = new URL('../scripts/idp-from-metadata.mjs', import.meta.url).pathname;
  const out = execFileSync(process.execPath, [script, file], { stdio: ['ignore', 'pipe', 'ignore'] }).toString();
  assert.deepEqual(JSON.parse(out), { protocol: 'saml', ...IDP_ITEM });
  const vars = execFileSync(process.execPath, [script, file, '--format', 'vars'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString();
  assert.match(vars, /^PMUSER_SAML_IDP_SSO_URL=https:\/\/idp\.test\/sso$/m);
});

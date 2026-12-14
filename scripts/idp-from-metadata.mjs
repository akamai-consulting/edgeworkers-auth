#!/usr/bin/env node
// Convert IdP SAML metadata into this EdgeWorker's IdP config.
//
//   npm run idp:import -- <metadata.xml | https://…> [--entity <entityID>] [--format json|vars] [--out item.json]
//
// --format json (default): EdgeKV item  {"entityId","ssoUrl","certificates":[…]}
// --format vars           : values for PMUSER_SAML_IDP_ENTITY_ID / _SSO_URL / _CERT
//
// Runs offline/out-of-band: the edge never fetches or parses metadata.
import { readFileSync, writeFileSync } from 'node:fs';
import { parseXml } from '../src/protocols/saml/xml.js';

const MD = 'urn:oasis:names:tc:SAML:2.0:metadata';
const DS = 'http://www.w3.org/2000/09/xmldsig#';
const REDIRECT = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';

function usage(msg) {
  if (msg) console.error(`error: ${msg}`);
  console.error('usage: idp-from-metadata <metadata.xml | https://…> [--entity <entityID>] [--format json|vars] [--out file]');
  process.exit(2);
}

const args = process.argv.slice(2);
const opts = { format: 'json' };
let source;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--entity') opts.entity = args[++i];
  else if (a === '--format') opts.format = args[++i];
  else if (a === '--out') opts.out = args[++i];
  else if (a.startsWith('--')) usage(`unknown option ${a}`);
  else if (!source) source = a;
  else usage('only one metadata source allowed');
}
if (!source) usage();
if (!['json', 'vars'].includes(opts.format)) usage('--format must be json or vars');

let xml;
if (/^https?:\/\//.test(source)) {
  if (!source.startsWith('https://')) usage('metadata URLs must use https');
  const res = await fetch(source);
  if (!res.ok) usage(`fetch failed: HTTP ${res.status}`);
  xml = await res.text();
} else {
  xml = readFileSync(source, 'utf8');
}

const { root } = parseXml(xml);
let entities;
if (root.is(MD, 'EntityDescriptor')) entities = [root];
else if (root.is(MD, 'EntitiesDescriptor')) entities = root.descendants(MD, 'EntityDescriptor');
else usage('not SAML metadata (expected EntityDescriptor or EntitiesDescriptor)');

entities = entities.filter((e) => e.elements(MD, 'IDPSSODescriptor').length > 0);
if (opts.entity) entities = entities.filter((e) => e.getAttribute('entityID') === opts.entity);
if (entities.length === 0) usage('no matching IdP EntityDescriptor found');
if (entities.length > 1) {
  usage(`multiple IdPs found; pick one with --entity:\n  ${entities.map((e) => e.getAttribute('entityID')).join('\n  ')}`);
}

const entity = entities[0];
const idpDesc = entity.elements(MD, 'IDPSSODescriptor')[0];
const sso = idpDesc.elements(MD, 'SingleSignOnService').find((s) => s.getAttribute('Binding') === REDIRECT);
if (!sso) usage('IdP has no HTTP-Redirect SingleSignOnService');

const certificates = [];
for (const kd of idpDesc.elements(MD, 'KeyDescriptor')) {
  const use = kd.getAttribute('use');
  if (use && use !== 'signing') continue;
  for (const c of kd.descendants(DS, 'X509Certificate')) {
    const b64 = c.textContent.replace(/\s+/g, '');
    if (b64 && !certificates.includes(b64)) certificates.push(b64);
  }
}
if (certificates.length === 0) usage('IdP metadata has no signing certificate');

const item = { protocol: 'saml', entityId: entity.getAttribute('entityID'), ssoUrl: sso.getAttribute('Location'), certificates };
if (!item.ssoUrl.startsWith('https://')) usage(`SSO URL is not https: ${item.ssoUrl}`);

const output = opts.format === 'json'
  ? `${JSON.stringify(item, null, 2)}\n`
  : `PMUSER_SAML_IDP_ENTITY_ID=${item.entityId}\nPMUSER_SAML_IDP_SSO_URL=${item.ssoUrl}\nPMUSER_SAML_IDP_CERT=${item.certificates.join(',')}\n`;

if (opts.out) {
  writeFileSync(opts.out, output);
  console.error(`wrote ${opts.out}`);
} else {
  process.stdout.write(output);
}
if (opts.format === 'json') {
  console.error('\nUpload to EdgeKV, e.g.:\n  akamai edgekv write jsonfile <staging|production> saml <group> <item> <file.json>');
}

// First (cold, unoptimised) validation in a fresh process.
import { buildResponse, sign, KEYS, IDP, SP, ACS } from '../test/helpers.mjs';
const groups = Number(process.argv[2]);
const names = Array.from({ length: groups }, (_, i) => `CN=group-${i},OU=Groups,DC=corp,DC=example,DC=com`);
const xml = sign(sign(buildResponse({ attributes: { email: ['alice@example.com'], groups: names } })), { target: 'Response' });
const start = process.cpuUsage();
const { validateSamlResponse } = await import('../src/protocols/saml/response.js');
const { parseCertificate } = await import('../src/protocols/saml/x509.js');
await validateSamlResponse(xml, { idpEntityId: IDP, idpCerts: [parseCertificate(KEYS.idp.cert)], spEntityId: SP, acsUrl: ACS, expectedInResponseTo: '_req1' });
const { user, system } = process.cpuUsage(start);
console.log(`${String(groups).padStart(5)} groups  ${(xml.length / 1024).toFixed(0).padStart(5)} KB  ${((user + system) / 1000).toFixed(1).padStart(6)} ms CPU (cold, incl. module load)`);

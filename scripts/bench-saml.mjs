// CPU benchmark for SAML Response validation at various sizes.
//   node --import ./test/setup/register.mjs scripts/bench-saml.mjs
import { buildResponse, sign, KEYS, IDP, SP, ACS } from '../test/helpers.mjs';
import { validateSamlResponse } from '../src/protocols/saml/response.js';
import { parseCertificate } from '../src/protocols/saml/x509.js';

const cert = parseCertificate(KEYS.idp.cert);
const opts = { idpEntityId: IDP, idpCerts: [cert], spEntityId: SP, acsUrl: ACS, expectedInResponseTo: '_req1' };

for (const groups of [0, 100, 500, 2000, 5000]) {
  const groupNames = Array.from({ length: groups }, (_, i) => `CN=group-${i},OU=Groups,DC=corp,DC=example,DC=com`);
  const xml = sign(sign(buildResponse({ attributes: { email: ['alice@example.com'], groups: groupNames } })), { target: 'Response' });
  for (let i = 0; i < 20; i++) await validateSamlResponse(xml, opts); // warm up (JIT)
  const runs = 50;
  const cold = process.cpuUsage();
  for (let i = 0; i < runs; i++) await validateSamlResponse(xml, opts);
  const { user, system } = process.cpuUsage(cold);
  console.log(`${String(groups).padStart(5)} groups  ${(xml.length / 1024).toFixed(0).padStart(5)} KB  ${((user + system) / 1000 / runs).toFixed(2).padStart(7)} ms CPU/validation (both signatures)`);
}

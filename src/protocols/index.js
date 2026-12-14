/** Protocol registry. Tenant config selects one by its "protocol" field. */
import saml from './saml/index.js';
import oidc from './oidc/index.js';

export const PROTOCOLS = { saml, oidc };

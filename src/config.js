/**
 * Edge authentication configuration (bundled with main.js).
 *
 * Per-tenant IdP settings (protocol, IdP endpoints, keys) are NOT here: they
 * come from Property Manager variables or EdgeKV — see core/tenant.js.
 */
export default {
  // Property Manager user-defined variables. Where a list is given, the first
  // non-empty one wins (later names are legacy fallbacks).
  variables: {
    // HMAC cookie secret (>= 32 random chars). Security setting: Hidden.
    sessionSecret: ['PMUSER_AUTH_SESSION_SECRET', 'PMUSER_SAML_SESSION_SECRET'],
    // Tenant config source (first match wins):
    idpEdgeKV: ['PMUSER_AUTH_IDP_EKV', 'PMUSER_SAML_IDP_EKV'], // "group/item" | "namespace/group/item"
    idpJson: 'PMUSER_AUTH_IDP_JSON', // inline tenant JSON
    samlEntityId: 'PMUSER_SAML_IDP_ENTITY_ID', // legacy SAML-only variables
    samlSsoUrl: 'PMUSER_SAML_IDP_SSO_URL',
    samlCertificates: 'PMUSER_SAML_IDP_CERT',
    // OIDC client secret for confidential clients (per property). Hidden.
    oidcClientSecret: 'PMUSER_AUTH_OIDC_CLIENT_SECRET',
    // Optional runtime overrides of the settings below (all optional; empty = use the default
    // from this file). Invalid values fail closed with a 500.
    pathPrefix: 'PMUSER_AUTH_PATH_PREFIX', // paths.pathPrefix, e.g. /sso
    sessionCookieName: 'PMUSER_AUTH_COOKIE_NAME', // session.cookieName
    stateCookieName: 'PMUSER_AUTH_STATE_COOKIE_NAME', // session.stateCookieName
    cookieDomain: 'PMUSER_AUTH_COOKIE_DOMAIN', // session.cookieDomain
    cookiePath: 'PMUSER_AUTH_COOKIE_PATH', // session.cookiePath
    cookieSameSite: 'PMUSER_AUTH_COOKIE_SAMESITE', // session.sameSite: Lax | Strict | None
    baseUrl: 'PMUSER_AUTH_BASE_URL', // baseUrl, e.g. https://www.example.com
    afterLogoutUrl: 'PMUSER_AUTH_AFTER_LOGOUT_URL', // afterLogoutUrl (a local path)
    unauthenticatedMode: 'PMUSER_AUTH_UNAUTHENTICATED_MODE', // unauthenticated.mode: redirect | status
    unauthenticatedJson: 'PMUSER_AUTH_UNAUTHENTICATED_JSON', // unauthenticated.jsonRequests: redirect | status
    unauthenticatedPaths: 'PMUSER_AUTH_STATUS_PATHS', // unauthenticated.statusPaths, comma separated
    corsPreflight: 'PMUSER_AUTH_CORS_PREFLIGHT', // unauthenticated.corsPreflight: deny | pass
    // Previous cookie secret, accepted for verification only, so the secret can be rotated
    // without signing everyone out. Remove it once sessions signed with it have expired.
    sessionSecretPrevious: 'PMUSER_AUTH_SESSION_SECRET_PREVIOUS',
    // Optional replay cache (EdgeKV). Enabled when the namespace is set; the
    // bundle's edgekv_tokens.js needs a read-write token for it.
    replayNamespace: 'PMUSER_AUTH_REPLAY_EKV_NAMESPACE',
    replayGroup: 'PMUSER_AUTH_REPLAY_EKV_GROUP', // optional, default replay.defaultGroup
    // Initial value "true"; toggled per request by onClientRequest.
    bypassResponseProvider: 'PMUSER_BYPASS_EW_RP_EVENT',
    // Carries the login-state cookie value from onClientRequest (which builds the
    // redirect) to onClientResponse (which sets the cookie). Declare it in the property.
    pendingStateCookie: 'PMUSER_AUTH_PENDING_STATE',
  },

  // Public origin of the site; defaults to https://<request host> when null.
  baseUrl: null,

  paths: {
    // Endpoints: <prefix>/login, /logout, /saml/acs, /saml/metadata, /oidc/callback
    pathPrefix: '/auth',
    // Also accept /saml/acs, /saml/metadata, /saml/login, /saml/logout (set null to disable).
    legacySamlPrefix: '/saml',
  },

  tenants: {
    edgekv: {
      // Used for "group/item" references. edgekv_tokens.js must contain a
      // token for every namespace that may be referenced.
      defaultNamespace: 'saml',
      timeoutMs: 1000,
      retriesOnTimeout: 1,
    },
    // Parsed tenant configs are kept in an lru-cache per EdgeWorker instance.
    // The TTL bounds how long an EdgeKV change takes to apply.
    cacheTtlSeconds: 60,
    cacheMaxEntries: 100,
  },

  // Defaults for each tenant's "security" settings. A tenant overrides any of
  // these in its config JSON: { "security": { "sessionTtlSeconds": 3600, ... } }.
  // Unknown keys and invalid values are rejected.
  tenantDefaults: {
    security: {
      clockSkewSeconds: 120,
      sessionTtlSeconds: 8 * 60 * 60,
      // "auto": use the replay cache when configured; required for unsolicited SAML.
      // "required": refuse logins if it is not configured. "off": never check.
      replayCache: 'auto',
      // When EdgeKV is unreachable: "closed" rejects the login (503), "open" allows it.
      replayCacheFailure: 'closed',
    },
    saml: {
      // Require the Assertion itself to be signed (a signed Response alone is not enough).
      requireSignedAssertion: true,
      // Accept legacy SHA-1 signatures/digests.
      allowSha1: false,
      // Accept IdP-initiated SSO (no matching AuthnRequest). Weakens login-CSRF protection.
      allowUnsolicited: false,
      forceAuthn: false,
    },
    oidc: {
      algorithms: ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'],
      // Seconds; null = not requested. When set, auth_time is required and checked.
      maxAge: null,
      // e.g. ["urn:okta:loa:2fa:any"]; null = not requested. When set, acr must match.
      acrValues: null,
    },
  },

  security: {
    maxCallbackBytes: 256 * 1024,
  },

  replay: {
    defaultGroup: 'replay',
    timeoutMs: 1000,
  },

  saml: {
    // Default NameIDPolicy format (tenant "nameIdFormat" overrides).
    nameIdFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
  },

  oidc: {
    defaultScopes: ['openid', 'email', 'profile'],
    // Discovery documents and JWKS, cached per EdgeWorker instance.
    metadataCacheSeconds: 3600,
    // On an unknown "kid", refetch the JWKS at most this often.
    jwksMinRefreshSeconds: 60,
    backchannelTimeoutMs: 3000,
  },

  session: {
    cookieName: '__Host-auth_session',
    stateCookieName: '__Host-auth_state',
    // Cookie attributes. The __Host- prefix requires path "/" and no Domain: to share a cookie
    // across subdomains, rename the cookies (without that prefix) and set cookieDomain.
    cookieDomain: null,
    cookiePath: '/',
    // SameSite of the session cookie. The state cookie is always None (cross-site callback POST).
    sameSite: 'Lax',
    stateTtlSeconds: 10 * 60,
    // PM limits what an EdgeWorker may store in a variable (1024 characters by default),
    // so the state token handed to onClientResponse is kept below this.
    maxStateTokenChars: 900,
  },

  // Path-prefix rules evaluated in onClientRequest.
  protect: {
    include: ['/'],
    exclude: ['/favicon.ico', '/public/'],
  },

  // What an unauthenticated request to a protected path receives.
  unauthenticated: {
    // redirect: GET and HEAD are redirected to the IdP, other methods get 401.
    // status:   every request gets 401 (for APIs and single-page apps).
    mode: 'redirect',
    // Path prefixes that always get 401, whatever the mode (e.g. ['/api/']).
    statusPaths: [],
    // status: requests that ask for JSON (Accept: application/json without text/html, or
    // X-Requested-With: XMLHttpRequest) get 401 instead of a redirect.
    jsonRequests: 'redirect',
    // CORS preflights (OPTIONS with Access-Control-Request-Method and Origin) never carry
    // cookies. deny: they get 401 like other unauthenticated requests. pass: they go to
    // origin unauthenticated and without identity headers, so cross-origin calls can work.
    corsPreflight: 'deny',
  },

  // Identity forwarded to origin on authenticated requests. These are the defaults; a tenant
  // overrides them with its own "headers" object ({ "user": "...", "attributes": {...} }).
  headers: {
    // SAML NameID, or the OIDC tenant's userClaim (default "sub").
    user: 'X-Auth-User',
    // SAML Attribute Name / OIDC claim name -> request header. Only these are
    // kept in the session cookie, so keep the list short.
    attributes: {
      // email: 'X-Auth-Email',
      // groups: 'X-Auth-Groups',
    },
    // Every request header starting with one of these prefixes is removed from incoming
    // requests, so a client can't spoof identity. Identity header names (global or per tenant)
    // must start with one of them. Use [] to strip only the configured names.
    stripPrefixes: ['X-Auth-'],
  },

  afterLogoutUrl: '/',
};

# Edge Authentication with Akamai EdgeWorkers

SAML 2.0 and OpenID Connect (OIDC) single sign-on, enforced at the Akamai edge. Unauthenticated
requests are redirected to your identity provider (IdP) and never reach your origin. After sign-in,
the EdgeWorker forwards the verified identity to your origin as request headers.

* One EdgeWorker serves many tenants. Each request picks its hostname's protocol and IdP through Property
  Manager variables, either inline or as a reference to a shared EdgeKV item.
* It supports SAML 2.0 (SP-initiated, HTTP-POST binding) and OIDC (authorization code with PKCE, or `form_post`).
* Sessions are HMAC-signed cookies, so there is no session store to run.
* The SAML parser is strict and defends against signature wrapping. OIDC uses `state`, `nonce` and PKCE. An
  optional replay cache and fail-closed configuration are described under [Security](#security).

![Overview: the browser's request is checked at the Akamai edge. Without a session it is redirected to the IdP and returns with a signed response. With a valid session it is forwarded to the origin with identity headers. OIDC code flow also makes a back-channel call to the IdP through an Akamai-served proxy.](docs/img/overview.svg)

---

## Quick start

This sets up one tenant with an inline IdP configuration. It needs no EdgeKV. You'll need the values from
your IdP (see [SAML tenant](#saml-tenant) or [OIDC tenant](#oidc-tenant) for exactly which).

**Prerequisites:** a current Node.js LTS (tested on Node 24), the [Akamai CLI](https://techdocs.akamai.com/developer/docs/about-clis) with the
`edgeworkers` package, an Akamai property you can edit, and EdgeWorkers enabled on your contract. A
Dynamic Compute resource tier is recommended (see [Limits and performance](#limits-and-performance)).

**1. Build the bundle**

```sh
git clone <this repository> && cd <this repository>
npm run build            # writes dist/edge-auth.tgz (no npm install needed to build)
```

**2. Create, upload and activate the EdgeWorker**

```sh
akamai edgeworkers create-id <groupId> edge-auth --resourceTierId 200      # prints the EdgeWorker ID
akamai edgeworkers upload --bundle dist/edge-auth.tgz <ewId>
akamai edgeworkers activate <ewId> STAGING <version>
```

**3. Add these user-defined variables to the property**

Names are shown without the `PMUSER_` prefix that Property Manager adds. Set security to **Hidden**, and leave
**Sensitive** off, because the EdgeWorker cannot read Sensitive variables.

| Variable | Default value |
|---|---|
| `AUTH_SESSION_SECRET` | 32+ random characters, for example `openssl rand -base64 48` |
| `BYPASS_EW_RP_EVENT` | `true` |
| `AUTH_PENDING_STATE` | *(empty)* |
| `AUTH_IDP_JSON` | your tenant JSON on one line, see step 4 |
| `AUTH_OIDC_CLIENT_SECRET` | OIDC only: the client secret |

**4. Write your tenant JSON** and paste it into `AUTH_IDP_JSON`:

SAML:

```json
{
  "protocol": "saml",
  "entityId": "https://idp.example.com/metadata",
  "ssoUrl": "https://idp.example.com/sso",
  "certificates": ["MIIDdDCCAlyg…"]
}
```

OIDC (authorization code flow):

```json
{
  "protocol": "oidc",
  "issuer": "https://idp.example.com",
  "clientId": "my-client-id",
  "userClaim": "email"
}
```

For OIDC, IdP calls from the edge must go through an Akamai-served proxy hostname. See
[Back-channel proxy](#back-channel-proxy) and add a `backchannel` entry before testing.

**5. Add the EdgeWorker to a rule in the property**

Add an **EdgeWorkers** behavior for your EdgeWorker ID to a rule that matches the paths to protect **and**
`/auth/*`. Place any rule that sets tenant variables (such as a per-hostname override) **above** that rule, never
below it or as a child, because the EdgeWorker only sees variables set before its behavior is evaluated.

**6. Activate the property on staging and try it**

```sh
curl -si https://<your-host>/ | head -5     # expect: HTTP 302 with a Location pointing at your IdP
```

Open the site in a browser, sign in, and your origin receives `X-Auth-User` (the SAML NameID, or the OIDC
`userClaim`). If something fails, see [Troubleshooting](#troubleshooting).

**Register these URLs at your IdP** (they are fixed by this EdgeWorker):

| | SAML | OIDC |
|---|---|---|
| Entity ID / audience | `https://<host>/auth/saml/metadata` | n/a |
| Callback | `https://<host>/auth/saml/acs` (POST) | `https://<host>/auth/oidc/callback` |

---

## How it works

The EdgeWorker uses three handlers. `onClientRequest` makes the decision for every request. Only a
`responseProvider` can read a POST body, so SAML callbacks and the OIDC token exchange run there.
`onClientResponse` adds the login-state cookie to a redirect built in `onClientRequest`.

```mermaid
flowchart LR
    U([User]) --> R{Property rules}
    ORIGIN[(Origin)]
    IDP[(IdP)]
    subgraph AK["Akamai platform"]
        R -->|"tenant vars set first"| CR["onClientRequest<br/>(pre-cache)"]
        CR -->|"no session"| RESP302["respondWith 302 to IdP"]
        CR -->|"/auth/* callback"| RP["responseProvider<br/>(reads POST body, validates,<br/>issues session)"]
        RESP302 --> CRES["onClientResponse<br/>(adds state Set-Cookie)"]
        RP --> CRES
        CR -.->|"tenant config"| KV[(EdgeKV)]
        RP -.-> KV
        RP -.->|"token, JWKS"| PX["IdP proxy<br/>(Akamai property)"]
    end
    CR -->|"valid session"| ORIGIN
    ORIGIN --> CRES
    CRES --> U
    PX -.-> IDP
```

| Handler | Runs for | Purpose |
|---|---|---|
| `onClientRequest` | every request | Strips spoofed identity headers. On protected paths it checks the session cookie, then either adds identity headers or sends a 302 to the tenant's IdP |
| `onClientResponse` | login redirects only | Adds the login-state cookie to the redirect that `onClientRequest` built. A `Set-Cookie` on a response built in `onClientRequest` can be dropped by the edge's cookie policy. This avoids having to relax it (`cookie.pass-set-cookie-policy = ALWAYS`) |
| `responseProvider` | auth endpoints only | The endpoints below |

| Endpoint | Purpose |
|---|---|
| `GET /auth/login?returnTo=/path` | start a login |
| `GET\|POST /auth/logout` | clear the local session |
| `POST /auth/saml/acs` | SAML callback (HTTP-POST binding) |
| `GET /auth/saml/metadata` | SAML SP metadata |
| `GET\|POST /auth/oidc/callback` | OIDC callback: GET for the code flow, POST for `form_post` |

The legacy paths `/saml/acs`, `/saml/metadata`, `/saml/login` and `/saml/logout` are accepted as aliases. Set
`paths.legacySamlPrefix` to `null` to disable them.

**Limiting the `responseProvider` to the auth endpoints.** `PMUSER_BYPASS_EW_RP_EVENT` starts as `true` on the property.
`onClientRequest` sets it to `false` for auth endpoints and `true` for everything else, so application traffic goes
straight to origin. If the `responseProvider` is ever invoked on any other path, it returns 500 and logs the cause.

**Sessions and login state** are HMAC-SHA256 signed cookies (`__Host-auth_session`, `__Host-auth_state`). All
tenants share one secret, and every token is bound to the site (base URL) and the tenant binding (the EdgeKV
reference, or the inline IdP identity). A token is rejected anywhere else. A user of tenant A can't replay their
cookie on tenant B, and pointing a tenant at a different IdP invalidates its sessions. Nothing is stored
server-side.

### Data flow

**SAML**

```mermaid
flowchart LR
    U(["User (browser)<br/>holds state + session cookies"])
    subgraph EDGE["Akamai platform"]
        EW["EdgeWorker"]
        KV[("EdgeKV<br/>tenant config, replay cache")]
    end
    IDP(["SAML IdP"])
    ORG(["Origin"])

    U <-->|"requests, redirects, cookies"| EW
    U <-->|"AuthnRequest, SAMLResponse"| IDP
    EW <-->|"request + X-Auth-* headers"| ORG
    KV -.->|"tenant config"| EW
    EW -.->|"assertion ID"| KV
```

**OIDC**

```mermaid
flowchart LR
    U(["User (browser)<br/>holds state + session cookies"])
    subgraph EDGE["Akamai platform"]
        EW["EdgeWorker"]
        PX["IdP proxy<br/>(Akamai property)"]
        KV[("EdgeKV<br/>tenant config")]
    end
    IDP(["OIDC IdP"])
    ORG(["Origin"])

    U <-->|"requests, redirects, cookies"| EW
    U <-->|"auth request, code"| IDP
    EW <-->|"code, ID token, keys"| PX
    PX <--> IDP
    EW <-->|"request + X-Auth-* headers"| ORG
    KV -.->|"tenant config"| EW
```

### Sequence diagrams

<details>
<summary><b>SAML 2.0 login</b></summary>

```mermaid
sequenceDiagram
    autonumber
    actor U as User (browser)
    box rgb(238,246,255) Akamai platform
        participant E as Edge (property + EdgeWorker)
        participant K as EdgeKV
    end
    participant I as SAML IdP
    participant O as Origin

    Note over U,O: A. Unauthenticated request to a protected path
    U->>E: GET /app
    activate E
    Note right of E: onClientRequest<br/>PMUSER vars or EdgeKV ref pick the tenant
    opt tenant stored in EdgeKV
        E->>K: read tenant JSON (entityId, ssoUrl, certificates)
        K-->>E: tenant config (cached in memory)
    end
    Note right of E: No valid session cookie.<br/>Build AuthnRequest, sign state token (id, return path)<br/>setVariable(PMUSER_AUTH_PENDING_STATE)<br/>setVariable(PMUSER_BYPASS_EW_RP_EVENT)<br/>respondWith(302)
    Note right of E: onClientResponse adds the state<br/>Set-Cookie to the 302
    E-->>U: 302 Location: IdP SSO URL?SAMLRequest=...&RelayState=...<br/>Set-Cookie: __Host-auth_state (HttpOnly, signed)
    deactivate E
    Note over E,O: The origin is never contacted

    Note over U,I: B. Authentication at the IdP
    U->>I: GET SSO URL (SAMLRequest, RelayState)
    I->>U: login page
    U->>I: credentials / existing IdP session
    I-->>U: HTML form auto-POST: SAMLResponse (signed), RelayState

    Note over U,O: C. Assertion Consumer Service (callback)
    U->>E: POST /auth/saml/acs (SAMLResponse, RelayState) + state cookie
    activate E
    Note right of E: onClientRequest lets /auth/* through to<br/>the responseProvider (only handler that can read a POST body)
    Note right of E: responseProvider<br/>1. Body is form-urlencoded and at most 256 KB<br/>2. Verify state cookie HMAC and RelayState match<br/>3. Strict XML parse (no DTD), exactly one Assertion<br/>4. Verify XML signatures against the configured IdP certs<br/>5. Check Issuer, Destination, Recipient, InResponseTo,<br/>Audience, NotBefore / NotOnOrAfter
    opt replay cache enabled
        E->>K: write assertion ID (fail if it already exists)
        K-->>E: ok / duplicate
    end
    Note right of E: Map NameID and attributes, sign session cookie
    E-->>U: 302 Location: /app<br/>Set-Cookie: __Host-auth_session (signed)<br/>Set-Cookie: state cookie cleared
    deactivate E

    Note over U,O: D. Authenticated request
    U->>E: GET /app + session cookie
    activate E
    Note right of E: onClientRequest<br/>verify session cookie HMAC and expiry<br/>REMOVE any client-supplied X-Auth-* headers<br/>add X-Auth-User (and mapped attributes)
    E->>O: GET /app + X-Auth-User: jdoe@example.com
    O-->>E: 200 response
    E-->>U: 200 response
    deactivate E
```

</details>

<details>
<summary><b>OIDC login (authorization code + PKCE)</b></summary>

```mermaid
sequenceDiagram
    autonumber
    actor U as User (browser)
    box rgb(238,246,255) Akamai platform
        participant E as Edge (property + EdgeWorker)
        participant K as EdgeKV
        participant P as IdP proxy (Akamai property)
    end
    participant I as OIDC IdP (e.g. Google)
    participant O as Origin

    U->>E: GET /app (no session)
    activate E
    opt tenant stored in EdgeKV
        E->>K: read tenant JSON
        K-->>E: client id, endpoints, backchannel map
    end
    Note right of E: onClientRequest<br/>state, nonce and PKCE verifier are put in a signed state token<br/>(only the PKCE challenge goes to the IdP)
    E-->>U: 302 IdP authorization endpoint?client_id&state&nonce&code_challenge<br/>Set-Cookie: __Host-auth_state (added in onClientResponse)
    deactivate E

    U->>I: authorization request
    I->>U: login and consent
    I-->>U: 302 /auth/oidc/callback?code=...&state=...

    U->>E: GET /auth/oidc/callback?code&state + state cookie
    activate E
    Note right of E: responseProvider<br/>verify state cookie and the state parameter
    E->>P: POST token endpoint (code, code_verifier, client secret)
    P->>I: forward to the IdP token endpoint
    I-->>P: id_token (+ access token)
    P-->>E: token response
    opt JWKS not inlined in the tenant config
        E->>P: GET jwks_uri
        P->>I: forward
        I-->>P: signing keys
        P-->>E: JWKS (cached)
    end
    Note right of E: Verify the ID token signature (RS256 / ES256), iss, aud,<br/>exp, nonce. Map the user claim, sign session cookie
    E-->>U: 302 Location: /app<br/>Set-Cookie: __Host-auth_session, state cookie cleared
    deactivate E

    U->>E: GET /app + session cookie
    activate E
    Note right of E: onClientRequest verifies the session,<br/>strips spoofed X-Auth-*, adds X-Auth-User
    E->>O: GET /app + X-Auth-User
    O-->>E: response
    E-->>U: response
    deactivate E
```

</details>

Rendered PNG/SVG copies of every diagram are in [`docs/img`](docs/img), with the sources and notes in
[`docs/flow.md`](docs/flow.md).

---

## Configuration

Configuration has three layers:

1. Property Manager variables select the tenant and hold secrets ([below](#property-manager-variables)).
2. Tenant JSON (inline or in EdgeKV) describes one IdP, plus optional per-tenant `security` overrides.
3. `src/config.js` holds global defaults and is compiled into the bundle.

### Property Manager variables

`PMUSER_` is added by Property Manager. Set all of them to **Hidden**, and **not Sensitive**.

| Variable | Required | Purpose |
|---|---|---|
| `AUTH_SESSION_SECRET` | yes | HMAC secret for cookies, at least 32 random characters |
| `BYPASS_EW_RP_EVENT` | yes | Initial value `true`. Toggled per request by the EdgeWorker |
| `AUTH_PENDING_STATE` | yes | Initial value empty. Carries the login-state cookie value from `onClientRequest` to `onClientResponse` |
| `AUTH_IDP_EKV` | one of these | EdgeKV reference `group/item` or `namespace/group/item` |
| `AUTH_IDP_JSON` | one of these | Inline tenant JSON (up to 8 KB) |
| `SAML_IDP_ENTITY_ID`, `SAML_IDP_SSO_URL`, `SAML_IDP_CERT` | one of these | Legacy SAML-only variables |
| `AUTH_OIDC_CLIENT_SECRET` | OIDC code flow | One client secret for all tenants on the property. A tenant can instead carry its own in EdgeKV |
| `AUTH_REPLAY_EKV_NAMESPACE` | optional | Enables the [replay cache](#replay-cache-optional) |
| `AUTH_REPLAY_EKV_GROUP` | optional | Replay cache group, default `replay` |
| `AUTH_SESSION_SECRET_PREVIOUS` | optional | Old secret, accepted for verification only during a [rotation](#rotating-the-session-secret) |

Optional [runtime settings](#runtime-settings) variables (all `PMUSER_AUTH_*`, create only the ones you use):
`PATH_PREFIX`, `COOKIE_NAME`, `STATE_COOKIE_NAME`, `COOKIE_DOMAIN`, `COOKIE_PATH`, `COOKIE_SAMESITE`, `BASE_URL`,
`AFTER_LOGOUT_URL`, `UNAUTHENTICATED_MODE`, `UNAUTHENTICATED_JSON`, `STATUS_PATHS` and `CORS_PREFLIGHT`.

### Selecting a tenant

The variables are checked in this order and the first one that is set wins:

| Mode | Variable | Best for |
|---|---|---|
| **EdgeKV reference** | `AUTH_IDP_EKV` | An IdP shared by many properties: maintained once, and changes apply in about a minute with no property activation |
| **Inline JSON** | `AUTH_IDP_JSON` | A one-off tenant, or deployments without EdgeKV |
| **Legacy SAML** | `SAML_IDP_*` | Existing SAML setups. These keep the `/saml/*` endpoints |

Set the variables per property, or per hostname or path with rules and the **Set Variable** behavior. When a rule
overrides a variable:

* Place it above the rule that holds the EdgeWorker behavior, as a sibling or earlier rule, never as a child.
* A Set Variable value is limited to 1024 characters (a variable's default value can be up to 8 KB). A full
  tenant JSON with a certificate is usually over the limit, so override the short EdgeKV reference
  (`AUTH_IDP_EKV`) rather than `AUTH_IDP_JSON`.

### SAML tenant

```json
{
  "protocol": "saml",
  "entityId": "https://idp.example.com/metadata",
  "ssoUrl": "https://idp.example.com/sso",
  "certificates": ["MIIDdDCCAlyg…"],
  "spEntityId": "/auth/saml/metadata",
  "acsPath": "/auth/saml/acs",
  "nameIdFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
}
```

| Field | Required | Default | Notes |
|---|---|---|---|
| `entityId` | yes | | The IdP's entity ID. Checked against the response `Issuer` |
| `ssoUrl` | yes | | IdP single sign-on URL (HTTP-Redirect binding), `https` only |
| `certificates` | yes | | IdP signing certificates, base64 DER (PEM headers optional). List several during a rollover |
| `spEntityId` | no | `/auth/saml/metadata` | This SP's entity ID and expected audience. An `https` URL, or a path under the site's base URL |
| `acsPath` | no | `/auth/saml/acs` | Path of the assertion consumer endpoint |
| `nameIdFormat` | no | `…:unspecified` | `NameIDPolicy` format requested |

You can generate the tenant JSON from IdP metadata, either a file or an `https` URL:

```sh
npm run idp:import -- idp-metadata.xml --out idp.json                 # EdgeKV item JSON
npm run idp:import -- https://idp.example.com/metadata --format vars  # legacy SAML_IDP_* values
```

### OIDC tenant

```json
{
  "protocol": "oidc",
  "issuer": "https://idp.example.com",
  "clientId": "my-client-id",
  "flow": "code",
  "clientAuth": "client_secret_basic",
  "scopes": ["openid", "email", "profile"],
  "userClaim": "email",
  "authParams": { "prompt": "select_account" },
  "backchannel": { "https://idp.example.com": "https://idp-proxy.example.net/my-idp" }
}
```

| Field | Required | Default | Notes |
|---|---|---|---|
| `issuer` | yes | | `https` URL. Must equal the `iss` of the discovery document and of ID tokens |
| `clientId` | yes | | |
| `clientSecret` | no | | EdgeKV items only (rejected in inline JSON). Falls back to `AUTH_OIDC_CLIENT_SECRET` |
| `flow` | no | `code` | `code` = authorization code + PKCE (S256) + nonce. `form_post` = `id_token` delivered by browser POST + nonce |
| `clientAuth` | no | `client_secret_basic` | Also `client_secret_post` or `none`. Code flow only |
| `scopes` | no | `openid email profile` | Must include `openid` |
| `userClaim` | no | `sub` | Claim forwarded as `X-Auth-User` |
| `authParams` | no | `{}` | Extra authorization parameters (for example `prompt`, `hd`). Protocol parameters and enforced ones (`max_age`, `acr_values`, `claims`) can't be overridden |
| `authorizationEndpoint`, `tokenEndpoint`, `jwksUri` | no | from discovery | Set these to skip discovery |
| `jwks` | no | fetched from `jwksUri` | Inline `{"keys": […]}`. Avoids any JWKS fetch, but must be updated when the IdP rotates keys |
| `backchannel` | no | none | See [Back-channel proxy](#back-channel-proxy) |
| `redirectPath` | no | `/auth/oidc/callback` | Callback path |

**Client secret.** Needed for `client_secret_*`. It is read from the tenant's EdgeKV item (`"clientSecret": "…"`,
per tenant), falling back to the property variable `AUTH_OIDC_CLIENT_SECRET` (one secret for all tenants).
`clientSecret` is rejected in `AUTH_IDP_JSON`, so secrets never sit in the property. Anyone who can read the
namespace (through an EdgeKV token or the EdgeKV API) can read it. EdgeKV data is encrypted at rest, and the
EdgeWorker never logs it or puts it in a cookie.

#### Back-channel proxy

EdgeWorkers `httpRequest()` can only reach hostnames served by Akamai. Discovery, JWKS and the token endpoint
must therefore be reached through an Akamai-served proxy: a small property, or path rules on an existing one,
whose origin is the IdP host, with origin TLS verification on and caching off for the token path. `backchannel`
maps each IdP URL prefix to its proxy URL:

| IdP URL | Requested as |
|---|---|
| `https://idp.example.com/oauth2/token` | `https://idp-proxy.example.net/my-idp/oauth2/token` |

Some IdPs use several hosts, and each one needs an entry.

To avoid the back-channel entirely, use `"flow": "form_post"` with inline `jwks` and an explicit
`authorizationEndpoint`. This makes no server-side calls, but needs an IdP that supports
`response_mode=form_post`.

**Caching.** Tenant configs are kept in the EdgeWorkers
[`lru-cache`](https://techdocs.akamai.com/edgeworkers/docs/lru-cache), per instance, for
`tenants.cacheTtlSeconds` (60 s). Discovery documents and JWKS are kept for `oidc.metadataCacheSeconds` (1 h).
An unknown `kid` triggers at most one JWKS refetch per `oidc.jwksMinRefreshSeconds`. Concurrent misses are
coalesced and failures are never cached. Requests with a valid session load no tenant config at all.

### Per-tenant security settings

Every tenant may carry a `security` object. Defaults come from `tenantDefaults` in `src/config.js`, and a tenant
overrides only what it needs:

```json
{ "protocol": "saml", "entityId": "…", "ssoUrl": "…", "certificates": ["…"],
  "security": { "allowSha1": true, "sessionTtlSeconds": 3600 } }
```

| Setting | Default | Applies to | Meaning |
|---|---|---|---|
| `clockSkewSeconds` | `120` | all | Clock skew allowed for time-based checks |
| `sessionTtlSeconds` | `28800` (8 h) | all | Edge session lifetime. SAML `SessionNotOnOrAfter` can only shorten it |
| `replayCache` | `auto` | all | `auto`: use the replay cache if configured (required for unsolicited SAML). `required`: refuse logins if it isn't configured. `off`: never check |
| `replayCacheFailure` | `closed` | all | If EdgeKV is unreachable: `closed` = 503, `open` = allow and log |
| `requireSignedAssertion` | `true` | SAML | A signed Response alone isn't enough |
| `allowSha1` | `false` | SAML | Accept SHA-1 signatures and digests |
| `allowUnsolicited` | `false` | SAML | Accept IdP-initiated SSO. Needs the replay cache unless `replayCache` is `off` |
| `forceAuthn` | `false` | SAML | Send `ForceAuthn="true"` |
| `algorithms` | RS, PS and ES 256 to 512 | OIDC | Accepted ID-token algorithms. `none` and HS* are never accepted |
| `maxAge` | `null` | OIDC | Sends `max_age`, then requires `auth_time` and checks the authentication is no older than this many seconds |
| `acrValues` | `null` | OIDC | Sends `acr_values`, then requires the `acr` claim to be one of them, for example to enforce MFA |

Unknown keys, settings for the other protocol and invalid values are all rejected with a 500, so a typo can never
silently weaken a tenant. The same applies to unknown top-level fields. Use `description` for notes.

### Identity headers

Origins receive one header for the user and one for each mapped attribute or claim. The defaults live in
`src/config.js`:

```js
headers: {
  user: 'X-Auth-User',                 // SAML NameID, or the OIDC userClaim
  attributes: {
    email: 'X-Auth-Email',             // SAML Attribute Name / OIDC claim name -> request header
    groups: 'X-Auth-Groups',
  },
  stripPrefixes: ['X-Auth-'],
},
```

A tenant can supply its own `headers` object. Its `attributes` map replaces the global one instead of merging with
it, and `"user": ""` turns the user header off:

```json
{ "headers": { "user": "X-Auth-Id", "attributes": { "mail": "X-Auth-Mail", "memberOf": "X-Auth-Roles" } } }
```

Every configured header name must start with one of `headers.stripPrefixes`. Before it sets the real headers, the
edge removes every request header with a strip prefix, on protected and unprotected paths alike, so a client can't
spoof them. With the default prefix that removes anything named `X-Auth-*`. If you change the prefix, change it
for every tenant.

The edge resolves the mapped headers at login and stores them in the signed session cookie (about 3.8 KB at most),
so keep the list short. Multiple values are comma-joined. A value with any character outside
`[A-Za-z0-9 ._@+=:/-]` is percent-encoded, so origins can `decodeURIComponent` each element.

### Authorization rules

By default the edge accepts any user the IdP authenticates. A tenant can add an `authorization` object to narrow
that. Every rule you configure must pass. A user who fails gets a 403 and no session:

```json
{
  "authorization": {
    "allowedEmailDomains": ["example.com", "example.org"],
    "requireEmailVerified": true,
    "requireClaims": { "groups": ["staff", "admins"], "hd": ["example.com"] }
  }
}
```

| Field | Meaning |
|---|---|
| `allowedEmailDomains` | The domain of the email must match one of these exactly (case-insensitive, so `sub.example.com` doesn't match `example.com`) |
| `emailClaim` | Attribute or claim that holds the email. Default `email`. A SAML NameID containing `@` is used if the attribute is missing |
| `requireEmailVerified` | OIDC only. Requires `email_verified` to be true |
| `requireClaims` | Map of attribute or claim name to a list of accepted values. The user needs at least one value for each name. Comparison is case-sensitive |

Log lines for rejections name the rule and leave out the user's values. Invalid rules (empty lists, unknown keys,
`requireEmailVerified` on a SAML tenant) return a 500, so a typo can't leave a tenant open.

### Runtime settings

Each setting defaults to its value in `src/config.js`. A Property Manager variable overrides it per property,
hostname or path, with no rebuild. Unset variables change nothing. An invalid value returns a 500 instead of being
ignored.

| Variable | Overrides | Notes |
|---|---|---|
| `AUTH_PATH_PREFIX` | `paths.pathPrefix` | For example `/sso`. Segments of letters, digits, `-`, `_`, `.` |
| `AUTH_COOKIE_NAME`, `AUTH_STATE_COOKIE_NAME` | `session.cookieName`, `session.stateCookieName` | Must differ from each other |
| `AUTH_COOKIE_DOMAIN` | `session.cookieDomain` | A parent domain of the request host. See below |
| `AUTH_COOKIE_PATH` | `session.cookiePath` | Default `/` |
| `AUTH_COOKIE_SAMESITE` | `session.sameSite` | `Lax` (default), `Strict` or `None` |
| `AUTH_BASE_URL` | `baseUrl` | `https` origin only |
| `AUTH_AFTER_LOGOUT_URL` | `afterLogoutUrl` | A local path |
| `AUTH_UNAUTHENTICATED_MODE` | `unauthenticated.mode` | See [unauthenticated requests](#unauthenticated-requests) |
| `AUTH_UNAUTHENTICATED_JSON` | `unauthenticated.jsonRequests` | |
| `AUTH_STATUS_PATHS` | `unauthenticated.statusPaths` | Comma-separated path prefixes |
| `AUTH_CORS_PREFLIGHT` | `unauthenticated.corsPreflight` | |

The default cookie names start with `__Host-`, and browsers only accept that prefix with `Secure`, `Path=/` and no
`Domain`. If you set a `Domain` or a `Path` other than `/`, pick names without the prefix. The edge refuses the
request if you combine them.

Setting a cookie `Domain` does not give single sign-on across subdomains. Sessions are bound to the site's base
URL, so each host still signs in on its own.

#### Rotating the session secret

Replacing `AUTH_SESSION_SECRET` signs everyone out. To rotate without that:

1. Set `AUTH_SESSION_SECRET_PREVIOUS` to the current secret, and `AUTH_SESSION_SECRET` to a new one (at least 32
   characters). Activate. New logins use the new secret, and existing sessions and in-flight logins keep
   working.
2. Once the longest session lifetime has passed (`sessionTtlSeconds`, 8 hours by default), remove the `PREVIOUS`
   variable.

#### Unauthenticated requests

By default, a GET or HEAD request without a valid session is redirected to the IdP, and any other method gets a
401. You can change that:

| Setting | Values | Effect |
|---|---|---|
| `mode` | `redirect` (default), `status` | `status` answers every unauthenticated request with 401 |
| `statusPaths` | list of path prefixes | Those paths always get 401. Useful for `/api/` |
| `jsonRequests` | `redirect` (default), `status` | With `status`, requests that send `Accept: application/json` (listed before `text/html`) or `X-Requested-With: XMLHttpRequest` get 401 |
| `corsPreflight` | `deny` (default), `pass` | With `pass`, a CORS preflight (`OPTIONS` with `Origin` and `Access-Control-Request-Method`) goes to the origin unauthenticated, with no identity headers |

Browsers send preflights without cookies, so a single-page app calling a protected API needs `corsPreflight=pass`,
with the origin answering the preflight. The default ensures no unauthenticated request reaches the origin.

### Global settings (`src/config.js`)

| Setting | Default | Meaning |
|---|---|---|
| `baseUrl` | `null` | Public origin of the site. `null` uses `https://<request host>` |
| `paths.pathPrefix` | `/auth` | Prefix of the auth endpoints |
| `paths.legacySamlPrefix` | `/saml` | Legacy SAML endpoint aliases (`null` disables) |
| `protect.include` / `protect.exclude` | `['/']` / `['/favicon.ico', '/public/']` | Path prefixes that require sign-in, evaluated inside the paths your EdgeWorker rule already matches |
| `headers.user` / `headers.attributes` / `headers.stripPrefixes` | see above | Identity headers, and the prefixes stripped from every request |
| `session.cookieName`, `session.stateCookieName` | `__Host-auth_session`, `__Host-auth_state` | Cookie names |
| `session.cookieDomain`, `session.cookiePath`, `session.sameSite` | `null`, `/`, `Lax` | Cookie attributes |
| `unauthenticated.*` | see [above](#unauthenticated-requests) | Behavior for requests without a session |
| `session.stateTtlSeconds` | `600` | How long a login can take |
| `afterLogoutUrl` | `/` | Where `/auth/logout` sends the user |
| `tenants.edgekv.defaultNamespace` | `saml` | Namespace for `group/item` references |
| `tenants.cacheTtlSeconds` | `60` | How long a tenant config is cached |
| `oidc.defaultScopes` | `openid email profile` | Scopes when a tenant sets none |
| `oidc.metadataCacheSeconds` | `3600` | Discovery and JWKS cache lifetime |
| `oidc.backchannelTimeoutMs` | `3000` | Timeout for IdP calls |
| `security.maxCallbackBytes` | `262144` | Largest callback body accepted |
| `tenantDefaults` | see [security settings](#per-tenant-security-settings) | Defaults for every tenant's `security` |

---

## Examples

### Multi-tenant property: one EdgeWorker, two IdPs

Store each IdP once in EdgeKV, then select it per hostname with a short reference. The Set Variable rules sit **above**
the rule holding the EdgeWorker behavior.

```
Default rule
├── Rule: "Tenant A"   (hostname is a.example.com)   Set Variable  PMUSER_AUTH_IDP_EKV = tenants/a-idp
├── Rule: "Tenant B"   (hostname is b.example.com)   Set Variable  PMUSER_AUTH_IDP_EKV = tenants/b-idp
└── Rule: "Edge auth"  (path matches /app/* and /auth/*)   EdgeWorkers behavior: <ewId>
```

```sh
akamai edgekv write jsonfile staging    saml tenants a-idp a-idp.json
akamai edgekv write jsonfile production saml tenants a-idp a-idp.json
```

### Stricter tenant (OIDC with enforced MFA and re-authentication)

```json
{
  "protocol": "oidc",
  "issuer": "https://idp.example.com",
  "clientId": "my-client-id",
  "clientSecret": "…",
  "userClaim": "email",
  "backchannel": { "https://idp.example.com": "https://idp-proxy.example.net/my-idp" },
  "security": {
    "sessionTtlSeconds": 3600,
    "maxAge": 900,
    "acrValues": ["urn:example:loa:mfa"]
  }
}
```

### OIDC without a back-channel proxy (`form_post`)

```json
{
  "protocol": "oidc",
  "issuer": "https://idp.example.com",
  "clientId": "my-client-id",
  "flow": "form_post",
  "authorizationEndpoint": "https://idp.example.com/authorize",
  "jwks": { "keys": [ { "kty": "RSA", "kid": "…", "n": "…", "e": "AQAB" } ] }
}
```

### Forwarding SAML attributes and OIDC claims to the origin

In `src/config.js`, then rebuild:

```js
headers: { user: 'X-Auth-User', attributes: { email: 'X-Auth-Email', groups: 'X-Auth-Groups' } },
```

Your origin then sees `X-Auth-User`, `X-Auth-Email` and `X-Auth-Groups` on every authenticated request.

### Checking behavior from the command line

```sh
curl -si https://app.example.com/                 # no session: 302 to the IdP, plus a __Host-auth_state cookie
curl -si -H 'X-Auth-User: attacker' https://app.example.com/   # spoofed identity headers are stripped
```

---

## EdgeKV

EdgeKV is optional. It is needed for [tenant references](#selecting-a-tenant), per-tenant client secrets and the
replay cache. Without it, inline and legacy variables still work, and EdgeKV references fail closed.

The bundle uses Akamai's [EdgeKV helper library](https://techdocs.akamai.com/edgekv/docs/download-the-helper-library-1)
(`src/edgekv.js`, Apache 2.0, unmodified) and needs an access token for **every namespace a property may
reference**. `group/item` references use `tenants.edgekv.defaultNamespace` (`saml`).

1. Create the namespace on each network, with a retention period and access group (`--groupId 0` is unrestricted):
   `akamai edgekv create ns staging saml --retention 0 --groupId 0` (and `production`). Check `--help` for your options.
2. Make sure `src/edgekv.js` is Akamai's helper (v0.6.2 or later).
3. Create a token and save it as `src/edgekv_tokens.js` (git-ignored; start from
   [`src/edgekv_tokens.example.js`](src/edgekv_tokens.example.js)):

   ```sh
   akamai edgekv create token edge-auth --save_path=src --staging=allow --production=allow \
     --ewids=<ewId> --namespace=saml+r
   ```

   Use a read-only token for tenant namespaces and a read-write token for the replay namespace. **The helper looks
   tokens up as `"namespace-<name>"`, but the CLI can write plain `"<name>"` keys.** Rename the key by hand (for
   example `"saml"` becomes `"namespace-saml"`). `npm run build` fails if they don't match, because otherwise the
   error only appears on the edge as "MISSING ACCESS TOKEN".
4. Write tenant items: `akamai edgekv write jsonfile staging saml tenants a-idp a-idp.json`.
5. Run `npm run build`. Without the token file, the build bundles a stub and prints a note.

### Replay cache (optional)

Makes each SAML assertion, and each OIDC `form_post` ID token, usable only once. The code flow doesn't need it,
because the IdP enforces single use of codes. It is checked only when a callback is consumed, never on ordinary
authenticated requests.

* Enable it per property with `AUTH_REPLAY_EKV_NAMESPACE` (group from `AUTH_REPLAY_EKV_GROUP`, default `replay`).
* The token file needs a read-write token for that namespace. Give the namespace a short retention period,
  because entries aren't needed after the artifact expires.
* A local `lru-cache` catches replays on the same instance. After that, EdgeKV is read, then written with
  `{exp}`, the artifact's last acceptable instant. Keys are SHA-256 hashes of tenant, kind and ID.
* EdgeKV is eventually consistent and read-then-write isn't atomic. A replay sent to a different edge server
  within the propagation window can still get through, so the cache narrows the window without closing it.

---

## Security

**SAML** (`src/protocols/saml`)
* A strict XML parser of its own. It rejects DTDs and entities, so XXE and entity-expansion attacks don't work.
  Comments are dropped and text is concatenated, which blocks NameID comment-injection (CVE-2017-11427 class).
* XML-DSig with Exclusive C14N, including `InclusiveNamespaces`, checked against xml-crypto in the tests. Exactly
  one Reference, pointing at the enveloping element by a unique ID. Only the enveloped-signature and exc-c14n
  transforms are accepted, and `ds:KeyInfo` is ignored: only the configured certificates are trusted.
* Signature-wrapping defenses: exactly one Assertion, as a direct child of the Response. No other `ds:Signature`
  elements. Data is read only from the verified element.
* Checked: Status, Issuer, Destination, InResponseTo, bearer SubjectConfirmation, Conditions, AudienceRestriction
  and that an AuthnStatement is present. Unknown conditions are rejected. SHA-1 is off by default.

**OIDC** (`src/protocols/oidc`)
* `state` is bound to the browser through the signed state cookie. PKCE S256 (code flow) and `nonce` (both flows)
  are required. `max_age` and `acr_values` are enforced when requested. RFC 9207 `iss` is checked when present.
* The ID token's signature is verified with an asymmetric algorithm from an allowlist. `none`, HS* key confusion
  and `crit` headers are rejected. Claims checked: `iss`, `aud`/`azp`, `exp`, `iat`, `nbf`, `nonce`, `sub`.

**Both**
* `returnTo` is limited to local paths, so it can't be an open redirect.
* Client-supplied identity headers are always stripped.
* Cookies are `__Host-`, `Secure` and `HttpOnly`.
* Misconfiguration fails closed: invalid or missing settings return 500, an unavailable EdgeKV or IdP back-channel
  returns 503, and rejected sign-ins return 403. The cause is always written to the EdgeWorker log.

**Your part.** Make your origin trust `X-Auth-*` headers only from Akamai (Site Shield, mTLS or an origin auth
header). If protected responses are personalized, make them `no-store` or private-cacheable.

---

## Limits and performance

Measured on the Dynamic Compute tier (200) on staging with real SAML responses. Your numbers will vary.

| | Typical | Large assertion (about 180 KB, 500 claims) |
|---|---|---|
| CPU per SAML callback | about 3 to 4 ms | about 30 ms average, under 110 ms worst seen |
| Memory | under 1 MB | about 3.5 MB average |
| Wall time | under 10 ms | about 110 ms average |

* Callbacks over `security.maxCallbackBytes` (256 KB) are rejected with 403 before parsing. That is roughly 500
  claims with a few values each.
* Requests with a valid session cost only a cookie check. No tenant config, IdP or EdgeKV access.
* The session cookie is capped at about 3.8 KB. Mapping too many attributes fails with a 500 and a log line.
* Every protected request runs `onClientRequest` before the cache, even for cacheable objects, so it counts as an
  EdgeWorker event. Protecting static assets multiplies event counts.

## Limitations

* SAML does not support encrypted assertions, and AuthnRequests are sent unsigned.
* OIDC does not support `private_key_jwt` client authentication, UserInfo, or access-token and refresh-token
  handling. The edge builds its own session from the ID token.
* Logout is local only. There is no SAML Single Logout or OIDC RP-initiated logout.
* Sessions can't be revoked server-side. One is valid until it expires, and replacing `AUTH_SESSION_SECRET`
  without a `PREVIOUS` value ends all of them.
* Sessions are per hostname (`__Host-` cookies), so subdomains don't share one. Each host signs in on its own,
  and the IdP's own session usually makes that seamless.
* A browser can have one login in flight, and each hostname uses one tenant, because the auth endpoints are per host.
* Authorization covers only the per-tenant email-domain and claim rules. The edge makes no per-resource decisions.
* Changing the IdP inside an EdgeKV item doesn't invalidate existing sessions, because sessions are bound to the
  reference. Point the tenant at a new item, or rotate the session secret, to force a re-login.

---

## Troubleshooting

To see handler logs and the `cpu_time`/`memory_usage` of a request, send an EdgeWorker debug token:

```sh
TOKEN=$(akamai edgeworkers auth --expiry 15 <hostname> | grep -o 'eyJ[A-Za-z0-9._-]*')
curl -si -H "Akamai-EW-Trace: $TOKEN" -H "Pragma: akamai-x-ew-debug, akamai-x-ew-debug-rp" https://<host>/…
```

Look at the `X-Akamai-EdgeWorker-ResponseProvider-Log` and `…-Info` response headers (and the `…-Log` / `…-Info`
variants for `onClientRequest`).

| Symptom or log line | Likely cause |
|---|---|
| `No IdP configured: set …` | No tenant variable is visible to the EdgeWorker. Check the rule is **above** the EdgeWorker rule, not a child, and that the value is under 1024 characters if set by a rule |
| `PMUSER_AUTH_SESSION_SECRET must be set…` (500) | Missing, too short (under 32 chars) or marked Sensitive |
| `auth rejected … callback: no pending login state` (403) | The state cookie wasn't returned. Cookie blocked, login took longer than 10 minutes, or the host changed between login start and callback |
| `auth rejected … callback: callback body too large` | Response over `security.maxCallbackBytes` |
| `auth rejected saml callback: …` | Signature, audience, destination or time check failed. The reason follows the colon. Check clock skew and that the certificates are the IdP's current ones |
| `auth rejected oidc callback: …` | Token exchange or ID token validation failed. The reason follows the colon |
| `backchannel POST … failed` (503) | The proxy hostname isn't reachable, or doesn't map to the IdP path. Check the `backchannel` entry |
| `EdgeKV read of … failed` / `MISSING ACCESS TOKEN` | Token file missing the namespace, key not named `namespace-<name>`, or the item isn't on this network |
| `Session cookie too large` (500) | Too many attributes mapped in `headers.attributes` |
| Login loops back to the IdP | Session cookie not stored: check the cookie in the browser, and that `AUTH_SESSION_SECRET` is the same across all properties and versions in use |
| `auth rejected … not authorized: …` (403) | The user failed a tenant `authorization` rule. The reason names the rule, not the value |
| 500 right after setting a runtime variable | The value failed validation. The log line names the variable |
| Browser CORS preflight gets 401 | Set `AUTH_CORS_PREFLIGHT` to `pass` |
| Everyone signed out after a secret change | Use `AUTH_SESSION_SECRET_PREVIOUS` for a [rotation](#rotating-the-session-secret) |
| Origin never sees `X-Auth-User` | The request path isn't matched by the EdgeWorker rule, or is excluded by `protect.exclude` |

---

## Development

```sh
npm install
npm test          # 100+ tests on Node, no Akamai account needed
npm run build     # dist/edge-auth.tgz
```

* EdgeWorkers built-ins (`crypto`, `encoding`, `log`, `create-response`, `http-request`) and the EdgeKV helper are
  mapped to stubs by `test/setup/hooks.mjs`. `lru-cache` resolves to the npm package, which has the same API.
* SAML test responses are signed with **xml-crypto**, an independent XML-DSig implementation. OIDC tests run against
  a mock IdP that enforces PKCE and client authentication.
* The keys in `test/fixtures` are test-only (see `test/fixtures/README.md`).
* Performance scripts (offline, Node): `scripts/bench-saml.mjs`, `scripts/bench-saml-cold.mjs` (CPU),
  `scripts/mem-profile.mjs` (retained memory per stage) and `scripts/mem-alloc.mjs` (allocation per stage). Run
  them with `node --import ./test/setup/register.mjs <script>`. The script headers show extra flags.

```
src/
  main.js              routing: gate (onClientRequest) + auth endpoints (responseProvider)
  config.js            global settings (variables, paths, cookies, headers, protocol defaults)
  edgekv.js            Akamai's EdgeKV helper (Apache 2.0)
  core/                tenant config + cache, session/state cookies, identity headers,
                       HMAC tokens, replay cache, back-channel (httpRequest)
  protocols/saml/      AuthnRequest, XML parser, Exclusive C14N, XML-DSig, Response validation
  protocols/oidc/      authorization code + PKCE, form_post, discovery, JWKS, JWT verification
scripts/               build, SAML metadata import, benchmarks
test/                  unit and end-to-end tests with EdgeWorkers stubs
docs/                  diagrams (Mermaid sources and rendered images)
```

---

## License

[Apache License 2.0](LICENSE)

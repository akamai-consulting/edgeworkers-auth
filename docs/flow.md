# How the EdgeWorker authenticates requests

Participants: **User** (browser), **Edge** (Akamai property rules plus the EdgeWorker's
`onClientRequest`, `responseProvider` and `onClientResponse` handlers), **EdgeKV** (tenant config,
optional replay cache), **IdP** (SAML or OIDC provider), **IdP proxy** (an Akamai-served hostname the
EdgeWorker uses for OIDC back-channel calls) and **Origin**. No session is stored server-side:
state and session are HMAC-signed cookies.

Rendered copies of the diagrams below are in `img/` (`.png` and `.svg`).

## 1. SAML 2.0 login (SP-initiated, Web SSO)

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

## 2. OIDC login (authorization code flow with PKCE)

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

## 3. Where each handler runs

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

## 4. Data flow diagrams

Rendered copies: `img/dfd-saml`, `img/dfd-oidc`. Solid lines are request/response traffic, dotted lines are EdgeKV reads and writes. No session is stored server-side: the cookies in the browser are the only state, and they are HMAC-signed.

### SAML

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

### OIDC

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

## Notes

- **Why three handlers:** `onClientRequest` runs before the cache and makes the allow/redirect decision. Only a `responseProvider` can read a POST body, so SAML callbacks are handled there. `onClientResponse` adds the state cookie, because a `Set-Cookie` on a response built in `onClientRequest` is otherwise dropped by the edge (this avoids needing `cookie.pass-set-cookie-policy = ALWAYS`).
- **Rule ordering:** variables that choose the tenant must be set in a rule evaluated *before* the rule that holds the `edgeWorker` behavior; later or child rules are not visible to the EdgeWorker.
- **Trust boundary:** the origin only ever sees `X-Auth-*` headers set by the EdgeWorker, since any client-supplied ones are removed first.
- **Back-channel:** the IdP proxy is only needed for OIDC token and JWKS calls, which EdgeWorker sub-requests must send to an Akamai-served hostname. SAML needs no back-channel because the signed response arrives through the browser.

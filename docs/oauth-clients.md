# OAuth clients and tokens

The MCP Streamable HTTP endpoint is `/mcp`. In default built-in OAuth mode the server publishes
metadata at `/.well-known/oauth-authorization-server` and
`/.well-known/oauth-protected-resource`, with authorization and
token exchange under `/oauth/authorize` and `/oauth/token`.

**Unknown clients can connect without preregistration.** For each HTTPS URL-form
OAuth `client_id`, SSH-MCP retrieves the Client ID Metadata Document (CIMD)
over certificate-validated HTTPS, validates its exact client ID and registered redirect URI (allowing only the
port to vary for an HTTP loopback callback), and displays the client name, document URL and callback before asking the
operator to authorize it with the private login key. The claimed client name
is **not** independently attested. Inspect the actual metadata and callback
origin before approving an unfamiliar client.

The server accepts several approved OAuth clients concurrently. Their codes,
refresh sessions and MCP audit views are client-bound. The Operator Console
remains the separately password-protected view of all host activity.
Signed SSH inventory, restricted-host approvals and sudo policy still apply:
OAuth consent alone does not authorize arbitrary SSH access.

The login page derives a narrow `form-action` CSP origin from the **verified
callback for that request**, not from untrusted parameters or a global
allowlist. Origins associated with valid authorized sessions survive restart.
The metadata fetch is bounded, pins publicly routable IPs and rejects HTTP,
redirects and private-network endpoints. In standalone/offline mode,
the designated configured client identity and redirect allowlist are used
only for that fallback; with remote validation enabled they **do not**
limit which newly verified CIMD clients can request authorization.
Historical shared audit actors are normalized through the documented
an explicitly reviewed offline conversion for retained older databases, not runtime ChatGPT-specific exceptions.

MCP clients without HTTPS CIMD may use the optional default-enabled
RFC 7591 Dynamic Client Registration compatibility endpoint described below.

## Connection procedure

1. Put the server behind authenticated HTTPS, set `MCP_ISSUER` to
   the exact proxy origin, and connect to issuer + `/mcp`.
2. Keep remote CIMD metadata validation **enabled**. The example's
   client registry provides an explicit offline fallback, but other HTTPS
   CIMD clients do not need preconfigured identity or origin entries.
   Unknown clients must pass metadata and redirect checks and must be
   approved separately on the OAuth consent page.
3. Request `mcp.access` for `ping` and `ssh.execute` for SSH,
   job, batch and file tools. A tool cannot override inventory hosts.
4. Enter `MCP_LOGIN_KEY` on the OAuth screen. It is **not** the
   Console password or the remote SSH identity.
5. The client exchanges a PKCE authorization code for a bearer token
   using S256 and an RFC 7636-compliant 43–128 character verifier.
   The server rejects malformed challenges and verifiers rather than
   issuing tokens for weak one-character proofs. If supported, the
   client rotates refresh tokens within its authorized absolute session.

Access tokens expire within 15 minutes. Supported absolute session
periods include 1 hour, 8 hours, 1 day, 7 days and 30 days.
Refresh tokens are hashed in private SQLite and bound to their
originating client/session; revocation blocks renewal. Previously
issued access tokens can remain active until their own expiry.

## External authorization server

External mode delegates registration, authorization-code login and refresh
to a configured HTTPS OIDC issuer. The MCP URL and local Console stay
unchanged. Configure the server using
[external OAuth settings](configuration.md#external-oauth-mode).
Use predefined public clients, one per independently authorized agent,
PKCE S256, approved exact redirect URIs (native loopback callbacks may
use the standards-defined dynamic port), and a dedicated access-token
audience matching the full MCP resource URL. Disable implicit and password
grants and service accounts. Request the existing required MCP scopes and
offline access if the issuer and client support it. Do not include unrelated
resource audiences or rely on a client-supplied display name.

### Access token contract

* Issuer discovery must return the exact configured HTTPS issuer and an
  HTTPS JWKS URI on the same trusted origin. No redirects, token-supplied
  key URLs or per-request introspection.
* RS256 signature, a bounded key identifier, exact issuer, exclusive
  resource audience (string or singleton list), integral expiry/issued-at
  and optional not-before, maximum 31-minute lifetime and 30-second skew.
* Access-token type: `typ=Bearer` claim or explicit `at+jwt` header
  without a conflicting token class. ID and refresh tokens are rejected.
* Immutable allowlisted subject, explicitly registered `azp` and a scope
  string containing required MCP scopes. A valid provider `sid` is needed
  for restricted host or privileged approval. The server namespaces it by
  issuer, subject and client; missing session identity never grants access.
* This is a deliberately narrow OIDC JWT contract, not a universal provider
  adapter. Verify actual issued and refreshed tokens before enrollment.

For example, in Keycloak create an OIDC realm with RS256 access tokens,
register each public client with standard flow and PKCE S256, restrict
redirects, disable Full Scope Allowed and add the access-token-only
audience mapper and required scopes. Remove unrelated audiences. Keep
authorized user subject IDs explicit. Use 30-minute access tokens and
configure offline sessions/rotation according to the operator's policy;
the resource server never handles refresh tokens or issuer credentials.

### Key rotation, outage and rollback

The verifier caches trusted keys in memory for five minutes, refreshes on
demand after expiry or on an unknown key (coalesced, at most once per
30 seconds), and uses a five-second total fetch deadline. The maximum age
since a validated fetch is 60 minutes; a successful refresh drops retired
keys. A restart during total issuer outage has an empty cache and fails
closed until trusted keys can be fetched. A warm cache can validate
unexpired known-key tokens within the stale bound. Login and renewal
remain issuer-dependent. A revoked external session cannot renew tokens,
but issued JWTs can remain usable until expiry. Local grant revocation is
independent. In a signing-key compromise, revoke affected issuer sessions,
rotate/remove the key and restart the verifier to invalidate its cache.
Publish the next verification key at least six minutes before use and
retain old keys for the maximum accepted token lifetime plus clock skew
after their final signing use.

Before switching modes, preserve the matching prior signed configuration,
image, credential bundle and audit database backup. Restart with the new
mode and reauthorize clients. Existing audit history remains visible to
the Console; legacy client-scoped ownership and grants are not inherited.
Check discovery, actual protected calls, refresh, approval isolation and
retired endpoints. Rollback restores the matching prior mode/configuration
and credentials, restarts, and requires client reauthorization. Local
`oauth-sessions` and DCR administration only manage legacy built-in state;
revoke external OAuth sessions at the issuer. The external resource server
does not maintain a local active OAuth session registry.

## Conversation- and agent-scoped grants

Restricted host or root operations always require a verified OAuth session
and operator approval. When a client supplies a validated conversation
identifier from a source explicitly declared for the authenticated OAuth
client in the signed `clients.<label>.conversation_id.sources` registry,
timed grants are conversation-scoped. A source can be a dedicated HTTP
header or an exact JSON-RPC `params._meta` name with an optional
nested field. For example, ChatGPT can declare `X-OpenAI-Session`
and Codex thread metadata; Antigravity can declare its exact conversation
metadata (not the root ID). No source is accepted globally. The generic
`X-SSH-MCP-Conversation` header is accepted only for a client that
explicitly configures it.

The identifier is **correlation**, not authentication. Malformed or
conflicting supplied identifiers are rejected; no transport session ID,
connection, IP address or request ID substitutes for a conversation.
Timed grants are scoped to the authenticated OAuth session, exact
conversation ID, host and permission type. Give each workflow its own
identifier; a static custom header does not separate conversations.

If a client sends **no conversation identifier**, timed grants instead apply
to the authenticated **operator + OAuth client identity**, across that agent's
conversations and OAuth logins, for the selected host and duration. The Console
shows the agent without a conversation number (for example, `demo-node-a[Claude]`)
and explains the wider scope. Other agents never inherit that grant. When a
conversation ID is present, grants remain bound to the **specific OAuth
session + conversation**; the Console shows a local numeric label such as
`demo-node-b[ChatGPT-1]`. These labels are for display, not authorization.
Verified clients without a configured label display as
`demo-node-b[Unknown-<fingerprint>]`, using a short, stable display-only hash
of the OAuth client ID to distinguish their individual grant/revoke controls;
the original client ID is not shown in the chip.

Host and root grants remain independently approved, expiring and revocable.
When approving timed root access on a restricted host with an existing shorter
SSH host grant, that prerequisite host grant is extended to the root grant's
expiry. It remains active if the root grant alone is revoked; revoke the host
grant separately to end SSH access. The approval dialog discloses this.
Agent-wide root grants are as broad as agent-wide host grants, so review
duration accordingly. Without a verified OAuth client identity, timed grants
remain unavailable and an explicit one-request approval is required.
Transport sessions, IPs, request IDs and untrusted client headers are never
used as grant identities. Generic binary upload remains a separate enhancement.

## Reverse proxy

Allow `/mcp`, OAuth protected-resource discovery and `/console` with
its subpaths. In built-in mode also allow `/oauth/*` and the
authorization-server metadata path; in external mode these issuance
routes are inactive and must not be redirected to another local issuer. Preserve incoming HTTPS scheme and
Host, and forward any configured client-specific conversation header unchanged.
Never substitute `X-Forwarded-For` or a request ID for a conversation.
Do not expose `/metrics`, `/ready` or `/health` publicly.
An existing proxy must implement this allowlist itself. The
[optional Caddy example](../examples/standalone/Caddyfile)
demonstrates equivalent routing.

## Dynamic Client Registration (DCR) compatibility

OAuth 2.0 Dynamic Client Registration (RFC 7591) is an optional legacy-client
interoperability path, **enabled by default**. The recommended method for
modern clients remains HTTPS Client ID Metadata Documents (CIMD). Setting
`MCP_DCR_ENABLED=false` disables DCR's endpoint and discovery advertisement,
without disabling CIMD. Managed signed installations may set
`oauth.dcr_enabled: false` in the non-secret service settings; absent means true.

When enabled, authorization-server discovery advertises
`registration_endpoint: https://YOUR_ISSUER/oauth/register`. This endpoint
accepts bounded RFC 7591 `application/json` for public clients using
`authorization_code`, `refresh_token`, `response_types: ["code"]` and
`token_endpoint_auth_method: "none"`. It returns HTTP 201 with an opaque
persistent `dcr_...` client ID; it returns **no client secret, access token,
SSH privilege or approval**. Confidential-client authentication and RFC 7592
remote registration modification/deletion are not implemented.

Clients registering `grant_types: ["authorization_code"]` receive **no refresh
token**, and subsequent refresh attempts are refused. A registration that
includes `"refresh_token"` in its grant types can rotate refresh credentials
within the operator-approved session. Existing CIMD refresh behavior is unchanged.

Registration redirects require HTTPS except HTTP loopback callbacks for
`application_type: "native"` clients. The server checks the client ID,
registered callback, issuer, resource and PKCE S256 at authorization/code
exchange. A native client's loopback IP/host, path and query must match the
registration; only its local port may vary, including when the saved native
loopback callback omitted a port. Untrusted LAN HTTP callbacks,
userinfo, fragments, unspecified schemes and open redirects are rejected.

On the browser authorization page, review the **exact registered client ID**,
self-asserted name, callback and requested OAuth scopes. For a DCR client, the
**Agent name** field is editable: initially it suggests the client's untrusted
`client_name`; after authorization it shows the most recent operator-approved
name. The approved name is saved as `operator_name` inside the existing private
`oauth_dcr_clients.metadata` JSON **only after successful operator login-key
authorization**. The name is a display label, never an OAuth identity or
permission; all sessions, audit actors and timed grants remain isolated by the
exact verified client ID. An unapproved registration displays **Unknown**.

Registrations and their operator-approved names persist indefinitely in the
existing private SQLite OAuth database until an administrator explicitly
revokes a registration. Every HTTP registration attempt (including malformed
JSON and oversized bodies) is rate-limited; the existing 4,096-registration
cap remains. OAuth sessions and tokens retain their independent expiry.
Approved names are loaded into a process-local map at startup and the entire
map is refreshed after registration, operator name approval, or revocation;
History and approval rendering never query SQLite per record. The administrative
CLI asks the running service to reload its name map through the owner-only
control socket (including no-op revocations). If the socket cannot be reached,
the CLI reports exit 2 after the database change; restart SSH-MCP before
relying on the display. For deliberate maintenance while the service is
stopped, pass `--offline` and restart afterward. Preserve the private SQLite
volume across upgrades and rollbacks.

### Operator-approved DCR agent names

DCR agent names no longer require an entry in the signed `clients` registry.
At every successful OAuth authorization the operator may accept or edit the
client's suggested name. The server stores the trusted display name against
that exact persistent DCR ID; a new registration requires its own operator
approval and never inherits the old registration's grants or name.

Only CIMD clients and explicit conversation-ID selectors need signed client
definitions. No signed client-label fallback applies to DCR registrations.

### Administrative inspection and revocation

From a trusted host/container environment with the project package available
and the private SQLite file accessible, list registrations:

```sh
python -m app.dcr_admin --db /PATH/TO/jobs.sqlite list
```

To revoke a verified client ID and all its active OAuth sessions:

```sh
python -m app.dcr_admin --db /PATH/TO/jobs.sqlite revoke dcr_EXACT_ID --confirm-id dcr_EXACT_ID
```

Use the exact returned ID, not the self-reported display name. The CLI
must reach the running service's local control socket to refresh its name
cache. When running outside that container, execute it in the service
namespace or explicitly use `--offline` while the service is stopped, then
restart the service. Offline revocations skip notification; a missing socket
in normal mode returns exit 2, even though the SQL change is already
committed. Do not blindly retry a completed revocation.

A successful administrative removal is committed with a durable, sanitized audit record
containing only the opaque client ID and removal time. This record is retained
for at most 365 days and bounded to the most recent 4096 removals. No ordinary
client can invoke this administrative capability through HTTP. Revoking a DCR
registration prevents subsequent DCR bearer verification and refresh. Existing
CIMD registrations, OAuth tokens and consent remain unaffected. Before
production deployment, verify database backup, upgrade/rollback compatibility,
OAuth discovery, registration and existing CIMD clients in the test environment.

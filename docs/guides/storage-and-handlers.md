# Storage and handlers

OAuth 2.0 is a framework, and oauthkit is built the same way: a provider is a
set of handlers for the authorize, token, introspection and revocation
endpoints, backed by storage you supply. You can replace any handler or add
your own, and every request reaching a handler has already been validated
against the specifications.

## Storage

oauthkit does not ship a production store, because storage requirements vary
with every deployment. Each handler declares the storage interface it needs,
and your store implements the interfaces of the handlers you enable.

[`storage/memory.go`](https://github.com/opensecurity-dev/oauthkit/blob/main/storage/memory.go)
is a reference implementation that satisfies every OAuth 2.0 and OpenID
Connect handler. Use it to see what each interface expects, and in tests; it
keeps everything in memory.

## Handlers

The built-in handlers cover:

- **OAuth 2.0 core**, in
  [`handler/oauth2`](https://pkg.go.dev/github.com/opensecurity-dev/oauthkit/handler/oauth2):
  the [authorization code](https://datatracker.ietf.org/doc/html/rfc6749#section-4.1),
  [implicit](https://datatracker.ietf.org/doc/html/rfc6749#section-4.2),
  [resource owner password credentials](https://datatracker.ietf.org/doc/html/rfc6749#section-4.3),
  [client credentials](https://datatracker.ietf.org/doc/html/rfc6749#section-4.4)
  and [refresh token](https://datatracker.ietf.org/doc/html/rfc6749#section-6)
  grants, introspection and revocation.
- **OpenID Connect**, in
  [`handler/openid`](https://pkg.go.dev/github.com/opensecurity-dev/oauthkit/handler/openid):
  the [code](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth),
  [implicit](https://openid.net/specs/openid-connect-core-1_0.html#ImplicitFlowAuth)
  and [hybrid](https://openid.net/specs/openid-connect-core-1_0.html#HybridFlowAuth)
  flows.
- **PKCE** in `handler/pkce`, **JWT-bearer grants** (RFC 7523) in
  `handler/rfc7523`, the **device authorization grant** (RFC 8628) in
  `handler/rfc8628`, **pushed authorization requests** (RFC 9126) in
  `handler/par`, and OpenID verifiable credential nonces in
  `handler/verifiable`.

The [`compose`](https://pkg.go.dev/github.com/opensecurity-dev/oauthkit/compose)
package has a factory for each handler. `compose.Compose` builds a provider
from the factories you pass, and `compose.ComposeAllEnabled` enables them all.

Each [flow page](../flows/authorization-code.md) lists the factories and
storage interfaces it needs, and the
[configuration reference](../reference/configuration.md) lists every setting.

## Stateless JWT introspection

`compose.OAuth2StatelessJWTIntrospectionFactory` validates JWT access tokens
from their signature alone, without a storage lookup. Tokens validated this
way cannot be revoked before they expire, so keep their lifetime short.

## Examples

The [integration tests](https://github.com/opensecurity-dev/oauthkit/tree/main/integration)
show each handler in use.

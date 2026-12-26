# Introspection and revocation

## Token introspection

The introspection endpoint ([RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662))
lets a resource server ask whether a token is active and what it grants.
Enable it with `compose.OAuth2TokenIntrospectionFactory`.

```go
func introspectionHandler(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	resp, err := provider.NewIntrospectionRequest(ctx, req, new(oauthkit.DefaultSession))
	if err != nil {
		provider.WriteIntrospectionError(ctx, rw, err)
		return
	}
	provider.WriteIntrospectionResponse(ctx, rw, resp)
}
```

The caller must authenticate, as a client or with a bearer token. An inactive,
unknown or expired token gets `{"active": false}`.

A resource server inside the same process can skip the endpoint and call
`IntrospectToken` directly, as in
[getting started](../getting-started.md#protecting-a-resource).

### Stateless JWT access tokens

`compose.OAuth2StatelessJWTIntrospectionFactory` validates JWT access tokens
from their signature alone, without a storage lookup. Such tokens cannot be
revoked before they expire, so keep `AccessTokenLifespan` short.

## Token revocation

The revocation endpoint ([RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009))
lets a client invalidate a token it holds, for example when the user signs
out. Enable it with `compose.OAuth2TokenRevocationFactory`.

```go
func revocationHandler(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	err := provider.NewRevocationRequest(ctx, req)
	provider.WriteRevocationResponse(ctx, rw, err)
}
```

Revoking either token of a grant revokes both its access and refresh tokens.
A client can revoke only its own tokens. As the RFC requires, an unknown or
already revoked token is answered with success, so the endpoint does not
reveal which tokens exist.

## Storage

Introspection uses `oauth2.AccessTokenStorage` and
`oauth2.RefreshTokenStorage`; revocation needs
`oauth2.TokenRevocationStorage`.

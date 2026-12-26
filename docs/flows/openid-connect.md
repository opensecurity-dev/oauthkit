# OpenID Connect

[OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
adds sign-in to OAuth 2.0: when the `openid` scope is granted, the server
also issues an ID token, a signed JWT that tells the client who the user is.

## Enable it

| Factory | Flow |
|---------|------|
| `compose.OpenIDConnectExplicitFactory` | [Code flow](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth) |
| `compose.OpenIDConnectImplicitFactory` | [Implicit flow](https://openid.net/specs/openid-connect-core-1_0.html#ImplicitFlowAuth) |
| `compose.OpenIDConnectHybridFactory` | [Hybrid flow](https://openid.net/specs/openid-connect-core-1_0.html#HybridFlowAuth) |
| `compose.OpenIDConnectRefreshFactory` | New ID token on refresh |
| `compose.OpenIDConnectDeviceFactory` | ID token from the [device grant](device-authorization.md) |

The code flow builds on the [authorization code](authorization-code.md)
handlers, which must also be enabled. The ID token is signed by the
`OpenIDConnectTokenStrategy` in `compose.CommonStrategy`, usually
`compose.NewOpenIDConnectStrategy` with your private key.

## Sessions

The session must carry the ID token claims. Use `openid.DefaultSession`, or
your own session that implements `openid.Session`:

```go
session := &openid.DefaultSession{
	Claims: &jwt.IDTokenClaims{
		Subject:     user.ID,
		AuthTime:    user.SignedInAt,
		RequestedAt: time.Now().UTC(),
	},
	Headers: &jwt.Headers{},
	Subject: user.ID,
}
```

## What you implement

OpenID Connect depends on how your identity provider works. oauthkit checks
`nonce`, the `prompt` values it is configured to allow, `max_age` against
`auth_time`, and `id_token_hint`, and issues the ID token. Signing users in,
managing their sessions, showing consent and honoring `ui_locales` are yours.

## Settings

| Setting | Default | Effect |
|---------|---------|--------|
| `IDTokenIssuer` | none | The `iss` claim of ID tokens. |
| `IDTokenLifespan` | 1 hour | How long an ID token is valid. |
| `AllowedPromptValues` | `login`, `none`, `consent`, `select_account` | `prompt` values accepted. |
| `MinParameterEntropy` | 8 | Minimum length of `state` and `nonce`. |

## Storage

The store must implement `openid.OpenIDConnectRequestStorage`.

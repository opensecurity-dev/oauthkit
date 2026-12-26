# Authorization code and PKCE

The authorization code grant ([RFC 6749 section 4.1](https://datatracker.ietf.org/doc/html/rfc6749#section-4.1))
is the flow for applications acting for a user. With PKCE
([RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636)) it is also the
flow for public clients, such as native and single-page apps, and
[OAuth 2.0 Security Best Current Practice](https://datatracker.ietf.org/doc/html/rfc9700)
recommends PKCE for every client.

## Enable it

```go
provider := compose.Compose(config, store, strategy,
	compose.OAuth2AuthorizeExplicitFactory,
	compose.OAuth2PKCEFactory,
	compose.OAuth2RefreshTokenGrantFactory,
)
```

`strategy` is usually a `*compose.CommonStrategy` whose `CoreStrategy` is
`compose.NewOAuth2HMACStrategy(config)`.

## Endpoints

Two endpoints take part. The [getting started](../getting-started.md) page has
both handlers in full.

1. **Authorization endpoint.** `NewAuthorizeRequest` validates the client,
   redirect URI, response type, scopes, `state` and PKCE challenge. Your code
   signs the user in, asks for consent and grants scopes with
   `GrantScope`. `NewAuthorizeResponse` then issues the code, and
   `WriteAuthorizeResponse` redirects back to the client.
2. **Token endpoint.** `NewAccessRequest` authenticates the client, checks the
   code, the redirect URI and the PKCE verifier, and `NewAccessResponse`
   issues the access token, and a refresh token when an
   [offline scope](refresh-tokens.md) was granted.

A code can be exchanged once. If it is presented again, oauthkit revokes the
tokens issued for it, as
[RFC 6819 section 5.2.1.1](https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.1.1)
recommends.

## PKCE settings

| Setting | Effect |
|---------|--------|
| `EnforcePKCE` | Every authorization code request must carry a PKCE challenge. |
| `EnforcePKCEForPublicClients` | Only public clients must. |
| `EnablePKCEPlainChallengeMethod` | Accept `plain` as well as `S256`. Leave it off. |

Without either enforcement setting, PKCE is checked when the client sends a
challenge and not required otherwise.

## Storage

The store must implement `oauth2.AuthorizeCodeStorage`,
`oauth2.AccessTokenStorage` and `oauth2.RefreshTokenStorage` (together,
`oauth2.CoreStorage`), and `pkce.PKCERequestStorage` for PKCE.

## Related

- [OpenID Connect](openid-connect.md) adds ID tokens to this flow.
- [Pushed authorization requests](pushed-authorization.md) send the
  authorization parameters to the server directly instead of through the
  browser.

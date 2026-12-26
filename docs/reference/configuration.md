# Configuration

`oauthkit.Config` holds every setting. A zero value means the default listed
here. Handlers read settings through small provider interfaces, so you can
replace `Config` with your own type that computes settings per request; see
`oauthkit.Configurator`.

## Secrets and signing

| Field | Default | Description |
|-------|---------|-------------|
| `GlobalSecret` | none; required | Signs opaque tokens and codes with HMAC. At least 32 bytes. |
| `RotatedGlobalSecrets` | none | Previous secrets, still accepted for verification during rotation. |
| `HMACHasher` | SHA-512/256 | Hash function for the HMAC signatures. |
| `TokenEntropy` | 32 | Bytes of randomness in each opaque token. |
| `ClientSecretsHasher` | bcrypt | Hasher for client secrets. |
| `HashCost` | 12 | bcrypt cost for the default hasher. |

## Lifetimes

| Field | Default | Description |
|-------|---------|-------------|
| `AccessTokenLifespan` | 1 hour | Access tokens. |
| `RefreshTokenLifespan` | 30 days | Refresh tokens; `-1` never expires. |
| `AuthorizeCodeLifespan` | 15 minutes | Authorization codes. |
| `IDTokenLifespan` | 1 hour | OpenID Connect ID tokens. |
| `DeviceAndUserCodeLifespan` | 10 minutes | Device and user codes. |
| `PushedAuthorizeContextLifespan` | 5 minutes | Pushed authorization `request_uri` values. |
| `VerifiableCredentialsNonceLifespan` | 1 hour | Verifiable credential nonces. |

A client can override token lifetimes per grant by implementing
`oauthkit.ClientWithCustomTokenLifespans`.

## Issuers and endpoints

| Field | Default | Description |
|-------|---------|-------------|
| `AccessTokenIssuer` | none | `iss` claim of JWT access tokens. |
| `IDTokenIssuer` | none | `iss` claim of ID tokens. |
| `TokenURL` | none | Token endpoint URL. Required for `private_key_jwt` client authentication and the JWT bearer grant, which check `aud` against it. |
| `DeviceVerificationURL` | none | Verification page shown to device-grant users. |

## Scopes and audiences

| Field | Default | Description |
|-------|---------|-------------|
| `ScopeStrategy` | `WildcardScopeStrategy` | How requested scopes are matched; see [scopes](../guides/scopes.md). |
| `AudienceMatchingStrategy` | `DefaultAudienceMatchingStrategy` | How requested audiences are matched against a client's. |
| `RefreshTokenScopes` | `offline`, `offline_access` | Scopes that cause a refresh token to be issued; an empty, non-nil slice issues one for every grant. |
| `JWTScopeClaimKey` | `scp` as a list | Claim that holds scopes in JWT access tokens: `jwt.JWTScopeFieldList` (`scp`), `jwt.JWTScopeFieldString` (`scope`) or `jwt.JWTScopeFieldBoth`. |

## Request validation

| Field | Default | Description |
|-------|---------|-------------|
| `MinParameterEntropy` | 8 | Minimum length of `state` and `nonce`. |
| `RedirectSecureChecker` | `IsRedirectURISecure` | Decides whether a redirect URI is secure; by default HTTPS, or HTTP on loopback. |
| `EnforcePKCE` | `false` | Require PKCE for every authorization code request. |
| `EnforcePKCEForPublicClients` | `false` | Require PKCE for public clients only. |
| `EnablePKCEPlainChallengeMethod` | `false` | Accept the `plain` PKCE method. |
| `IsPushedAuthorizeEnforced` | `false` | Accept only pushed authorization requests at the authorization endpoint. |
| `AllowedPromptValues` | `login`, `none`, `consent`, `select_account` | OpenID Connect `prompt` values accepted. |
| `SanitationWhiteList` | `code`, `redirect_uri` | Form values kept when an authorization code request is stored; the others are removed. |

## JWT bearer grant

| Field | Default | Description |
|-------|---------|-------------|
| `GrantTypeJWTBearerMaxDuration` | 24 hours | Longest allowed validity of an assertion. |
| `GrantTypeJWTBearerCanSkipClientAuth` | `false` | Accept assertions without client authentication. |
| `GrantTypeJWTBearerIDOptional` | `false` | Accept assertions without `jti`. |
| `GrantTypeJWTBearerIssuedDateOptional` | `false` | Accept assertions without `iat`. |

## Device grant

| Field | Default | Description |
|-------|---------|-------------|
| `DeviceAuthTokenPollingInterval` | 5 seconds | Minimum interval between token polls. |
| `UserCodeLength` | 8 | Length of the user code. |
| `UserCodeSymbols` | `A`–`Z` | Characters of the user code. |

## Pushed authorization requests

| Field | Default | Description |
|-------|---------|-------------|
| `PushedAuthorizeRequestURIPrefix` | `urn:ietf:params:oauth:request_uri:` | Prefix of issued `request_uri` values. |

## Clients and remote documents

| Field | Default | Description |
|-------|---------|-------------|
| `ClientAuthenticationStrategy` | built in | Replaces how clients are authenticated at the token, introspection, revocation and PAR endpoints. |
| `JWKSFetcherStrategy` | `DefaultJWKSFetcherStrategy` | Fetches and caches client key sets from `jwks_uri`, for `private_key_jwt`. |
| `HTTPClient` | a new `retryablehttp` client | HTTP client for fetching `request_uri` request objects. The key set fetcher has its own client; see `JWKSFetcherWithHTTPClient`. |

## Responses and errors

| Field | Default | Description |
|-------|---------|-------------|
| `SendDebugMessagesToClients` | `false` | Include debug details in error responses. They can expose internal information; leave it off in production. |
| `UseLegacyErrorFormat` | `false` | Use the old error format with `error_hint` and `error_debug` fields. |
| `MessageCatalog` | none | Translations for error messages; see [translating error messages](../guides/translations.md). |
| `FormPostHTMLTemplate` | built in | Page rendered for `response_mode=form_post`. |
| `ResponseModeHandlerExtension` | none | Handler for custom response modes. |
| `OmitRedirectScopeParam` | `false` | Leave the `scope` parameter out of authorization redirects. |
| `DisableRefreshTokenValidation` | `false` | Introspect only access tokens; refresh tokens are reported inactive. |

## Handlers

`compose.Compose` fills these lists from the factories you pass. Set them
directly only when you build a provider without `compose`.

| Field | Endpoint |
|-------|----------|
| `AuthorizeEndpointHandlers` | Authorization |
| `TokenEndpointHandlers` | Token |
| `TokenIntrospectionHandlers` | Introspection |
| `RevocationHandlers` | Revocation |
| `PushedAuthorizeEndpointHandlers` | Pushed authorization |
| `DeviceEndpointHandlers` | Device authorization |

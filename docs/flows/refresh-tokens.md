# Refresh tokens

A refresh token lets a client get a new access token without the user
([RFC 6749 section 6](https://datatracker.ietf.org/doc/html/rfc6749#section-6)).

## When one is issued

A grant issues a refresh token only when one of the refresh token scopes was
granted, `offline` or `offline_access` by default. Change them with
`Config.RefreshTokenScopes`; an empty, non-nil slice issues refresh tokens for
every grant.

## Rotation and reuse

Every refresh issues a new refresh token and invalidates the old one. If an
old refresh token is presented again, oauthkit treats it as stolen and revokes
the access and refresh tokens of the same grant
([RFC 6819 section 5.2.2.3](https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.2.3)).

A refreshed token carries all the scopes and audiences originally granted,
provided the client is still allowed them.

## Enable it

Add `compose.OAuth2RefreshTokenGrantFactory`, and
`compose.OpenIDConnectRefreshFactory` to issue a new ID token on refresh.

## Settings

| Setting | Default | Effect |
|---------|---------|--------|
| `RefreshTokenLifespan` | 30 days | How long a refresh token is valid; `-1` never expires. |
| `RefreshTokenScopes` | `offline`, `offline_access` | Scopes that cause a refresh token to be issued. |

## Storage

The store must implement `oauth2.RefreshTokenStorage`, including
`RotateRefreshToken`, and `oauth2.AccessTokenStorage`. Revoking derived tokens
also needs `oauth2.TokenRevocationStorage`.

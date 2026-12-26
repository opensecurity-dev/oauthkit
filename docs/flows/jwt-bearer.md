# JWT bearer grant

The JWT bearer grant ([RFC 7523 section 2.1](https://datatracker.ietf.org/doc/html/rfc7523#section-2.1))
exchanges a signed JWT for an access token. A trusted issuer, such as another
service or identity provider, signs an assertion about a subject, and
oauthkit verifies it against public keys you have registered for that issuer.

This is different from using a JWT for client authentication
(`private_key_jwt`), which oauthkit also supports at the token endpoint.

## Enable it

Add `compose.RFC7523AssertionGrantFactory`, and set `Config.TokenURL` to your
token endpoint's URL: an assertion's `aud` claim must match it.

## What is checked

- The assertion is signed with an asymmetric algorithm: RSA, RSA-PSS, ECDSA or
  EdDSA. Symmetric algorithms are refused, since the key is always a
  registered public key.
- The key belongs to the `iss` and `sub` of the assertion, and the requested
  scopes are among those registered for that key.
- `aud` matches the token endpoint URL, `exp` is in the future and no more than
  `GrantTypeJWTBearerMaxDuration` after `iat`, and `nbf`, if present, has
  passed.
- The `jti` has not been used before, so an assertion cannot be replayed.

## Settings

| Setting | Default | Effect |
|---------|---------|--------|
| `TokenURL` | none | Expected `aud` of assertions; required. |
| `GrantTypeJWTBearerMaxDuration` | 24 hours | Longest allowed validity of an assertion. |
| `GrantTypeJWTBearerCanSkipClientAuth` | `false` | Accept assertions without client authentication. |
| `GrantTypeJWTBearerIDOptional` | `false` | Accept assertions without `jti`, which disables replay protection. |
| `GrantTypeJWTBearerIssuedDateOptional` | `false` | Accept assertions without `iat`. |

## Storage

The store must implement `rfc7523.RFC7523KeyStorage`: it returns the public
keys and allowed scopes for an issuer and subject, and records used `jti`
values until they expire.

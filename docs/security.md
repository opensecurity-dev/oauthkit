# Security

oauthkit secures the OAuth 2.0 and OpenID Connect protocol layer of your
server. You still need to secure your applications and clients, keep tokens
safe, prevent CSRF, protect your database and serve every endpoint over TLS
with a valid certificate.

## Reporting a vulnerability

Report vulnerabilities privately, as described in the
[security policy](https://github.com/opensecurity-dev/oauthkit/blob/main/SECURITY.md).
Please do not open a public issue.

## What oauthkit implements

oauthkit follows the
[OAuth 2.0 Threat Model and Security Considerations](https://datatracker.ietf.org/doc/html/rfc6819#section-5)
(RFC 6819) and implements these countermeasures:

- [No cleartext storage of credentials](https://datatracker.ietf.org/doc/html/rfc6819#section-5.1.4.1.3)
- [Encryption of credentials](https://datatracker.ietf.org/doc/html/rfc6819#section-5.1.4.1.4)
- [Short expiration times](https://datatracker.ietf.org/doc/html/rfc6819#section-5.1.5.3)
- [One-time use of codes](https://datatracker.ietf.org/doc/html/rfc6819#section-5.1.5.4)
- [Tokens bound to the client ID](https://datatracker.ietf.org/doc/html/rfc6819#section-5.1.5.8)
- [Automatic revocation of derived tokens when abuse is detected](https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.1.1)
- [Refresh tokens bound to the client ID](https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.2.2)
- [Refresh token rotation](https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.2.3)
- [Revocation of refresh tokens](https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.2.4)
- [Validation of pre-registered redirect URIs](https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.3.5)
- [Authorization codes bound to the client ID](https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.4.4)
  and [to the redirect URI](https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.4.6)
- [Opaque access tokens](https://datatracker.ietf.org/doc/html/rfc6749#section-1.4)
  and [refresh tokens](https://datatracker.ietf.org/doc/html/rfc6749#section-1.5)
- [Confidentiality of requests](https://datatracker.ietf.org/doc/html/rfc6819#section-5.1.1):
  redirect URIs must use HTTPS, except for loopback addresses
- [Asymmetric cryptography](https://datatracker.ietf.org/doc/html/rfc6819#section-5.1.4.1.5)
  for ID tokens and JWT access tokens

It adds these safeguards:

- **Required state and nonce.** Authorization requests must carry a `state`
  of at least `MinParameterEntropy` characters (8 by default). An OpenID
  Connect `nonce` must meet the same length, and the implicit flow requires
  one.
- **Signed opaque tokens.** Opaque tokens have the form `<key>.<signature>`,
  where the signature is an HMAC over the key with the global secret
  (HMAC-SHA-512/256 unless `HMACHasher` is set), so a forged token fails
  before any storage lookup. The global secret must be at least 32 bytes.
- **Explicit JOSE algorithms.** Tokens are parsed with an explicit list of
  accepted signature algorithms, and JWT-bearer assertions must use an
  asymmetric one.
- **Bounded input.** Request bodies are capped at 1 MiB, a client's JSON Web
  Key Set at 1 MiB and a `request_uri` document at 10 MiB.

## What remains your responsibility

Review the sections of
[RFC 6819 section 5](https://datatracker.ietf.org/doc/html/rfc6819#section-5)
not listed above for your deployment. OpenID Connect depends on how your
identity provider works, so oauthkit implements its core requirements and
leaves the rest to you: `prompt`, `max_age`, `ui_locales`, `id_token_hint`,
user authentication and session management.

Prefer the handlers that ship with oauthkit over writing your own; they follow
the specifications and are tested against them. If you think a countermeasure
belongs in oauthkit, open an
[issue](https://github.com/opensecurity-dev/oauthkit/issues).

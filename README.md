# oauthkit

[![CI](https://github.com/opensecurity-dev/oauthkit/actions/workflows/ci.yaml/badge.svg)](https://github.com/opensecurity-dev/oauthkit/actions/workflows/ci.yaml)
[![Lint](https://github.com/opensecurity-dev/oauthkit/actions/workflows/lint.yaml/badge.svg)](https://github.com/opensecurity-dev/oauthkit/actions/workflows/lint.yaml)
[![govulncheck](https://github.com/opensecurity-dev/oauthkit/actions/workflows/govulncheck.yaml/badge.svg)](https://github.com/opensecurity-dev/oauthkit/actions/workflows/govulncheck.yaml)
[![Go Reference](https://pkg.go.dev/badge/github.com/opensecurity-dev/oauthkit.svg)](https://pkg.go.dev/github.com/opensecurity-dev/oauthkit)

A security-first OAuth 2.0 and OpenID Connect framework for Go. You assemble
an authorization server from its grant and token handlers and bring your own
storage, sessions and login screens.

oauthkit is a maintained continuation of [ory/fosite](https://github.com/ory/fosite),
which has had no release since v0.49.0. It keeps fosite's API and its years of
production use, and adds what a dependency at the center of authentication
needs: regular releases, current dependencies, a published security policy and
CI that scans for known vulnerabilities.

## Standards

oauthkit implements:

- [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749): The OAuth 2.0 Authorization Framework
- [RFC 6819](https://datatracker.ietf.org/doc/html/rfc6819): OAuth 2.0 Threat Model and Security Considerations
- [RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009): Token Revocation
- [RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523): JWT Profile for Client Authentication and Authorization Grants
- [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636): Proof Key for Code Exchange (PKCE)
- [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662): Token Introspection
- [RFC 8252](https://datatracker.ietf.org/doc/html/rfc8252): OAuth 2.0 for Native Apps
- [RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628): Device Authorization Grant
- [RFC 9126](https://datatracker.ietf.org/doc/html/rfc9126): Pushed Authorization Requests
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html): code, implicit and hybrid flows
- [OAuth 2.0 Multiple Response Type Encoding Practices](https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html)

JSON Web Tokens are handled with [go-jose v4](https://github.com/go-jose/go-jose),
which requires the accepted signature algorithms on every parse.

## Installation

```sh
go get github.com/opensecurity-dev/oauthkit
```

oauthkit requires Go 1.26 or later.

## Migrating from fosite

oauthkit's first release is fosite's latest code with these changes:

1. **Import paths.** Replace `github.com/ory/fosite` with
   `github.com/opensecurity-dev/oauthkit`. The root package is named
   `oauthkit`, so `fosite.Requester` becomes `oauthkit.Requester`. Exported
   names are otherwise unchanged.
2. **go-jose v4.** Types from go-jose in the API, such as `jose.JSONWebKey` in
   the RFC 7523 storage interface, are go-jose v4 types. Import
   `github.com/go-jose/go-jose/v4` where you used v3.
3. **JWT-bearer assertions** (RFC 7523) are accepted only when signed with an
   asymmetric algorithm (RSA, RSA-PSS, ECDSA or EdDSA), since they are always
   verified with a registered public key.
4. **Request size.** Endpoints reject request bodies larger than
   `oauthkit.MaxRequestBodySize` (1 MiB), and a client's JSON Web Key Set
   fetched from its `jwks_uri` is read up to 1 MiB.

fosite's master branch also contains changes made after v0.49.0, such as the
device authorization grant. See fosite's
[changelog](docs/history/fosite-CHANGELOG.md) for the history up to the
continuation.

## Documentation

The documentation site is at
[opensecurity-dev.github.io/oauthkit](https://opensecurity-dev.github.io/oauthkit/):

- [Getting started](docs/getting-started.md): a complete authorization server.
- [Migrating from fosite](docs/migrating.md).
- A page for each flow, from the
  [authorization code grant](docs/flows/authorization-code.md) to
  [OpenID Connect](docs/flows/openid-connect.md), and a
  [configuration reference](docs/reference/configuration.md).
- Guides to [scopes](docs/guides/scopes.md),
  [storage and handlers](docs/guides/storage-and-handlers.md) and
  [translating error messages](docs/guides/translations.md).
- [API reference](https://pkg.go.dev/github.com/opensecurity-dev/oauthkit).

## Security

oauthkit secures the protocol layer of your server. You still need TLS, CSRF
protection, secure storage and safe client applications. See the
[security page](docs/security.md) for what the
library covers.

To report a vulnerability, follow [SECURITY.md](SECURITY.md). Please do not
open a public issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0. oauthkit is derived from fosite, copyright Ory Corp and
fosite's contributors; see [NOTICE](NOTICE).

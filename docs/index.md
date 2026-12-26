# oauthkit

A security-first OAuth 2.0 and OpenID Connect framework for Go. You assemble
an authorization server from its grant and token handlers and bring your own
storage, sessions and login screens.

oauthkit is a maintained continuation of [ory/fosite](https://github.com/ory/fosite),
which has had no release since v0.49.0. It keeps fosite's API and its years of
production use, and adds what a dependency at the center of authentication
needs: regular releases, current dependencies, a published security policy and
CI that scans for known vulnerabilities.

```sh
go get github.com/opensecurity-dev/oauthkit
```

oauthkit requires Go 1.26 or later.

## Where to start

- [Getting started](getting-started.md): a complete authorization server with
  OAuth 2.0 and OpenID Connect handlers.
- [Migrating from fosite](migrating.md): the changes to make when moving an
  existing fosite server.
- [Security](security.md): what oauthkit protects against and what remains
  your responsibility.
- Flows: [authorization code and PKCE](flows/authorization-code.md),
  [refresh tokens](flows/refresh-tokens.md),
  [client credentials](flows/client-credentials.md),
  [device authorization](flows/device-authorization.md),
  [pushed authorization requests](flows/pushed-authorization.md),
  [JWT bearer](flows/jwt-bearer.md),
  [introspection and revocation](flows/introspection-and-revocation.md) and
  [OpenID Connect](flows/openid-connect.md).
- [Configuration reference](reference/configuration.md): every setting and
  its default.
- [API reference](https://pkg.go.dev/github.com/opensecurity-dev/oauthkit) on
  pkg.go.dev.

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

## License

Apache License 2.0. oauthkit is derived from fosite, copyright Ory Corp and
fosite's contributors; see
[NOTICE](https://github.com/opensecurity-dev/oauthkit/blob/main/NOTICE).

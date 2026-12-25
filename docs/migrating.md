# Migrating from fosite

oauthkit's first release, v0.50.0, is fosite's latest code with the changes
below. Its version continues fosite's numbering; fosite's last release was
v0.49.0.

## 1. Import paths

Replace `github.com/ory/fosite` with `github.com/opensecurity-dev/oauthkit`.
Subpackage paths stay the same:

| fosite | oauthkit |
|--------|----------|
| `github.com/ory/fosite` | `github.com/opensecurity-dev/oauthkit` |
| `github.com/ory/fosite/compose` | `github.com/opensecurity-dev/oauthkit/compose` |
| `github.com/ory/fosite/handler/openid` | `github.com/opensecurity-dev/oauthkit/handler/openid` |

The root package is named `oauthkit`, so `fosite.Requester` becomes
`oauthkit.Requester`. Exported names are otherwise unchanged, including the
`Fosite` type.

One way to rewrite a module, before running `go mod tidy`:

```sh
grep -rl --include='*.go' 'github.com/ory/fosite' . \
  | xargs perl -pi -e 's#github\.com/ory/fosite#github.com/opensecurity-dev/oauthkit#g; s/\bfosite\./oauthkit./g'
gofmt -l .
```

Then check the result for variables or aliases of your own named `fosite`.

## 2. go-jose v4

Types from go-jose in the API, such as `jose.JSONWebKey` in the RFC 7523
storage interface, are go-jose v4 types. Import
`github.com/go-jose/go-jose/v4` where you used v3. In your own JOSE code:

- Pass the accepted signature algorithms to `jwt.ParseSigned` and
  `jose.ParseSigned`. oauthkit's `token/jwt.SignatureAlgorithms` lists the
  ones it accepts.
- Call `Serialize()` instead of `CompactSerialize()`.

## 3. JWT-bearer assertions

JWT-bearer assertions (RFC 7523) are accepted only when signed with an
asymmetric algorithm: RSA, RSA-PSS, ECDSA or EdDSA. They are always verified
with a registered public key, so a symmetric signature was never meaningful.

## 4. Request size

Endpoints reject request bodies larger than `oauthkit.MaxRequestBodySize`
(1 MiB). A client's JSON Web Key Set fetched from its `jwks_uri` is read up to
1 MiB, and a `request_uri` document up to 10 MiB.

## 5. Keys and Go version

Use RSA keys of at least 2048 bits; Go refuses keys under 1024 bits. oauthkit
requires Go 1.26 or later.

## Changes after fosite v0.49.0

fosite's development branch gained changes after v0.49.0, such as the device
authorization grant, that were never released. oauthkit includes them. See
fosite's [changelog](history/fosite-CHANGELOG.md) for the history up to the
continuation.

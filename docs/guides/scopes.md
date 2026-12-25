# Scopes

oauthkit decides whether a requested scope is covered by a client's allowed
scopes with a scope strategy. Three are built in, and you can supply your own
by implementing `oauthkit.ScopeStrategy`.

```go
config := &oauthkit.Config{
	ScopeStrategy: oauthkit.ExactScopeStrategy,
}
```

## WildcardScopeStrategy

The default, and the safest. `*` matches exactly one segment, except at the
end, where it matches one or more:

| Allowed | Requested | Matches |
|---------|-----------|---------|
| `users.*` | `users.read` | yes |
| `users.*` | `users.read.foo` | yes |
| `users.read` | `users.read` | yes |
| `users` | `users.read` | no |
| `users.read.*` | `users.read` | no |
| `users.*.*` | `users.read` | no |
| `users.*.*` | `users.read.own` | yes |
| `users.*.*` | `users.read.own.other` | yes |
| `users.read.*` | `users.read.own` | yes |
| `users.read.*` | `users.read.own.other` | yes |
| `users.write.*` | `users.read.own` | no |
| `users.*.bar` | `users.baz.bar` | yes |
| `users.*.bar` | `users.baz.baz.bar` | no |

To request `users.*` itself, a client must be allowed exactly `users.*`.

## ExactScopeStrategy

Matches only when the requested scope is exactly one of the allowed scopes.

## HierarchicScopeStrategy

Deprecated; use it with care. An allowed scope covers itself and every scope
below it:

| Allowed | Requested | Matches |
|---------|-----------|---------|
| `users` | `users` | yes |
| `users` | `users.read` | yes |
| `users` | `users.read.own` | yes |
| `users.read` | `users.read` | yes |
| `users.read` | `users.read.own` | yes |
| `users.read` | `users.write` | no |
| `users.read` | `users.write.own` | no |

## Refresh tokens

A grant issues a refresh token only when the `offline` or `offline_access`
scope is granted. `Config.RefreshTokenScopes` changes those scopes; an empty
slice issues refresh tokens for every grant.

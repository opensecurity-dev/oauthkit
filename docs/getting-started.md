# Getting started

This example sets up an authorization server with every OAuth 2.0 and OpenID
Connect handler enabled, using the
[`compose`](https://pkg.go.dev/github.com/opensecurity-dev/oauthkit/compose)
package. Composing a provider by hand is possible but involved, so start with
the composers.

It uses the in-memory example store, which contains:

- an OAuth 2.0 client with the ID `my-client` and the secrets `foobar` and
  `foobaz`, allowed every grant and response type;
- a user `peter` with the password `secret`, for the resource owner password
  credentials grant.

Replace the store with your own [storage](guides/storage-and-handlers.md)
before using this anywhere real.

```go
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"log"
	"net/http"
	"time"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/compose"
	"github.com/opensecurity-dev/oauthkit/storage"
)

var provider oauthkit.OAuth2Provider

func main() {
	// Signs access tokens, refresh tokens and authorization codes. It must be
	// at least 32 bytes. Load it from your secret store in a real deployment.
	secret := []byte("my super secret signing password")

	// Signs ID tokens and JWT access tokens.
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}

	// See oauthkit.Config for the other options.
	config := &oauthkit.Config{
		AccessTokenLifespan: 30 * time.Minute,
		GlobalSecret:        secret,
	}

	provider = compose.ComposeAllEnabled(config, storage.NewExampleStore(), privateKey)

	http.HandleFunc("/oauth2/auth", authorizeHandler)
	http.HandleFunc("/oauth2/token", tokenHandler)
	http.HandleFunc("/blogposts", resourceHandler)
	// Serve over TLS in production; oauthkit does not do it for you.
	log.Fatal(http.ListenAndServe(":3846", nil))
}
```

## The authorization endpoint

`NewAuthorizeRequest` parses and validates the request: client, redirect URI,
response type, scopes, state and PKCE. Your code then authenticates the user
and asks for consent, and `NewAuthorizeResponse` runs the response type
handlers, which is how one request can return a code, a token and an ID token.

```go
func authorizeHandler(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	ar, err := provider.NewAuthorizeRequest(ctx, req)
	if err != nil {
		provider.WriteAuthorizeError(ctx, rw, ar, err)
		return
	}

	// Authenticate the user and get their consent here. This example accepts
	// any request that names the user "peter".
	if req.Form.Get("username") != "peter" {
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = rw.Write([]byte(`<form method="post">
			<input type="text" name="username"> <small>try peter</small>
			<input type="submit">
		</form>`))
		return
	}

	// Grant the scopes the user consented to.
	for _, scope := range ar.GetRequestedScopes() {
		ar.GrantScope(scope)
	}

	// The session is stored with the grant and returned when tokens are
	// validated. The default handlers need a few methods on it; otherwise it
	// can hold anything.
	session := &oauthkit.DefaultSession{Username: req.Form.Get("username")}

	response, err := provider.NewAuthorizeResponse(ctx, ar, session)
	if err != nil {
		provider.WriteAuthorizeError(ctx, rw, ar, err)
		return
	}
	provider.WriteAuthorizeResponse(ctx, rw, ar, response)
}
```

## The token endpoint

`NewAccessRequest` authenticates the client and runs the token endpoint
handlers for the grant type. The empty session you pass in is a prototype:
the store unmarshals the stored session into it.

```go
func tokenHandler(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	session := new(oauthkit.DefaultSession)

	accessRequest, err := provider.NewAccessRequest(ctx, req, session)
	if err != nil {
		provider.WriteAccessError(ctx, rw, accessRequest, err)
		return
	}

	// The client credentials grant has no user; grant its scopes here.
	if accessRequest.GetGrantTypes().ExactOne("client_credentials") {
		for _, scope := range accessRequest.GetRequestedScopes() {
			accessRequest.GrantScope(scope)
		}
	}

	response, err := provider.NewAccessResponse(ctx, accessRequest)
	if err != nil {
		provider.WriteAccessError(ctx, rw, accessRequest, err)
		return
	}
	provider.WriteAccessResponse(ctx, rw, accessRequest, response)
}
```

## Protecting a resource

A resource server checks the bearer token and the scope it needs with
`IntrospectToken`:

```go
func resourceHandler(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	_, ar, err := provider.IntrospectToken(ctx, oauthkit.AccessTokenFromRequest(req),
		oauthkit.AccessToken, new(oauthkit.DefaultSession), "blogposts.create")
	if err != nil {
		http.Error(rw, "forbidden", http.StatusForbidden)
		return
	}

	// The token is valid and carries the scope. ar gives the client, the
	// granted scopes and the session.
	_ = ar.GetClient().GetID()
}
```

## Refresh tokens

A grant issues a refresh token only when the `offline` or `offline_access`
scope is granted. Set `Config.RefreshTokenScopes` to change those scopes, or
to an empty slice to issue refresh tokens for every grant.

## More examples

The [integration tests](https://github.com/opensecurity-dev/oauthkit/tree/main/integration)
exercise each handler, and the
[client credentials guide](flows/client-credentials.md) builds a token
endpoint that issues JWT access tokens.

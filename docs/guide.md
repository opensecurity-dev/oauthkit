# oauthkit Guide

## A word on quality

We tried to set up as many tests as possible and test for as many cases covered
in the RFCs as possible. But we are only human. Please, feel free to add tests
for the various cases defined in the OAuth2 RFCs 6749 and 6819 or any other
cases that improve the tests.

**Everyone** writing an RFC conform test that breaks with the current
implementation, will receive a place in the [Hall of Fame](#hall-of-fame)!

## A word on security

Please be aware that oauthkit only secures parts of your server side security. You
still need to secure your apps and clients, keep your tokens safe, prevent CSRF
attacks, ensure database security, use valid and strong TLS certificates and
much more. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

We have given the various specifications, especially
[OAuth 2.0 Threat Model and Security Considerations](https://tools.ietf.org/html/rfc6819#section-5.1.5.3),
a very close look and included everything we thought was in the scope of this
framework. Here is a complete list of things we implemented in oauthkit:

- [No Cleartext Storage of Credentials](https://tools.ietf.org/html/rfc6819#section-5.1.4.1.3)
- [Encryption of Credentials](https://tools.ietf.org/html/rfc6819#section-5.1.4.1.4)
- [Use Short Expiration Time](https://tools.ietf.org/html/rfc6819#section-5.1.5.3)
- [Limit Number of Usages or One-Time Usage](https://tools.ietf.org/html/rfc6819#section-5.1.5.4)
- [Bind Token to Client id](https://tools.ietf.org/html/rfc6819#section-5.1.5.8)
- [Automatic Revocation of Derived Tokens If Abuse Is Detected](https://tools.ietf.org/html/rfc6819#section-5.2.1.1)
- [Binding of Refresh Token to "client_id"](https://tools.ietf.org/html/rfc6819#section-5.2.2.2)
- [Refresh Token Rotation](https://tools.ietf.org/html/rfc6819#section-5.2.2.3)
- [Revocation of Refresh Tokens](https://tools.ietf.org/html/rfc6819#section-5.2.2.4)
- [Validate Pre-Registered "redirect_uri"](https://tools.ietf.org/html/rfc6819#section-5.2.3.5)
- [Binding of Authorization "code" to "client_id"](https://tools.ietf.org/html/rfc6819#section-5.2.4.4)
- [Binding of Authorization "code" to "redirect_uri"](https://tools.ietf.org/html/rfc6819#section-5.2.4.6)
- [Opaque access tokens](https://tools.ietf.org/html/rfc6749#section-1.4)
- [Opaque refresh tokens](https://tools.ietf.org/html/rfc6749#section-1.5)
- [Ensure Confidentiality of Requests](https://tools.ietf.org/html/rfc6819#section-5.1.1)
- [Use of Asymmetric Cryptography](https://tools.ietf.org/html/rfc6819#section-5.1.4.1.5)
  oauthkit ensures that redirect URIs use https **except localhost** but you need
  to implement TLS for the token and auth endpoints yourself.

Additionally, we added these safeguards:

- **Enforcing random states:** Without a random-looking state or OpenID Connect
  nonce the request will fail.
- **Advanced Token Validation:** Tokens are layouted as `<key>.<signature>`
  where `<signature>` is created using HMAC-SHA256 using a global secret. This
  is what a token can look like:
  `/tgBeUhWlAT8tM8Bhmnx+Amf8rOYOUhrDi3pGzmjP7c=.BiV/Yhma+5moTP46anxMT6cWW8gz5R5vpC9RbpwSDdM=`

Sections below [Section 5](https://tools.ietf.org/html/rfc6819#section-5) that
are not covered in the list above should be reviewed by you. If you think that a
specific section should be something that is covered in oauthkit, feel free to
create an [issue](https://github.com/opensecurity-dev/oauthkit/issues). Please be aware that
OpenID Connect requires specific knowledge of the identity provider, which is
why oauthkit only implements core requirements and most things must be implemented
by you (for example prompt, max_age, ui_locales, id_token_hint, user
authentication, session management, ...).

**It is strongly encouraged to use the handlers shipped with oauthkit as they
follow the specs and are well tested.**

## A word on extensibility

oauthkit is extensible ... because OAuth2 is an extensible and flexible
**framework**. oauthkit let's you register custom token and authorize endpoint
handlers with the security that the requests have been validated against the
OAuth2 specs beforehand. You can easily extend oauthkit's capabilities. For
example, if you want to provide OpenID Connect on top of your OAuth2 stack,
that's no problem. Or custom assertions, what ever you like and as long as it is
secure. ;)

## Documentation

The API documentation is at
[pkg.go.dev/github.com/opensecurity-dev/oauthkit](https://pkg.go.dev/github.com/opensecurity-dev/oauthkit).

### Scopes

oauthkit has three strategies for matching scopes. You can replace the default
scope strategy if you need a custom one by implementing `oauthkit.ScopeStrategy`.

Using the composer, setting a strategy is easy:

```go
import "github.com/opensecurity-dev/oauthkit"

var config = &oauthkit.Config{
ScopeStrategy: oauthkit.HierarchicScopeStrategy,
}
```

**Note:** To issue refresh tokens with any of the grants, you need to include
the `offline` scope in the OAuth2 request. This can be modified by the
`RefreshTokenScopes` compose configuration. When set to an empty array, _all_
grants will issue refresh tokens.

#### `oauthkit.WildcardScopeStrategy`

This is the default strategy, and the safest one. It is best explained by
looking at some examples:

- `users.*` matches `users.read`
- `users.*` matches `users.read.foo`
- `users.read` matches `users.read`
- `users` does not match `users.read`
- `users.read.*` does not match `users.read`
- `users.*.*` does not match `users.read`
- `users.*.*` matches `users.read.own`
- `users.*.*` matches `users.read.own.other`
- `users.read.*` matches `users.read.own`
- `users.read.*` matches `users.read.own.other`
- `users.write.*` does not match `users.read.own`
- `users.*.bar` matches `users.baz.bar`
- `users.*.bar` does not `users.baz.baz.bar`

To request `users.*`, a client must have exactly `users.*` as granted scope.

#### `oauthkit.ExactScopeStrategy`

This strategy is searching only for exact matches. It returns true iff the scope
is granted.

#### `oauthkit.HierarchicScopeStrategy`

This strategy is deprecated, use it with care. Again, it is best explained by
looking at some examples:

- `users` matches `users`
- `users` matches `users.read`
- `users` matches `users.read.own`
- `users.read` matches `users.read`
- `users.read` matches `users.read.own`
- `users.read` does not match `users.write`
- `users.read` does not match `users.write.own`

### Globalization

oauthkit does not natively carry translations for error messages and hints, but
offers an interface that allows the consumer to define catalog bundles and an
implementation to translate. This is available through the
[MessageCatalog](../i18n/i18n.go) interface. The functions defined are
self-explanatory. The `DefaultMessageCatalog` illustrates this. Compose config
has been extended to take in an instance of the `MessageCatalog`.

#### Building translated files

There are three possible "message key" types:

1. Value of `RFC6749Error.ErrorField`: This is a string like `invalid_request`
   and correlates to most errors produced by oauthkit.
2. Hint identifier passed into `RFC6749Error.WithHintIDOrDefaultf`: This func is
   not used extensively in oauthkit but, in time, most `WithHint` and `WithHintf`
   will be replaced with this function.
3. Free text string format passed into `RFC6749Error.WithHint` and
   `RFC6749Error.WithHintf`: This function is used in oauthkit
   extensively and any message catalog implementation can use the format string
   parameter as the message key.

An example of a message catalog can be seen in the
[i18n_test.go](../i18n/i18n_test.go).

#### Generating the `en` messages file

This is a WIP at the moment, but effectively any scripting language can be used
to generate this. It would need to traverse all files in the source code and
extract the possible message identifiers based on the different message key
types.

### Quickstart

Instantiating oauthkit by hand can be painful. Therefore we created a few
convenience helpers available through the [compose package](/compose). It is
strongly encouraged to use these well tested composers.

In this very basic example, we will instantiate oauthkit with all OpenID Connect
and OAuth2 handlers enabled. The [integration tests](../integration/) show
each handler in use.

This little code snippet sets up a full-blown OAuth2 and OpenID Connect example.

```go
package main

import "github.com/opensecurity-dev/oauthkit"
import "github.com/opensecurity-dev/oauthkit/compose"
import "github.com/opensecurity-dev/oauthkit/storage"

// This is the example storage that contains:
// * an OAuth2 Client with id "my-client" and secrets "foobar" and "foobaz" capable of all oauth2 and open id connect grant and response types.
// * a User for the resource owner password credentials grant type with username "peter" and password "secret".
//
// You will most likely replace this with your own logic once you set up a real world application.
var storage = storage.NewExampleStore()

// This secret is being used to sign access and refresh tokens as well as
// authorization codes. It must be exactly 32 bytes long.
var secret = []byte("my super secret signing password")

privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
if err != nil {
panic("unable to create private key")
}

// check the api docs of oauthkit.Config for further configuration options
var config = &oauthkit.Config{
	AccessTokenLifespan: time.Minute * 30,
	GlobalSecret: secret,
	// ...
}

var oauth2Provider = compose.ComposeAllEnabled(config, storage, privateKey)

// The authorize endpoint is usually at "https://mydomain.com/oauth2/auth".
func authorizeHandlerFunc(rw http.ResponseWriter, req *http.Request) {
	// This context will be passed to all methods. It doesn't fulfill a real purpose in the standard library but could be used
	// to abort database lookups or similar things.
	ctx := req.Context()

	// Let's create an AuthorizeRequest object!
	// It will analyze the request and extract important information like scopes, response type and others.
	ar, err := oauth2Provider.NewAuthorizeRequest(ctx, req)
	if err != nil {
		oauth2Provider.WriteAuthorizeError(ctx, rw, ar, err)
		return
	}

	// Normally, this would be the place where you would check if the user is logged in and gives his consent.
	// We're simplifying things and just checking if the request includes a valid username and password
	if req.Form.Get("username") != "peter" {
		rw.Header().Set("Content-Type", "text/html;charset=UTF-8")
		rw.Write([]byte(`<h1>Login page</h1>`))
		rw.Write([]byte(`
			<p>Howdy! This is the log in page. For this example, it is enough to supply the username.</p>
			<form method="post">
				<input type="text" name="username" /> <small>try peter</small><br>
				<input type="submit">
			</form>
		`))
		return
	}

	// Now that the user is authorized, we set up a session. When validating / looking up tokens, we additionally get
	// the session. You can store anything you want in it.

	// The session will be persisted by the store and made available when e.g. validating tokens or handling token endpoint requests.
	// The default OAuth2 and OpenID Connect handlers require the session to implement a few methods. Apart from that, the
	// session struct can be anything you want it to be.
	mySessionData := &oauthkit.DefaultSession{
		Username: req.Form.Get("username"),
	}

	// It's also wise to check the requested scopes, e.g.:
	// if authorizeRequest.GetScopes().Has("admin") {
	//     http.Error(rw, "you're not allowed to do that", http.StatusForbidden)
	//     return
	// }

	// Now we need to get a response. This is the place where the AuthorizeEndpointHandlers kick in and start processing the request.
	// NewAuthorizeResponse is capable of running multiple response type handlers which in turn enables this library
	// to support open id connect.
	response, err := oauth2Provider.NewAuthorizeResponse(ctx, ar, mySessionData)
	if err != nil {
		oauth2Provider.WriteAuthorizeError(ctx, rw, ar, err)
		return
	}

	// Awesome, now we redirect back to the client redirect uri and pass along an authorize code
	oauth2Provider.WriteAuthorizeResponse(ctx, rw, ar, response)
}

// The token endpoint is usually at "https://mydomain.com/oauth2/token"
func tokenHandlerFunc(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	// Create an empty session object that will be passed to storage implementation to populate (unmarshal) the session into.
	// By passing an empty session object as a "prototype" to the store, the store can use the underlying type to unmarshal the value into it.
	mySessionData := new(oauthkit.DefaultSession)

	// This will create an access request object and iterate through the registered TokenEndpointHandlers to validate the request.
	accessRequest, err := oauth2Provider.NewAccessRequest(ctx, req, mySessionData)
	if err != nil {
		oauth2Provider.WriteAccessError(ctx, rw, accessRequest, err)
		return
	}

	if mySessionData.Username == "super-admin-guy" {
		// do something...
	}

	// Next we create a response for the access request. Again, we iterate through the TokenEndpointHandlers
	// and aggregate the result in response.
	response, err := oauth2Provider.NewAccessResponse(ctx, accessRequest)
	if err != nil {
		oauth2Provider.WriteAccessError(ctx, rw, accessRequest, err)
		return
	}

	// All done, send the response.
	oauth2Provider.WriteAccessResponse(ctx, rw, accessRequest, response)

	// The client has a valid access token now
}

func someResourceProviderHandlerFunc(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	requiredScope := "blogposts.create"

	_, ar, err := oauth2Provider.IntrospectToken(ctx, oauthkit.AccessTokenFromRequest(req), oauthkit.AccessToken, new(oauthkit.DefaultSession), requiredScope)
	if err != nil {
		// ...
	}

	// If no error occurred the token + scope is valid and you have access to:
	// ar.GetClient().GetID(), ar.GetGrantedScopes(), ar.GetScopes(), ar.GetSession().UserID, ar.GetRequestedAt(), ...
}
```

### Code Examples

To see how to enable specific handlers, read the
[integration tests](../integration/).

If you have working examples yourself, please share them with us!

### Example Storage Implementation

oauthkit does not ship a storage implementation. This is intended, because
requirements vary with every environment. You can find a reference
implementation at [storage/memory.go](../storage/memory.go). This storage fulfills
requirements from all OAuth2 and OpenID Connect handlers.

### Extensible handlers

OAuth2 is a framework. oauthkit mimics this behaviour by enabling you to replace
existing or create new OAuth2 handlers. Of course, oauthkit ships handlers for all
OAuth2 and OpenID Connect flows.

- **[oauthkit OAuth2 Core Handlers](../handler/oauth2)** implement the
  [Client Credentials Grant](https://tools.ietf.org/html/rfc6749#section-4.4),
  [Resource Owner Password Credentials Grant](https://tools.ietf.org/html/rfc6749#section-4.3),
  [Implicit Grant](https://tools.ietf.org/html/rfc6749#section-4.2),
  [Authorization Code Grant](https://tools.ietf.org/html/rfc6749#section-4.1),
  [Refresh Token Grant](https://tools.ietf.org/html/rfc6749#section-6)
- **[oauthkit OpenID Connect Handlers](../handler/openid)** implement the
  [Authentication using the Authorization Code Flow](http://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth),
  [Authentication using the Implicit Flow](http://openid.net/specs/openid-connect-core-1_0.html#ImplicitFlowAuth),
  [Authentication using the Hybrid Flow](http://openid.net/specs/openid-connect-core-1_0.html#HybridFlowAuth)

This section is missing documentation and we welcome any contributions in that
direction.

### JWT Introspection

Please note that when using the OAuth2StatelessJWTIntrospectionFactory access
token revocation is not possible.

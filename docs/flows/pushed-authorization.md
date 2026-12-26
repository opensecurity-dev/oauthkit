# Pushed authorization requests

With pushed authorization requests ([RFC 9126](https://datatracker.ietf.org/doc/html/rfc9126)),
a client sends its authorization parameters straight to the server, which
authenticates the client and returns a short-lived `request_uri`. The browser
is then sent to the authorization endpoint with only the client ID and that
URI, so the parameters cannot be read or altered on the way.

## Enable it

Add `compose.PushedAuthorizeHandlerFactory`. `ComposeAllEnabled` includes it.

## The pushed authorization endpoint

```go
func parHandler(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	ar, err := provider.NewPushedAuthorizeRequest(ctx, req)
	if err != nil {
		provider.WritePushedAuthorizeError(ctx, rw, ar, err)
		return
	}

	resp, err := provider.NewPushedAuthorizeResponse(ctx, ar, new(oauthkit.DefaultSession))
	if err != nil {
		provider.WritePushedAuthorizeError(ctx, rw, ar, err)
		return
	}
	provider.WritePushedAuthorizeResponse(ctx, rw, ar, resp)
}
```

The authorization endpoint needs no changes: `NewAuthorizeRequest` recognizes
a `request_uri` with the configured prefix and loads the stored request.

## Settings

| Setting | Default | Effect |
|---------|---------|--------|
| `IsPushedAuthorizeEnforced` | `false` | The authorization endpoint accepts only pushed requests. |
| `PushedAuthorizeContextLifespan` | 5 minutes | How long a `request_uri` is valid. |
| `PushedAuthorizeRequestURIPrefix` | `urn:ietf:params:oauth:request_uri:` | Prefix of the issued `request_uri`. |

## Storage

The store must implement `oauthkit.PARStorage`.

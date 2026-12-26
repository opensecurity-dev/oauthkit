# Device authorization

The device authorization grant ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628))
signs in a device with no browser or keyboard, such as a TV or a command-line
tool. The device shows a short user code; the user enters it on another
device, signs in and approves; meanwhile the device polls the token endpoint.

## Enable it

```go
config := &oauthkit.Config{
	GlobalSecret:          secret,
	DeviceVerificationURL: "https://example.com/device",
}

provider := compose.Compose(config, store, &compose.CommonStrategy{
	CoreStrategy:        compose.NewOAuth2HMACStrategy(config),
	RFC8628CodeStrategy: compose.NewDeviceStrategy(config),
},
	compose.RFC8628DeviceFactory,
	compose.RFC8628DeviceAuthorizationTokenFactory,
)
```

Add `compose.OpenIDConnectDeviceFactory` to issue ID tokens as well.

## The device authorization endpoint

The device starts here. oauthkit generates the device code and user code and
returns them with the verification URI:

```go
func deviceHandler(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	dr, err := provider.NewDeviceRequest(ctx, req)
	if err != nil {
		provider.WriteAccessError(ctx, rw, dr, err)
		return
	}

	resp, err := provider.NewDeviceResponse(ctx, dr, new(oauthkit.DefaultSession))
	if err != nil {
		provider.WriteAccessError(ctx, rw, dr, err)
		return
	}
	provider.WriteDeviceResponse(ctx, rw, dr, resp)
}
```

## The verification page

This page is yours to build. oauthkit has no endpoint for it, because it
needs your sign-in and consent screens. When the user submits a code:

1. Compute the code's signature with the device strategy's
   `UserCodeSignature`, and look the request up by it in your store. The store
   receives both signatures in `CreateDeviceAuthSession`.
2. Sign the user in and ask for consent.
3. Grant the approved scopes, set the user on the request's session, call
   `SetUserCodeState(oauthkit.UserCodeAccepted)`, or `UserCodeRejected`, and
   save the request.

## The token endpoint

The device polls the token endpoint with the
`urn:ietf:params:oauth:grant-type:device_code` grant. The usual
[token handler](../getting-started.md#the-token-endpoint) serves it: until the
user approves, it answers `authorization_pending`, and `slow_down` if the
device polls faster than the interval.

## Settings

| Setting | Default | Effect |
|---------|---------|--------|
| `DeviceVerificationURL` | none | The URL shown to the user; required. |
| `DeviceAndUserCodeLifespan` | 10 minutes | How long the codes are valid. |
| `DeviceAuthTokenPollingInterval` | 5 seconds | The minimum polling interval. |
| `UserCodeLength` | 8 | Length of the user code. |
| `UserCodeSymbols` | `A`–`Z` | Characters the user code is drawn from. |

## Storage

The store must implement `rfc8628.DeviceAuthStorage`, together with the
access and refresh token storage of `oauth2.CoreStorage`.

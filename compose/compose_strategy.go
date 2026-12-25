// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/handler/oauth2"
	"github.com/opensecurity-dev/oauthkit/handler/openid"
	"github.com/opensecurity-dev/oauthkit/handler/rfc8628"
	"github.com/opensecurity-dev/oauthkit/token/hmac"
	"github.com/opensecurity-dev/oauthkit/token/jwt"
)

type CommonStrategy struct {
	oauth2.CoreStrategy
	rfc8628.RFC8628CodeStrategy
	openid.OpenIDConnectTokenStrategy
	jwt.Signer
}

type HMACSHAStrategyConfigurator interface {
	oauthkit.AccessTokenLifespanProvider
	oauthkit.RefreshTokenLifespanProvider
	oauthkit.AuthorizeCodeLifespanProvider
	oauthkit.TokenEntropyProvider
	oauthkit.GlobalSecretProvider
	oauthkit.RotatedGlobalSecretsProvider
	oauthkit.HMACHashingProvider
	oauthkit.DeviceAndUserCodeLifespanProvider
}

func NewOAuth2HMACStrategy(config HMACSHAStrategyConfigurator) *oauth2.HMACSHAStrategy {
	return oauth2.NewHMACSHAStrategy(&hmac.HMACStrategy{Config: config}, config)
}

func NewOAuth2JWTStrategy(keyGetter func(context.Context) (interface{}, error), strategy oauth2.CoreStrategy, config oauthkit.Configurator) *oauth2.DefaultJWTStrategy {
	return &oauth2.DefaultJWTStrategy{
		Signer:          &jwt.DefaultSigner{GetPrivateKey: keyGetter},
		HMACSHAStrategy: strategy,
		Config:          config,
	}
}

func NewOpenIDConnectStrategy(keyGetter func(context.Context) (interface{}, error), config oauthkit.Configurator) *openid.DefaultStrategy {
	return &openid.DefaultStrategy{
		Signer: &jwt.DefaultSigner{GetPrivateKey: keyGetter},
		Config: config,
	}
}

// Create a new device strategy
func NewDeviceStrategy(config oauthkit.Configurator) *rfc8628.DefaultDeviceStrategy {
	return &rfc8628.DefaultDeviceStrategy{
		Enigma: &hmac.HMACStrategy{Config: config},
		Config: config,
	}
}

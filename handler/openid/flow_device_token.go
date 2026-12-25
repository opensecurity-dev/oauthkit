// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"

	"github.com/pkg/errors"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/ory/x/errorsx"
)

func (c *OpenIDConnectDeviceHandler) HandleTokenEndpointRequest(ctx context.Context, requester oauthkit.AccessRequester) error {
	return errorsx.WithStack(oauthkit.ErrUnknownRequest)
}

func (c *OpenIDConnectDeviceHandler) PopulateTokenEndpointResponse(ctx context.Context, requester oauthkit.AccessRequester, responder oauthkit.AccessResponder) error {
	if !c.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauthkit.ErrUnknownRequest)
	}

	if !requester.GetClient().GetGrantTypes().Has(string(oauthkit.GrantTypeDeviceCode)) {
		return errorsx.WithStack(oauthkit.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use the authorization grant \"urn:ietf:params:oauth:grant-type:device_code\"."))
	}

	deviceCode := requester.GetRequestForm().Get("device_code")
	signature, _ := c.DeviceCodeStrategy.DeviceCodeSignature(ctx, deviceCode)
	ar, err := c.OpenIDConnectRequestStorage.GetOpenIDConnectSession(ctx, signature, requester)
	if errors.Is(err, ErrNoSessionFound) {
		return errorsx.WithStack(oauthkit.ErrUnknownRequest.WithWrap(err).WithDebug(err.Error()))
	}
	if err != nil {
		return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	if !ar.GetGrantedScopes().Has("openid") {
		return errorsx.WithStack(oauthkit.ErrMisconfiguration.WithDebug("An OpenID Connect session was found but the openid scope is missing, probably due to a broken code configuration."))
	}

	session, ok := ar.GetSession().(Session)
	if !ok {
		return errorsx.WithStack(oauthkit.ErrServerError.WithDebug("Failed to generate id token because session must be of type fosite/handler/openid.Session."))
	}

	claims := session.IDTokenClaims()
	if claims.Subject == "" {
		return errorsx.WithStack(oauthkit.ErrServerError.WithDebug("Failed to generate id token because subject is an empty string."))
	}

	err = c.OpenIDConnectRequestStorage.DeleteOpenIDConnectSession(ctx, deviceCode)
	if err != nil {
		return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	claims.AccessTokenHash = c.GetAccessTokenHash(ctx, requester, responder)

	idTokenLifespan := oauthkit.GetEffectiveLifespan(requester.GetClient(), oauthkit.GrantTypeDeviceCode, oauthkit.IDToken, c.Config.GetIDTokenLifespan(ctx))
	return c.IssueExplicitIDToken(ctx, idTokenLifespan, ar, responder)
}

func (c *OpenIDConnectDeviceHandler) CanSkipClientAuth(ctx context.Context, requester oauthkit.AccessRequester) bool {
	return false
}

func (c *OpenIDConnectDeviceHandler) CanHandleTokenEndpointRequest(ctx context.Context, requester oauthkit.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(string(oauthkit.GrantTypeDeviceCode))
}

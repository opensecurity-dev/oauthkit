// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rfc8628

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pkg/errors"

	"github.com/opensecurity-dev/oauthkit/handler/oauth2"
	"github.com/opensecurity-dev/oauthkit/storage"
	"github.com/ory/x/errorsx"

	"github.com/opensecurity-dev/oauthkit"
)

var _ oauthkit.TokenEndpointHandler = (*DeviceCodeTokenEndpointHandler)(nil)

// DeviceCodeTokenEndpointHandler is a token response handler for
// - the Authorize code grant using the explicit grant type as defined in https://tools.ietf.org/html/rfc6749#section-4.1
// - the Device Authorization Grant as defined in https://www.rfc-editor.org/rfc/rfc8628
type DeviceCodeTokenEndpointHandler struct {
	DeviceRateLimitStrategy DeviceRateLimitStrategy
	DeviceCodeStrategy      DeviceCodeStrategy
	UserCodeStrategy        UserCodeStrategy
	CoreStorage             RFC8628CoreStorage

	AccessTokenStrategy    oauth2.AccessTokenStrategy
	RefreshTokenStrategy   oauth2.RefreshTokenStrategy
	TokenRevocationStorage oauth2.TokenRevocationStorage
	Config                 interface {
		oauthkit.AccessTokenLifespanProvider
		oauthkit.RefreshTokenLifespanProvider
		oauthkit.RefreshTokenScopesProvider
	}
}

func (c *DeviceCodeTokenEndpointHandler) CanSkipClientAuth(ctx context.Context, requester oauthkit.AccessRequester) bool {
	return false
}

func (c *DeviceCodeTokenEndpointHandler) CanHandleTokenEndpointRequest(ctx context.Context, requester oauthkit.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(string(oauthkit.GrantTypeDeviceCode))
}

func (v DeviceCodeTokenEndpointHandler) CanHandleRequest(requester oauthkit.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(string(oauthkit.GrantTypeDeviceCode))
}

func (c *DeviceCodeTokenEndpointHandler) PopulateTokenEndpointResponse(ctx context.Context, requester oauthkit.AccessRequester, responder oauthkit.AccessResponder) error {
	if !c.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauthkit.ErrUnknownRequest)
	}

	var code, signature string
	var err error
	if code, signature, err = c.deviceCode(ctx, requester); err != nil {
		return err
	}

	var ar oauthkit.DeviceRequester
	if ar, err = c.session(ctx, requester, signature); err != nil {
		return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	if err = c.DeviceCodeStrategy.ValidateDeviceCode(ctx, ar, code); err != nil {
		return errorsx.WithStack(err)
	}

	for _, scope := range ar.GetGrantedScopes() {
		requester.GrantScope(scope)
	}

	for _, audience := range ar.GetGrantedAudience() {
		requester.GrantAudience(audience)
	}

	var accessToken, accessTokenSignature string
	accessToken, accessTokenSignature, err = c.AccessTokenStrategy.GenerateAccessToken(ctx, requester)
	if err != nil {
		return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	var refreshToken, refreshTokenSignature string
	if c.canIssueRefreshToken(ctx, requester) {
		refreshToken, refreshTokenSignature, err = c.RefreshTokenStrategy.GenerateRefreshToken(ctx, requester)
		if err != nil {
			return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
		}
	}

	ctx, err = storage.MaybeBeginTx(ctx, c.CoreStorage)
	if err != nil {
		return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}
	defer func() {
		if err != nil {
			if rollBackTxnErr := storage.MaybeRollbackTx(ctx, c.CoreStorage); rollBackTxnErr != nil {
				err = errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebugf("error: %s; rollback error: %s", err, rollBackTxnErr))
			}
		}
	}()

	if err = c.CoreStorage.InvalidateDeviceCodeSession(ctx, signature); err != nil {
		return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	if err = c.CoreStorage.CreateAccessTokenSession(ctx, accessTokenSignature, requester.Sanitize([]string{})); err != nil {
		return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	if refreshTokenSignature != "" {
		if err = c.CoreStorage.CreateRefreshTokenSession(ctx, refreshTokenSignature, accessTokenSignature, requester.Sanitize([]string{})); err != nil {
			return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
		}
	}

	lifeSpan := oauthkit.GetEffectiveLifespan(requester.GetClient(), c.getGrantType(requester), oauthkit.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	responder.SetAccessToken(accessToken)
	responder.SetTokenType("bearer")
	responder.SetExpiresIn(getExpiresIn(requester, oauthkit.AccessToken, lifeSpan, time.Now().UTC()))
	responder.SetScopes(requester.GetGrantedScopes())
	if refreshToken != "" {
		responder.SetExtra("refresh_token", refreshToken)
	}

	if err = storage.MaybeCommitTx(ctx, c.CoreStorage); err != nil {
		return errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	return nil
}

func (c *DeviceCodeTokenEndpointHandler) HandleTokenEndpointRequest(ctx context.Context, requester oauthkit.AccessRequester) error {
	if !c.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(errorsx.WithStack(oauthkit.ErrUnknownRequest))
	}

	var err error
	if err = c.validateGrantTypes(requester); err != nil {
		return err
	}

	var code, signature string
	if code, signature, err = c.deviceCode(ctx, requester); err != nil {
		return err
	}

	if err = c.validateCode(ctx, requester, code); err != nil {
		return errorsx.WithStack(err)
	}

	var ar oauthkit.DeviceRequester
	if ar, err = c.session(ctx, requester, signature); err != nil {
		if ar != nil && (errors.Is(err, oauthkit.ErrInvalidatedAuthorizeCode) || errors.Is(err, oauthkit.ErrInvalidatedDeviceCode)) {
			return c.revokeTokens(ctx, requester.GetID())
		}

		return err
	}

	if err = c.DeviceCodeStrategy.ValidateDeviceCode(ctx, ar, code); err != nil {
		return errorsx.WithStack(err)
	}

	// Override scopes
	requester.SetRequestedScopes(ar.GetRequestedScopes())

	// Override audiences
	requester.SetRequestedAudience(ar.GetRequestedAudience())

	// The authorization server MUST ensure that
	// the authorization code was issued to the authenticated confidential client,
	// or if the client is public, ensure that the code was issued to "client_id" in the request
	if ar.GetClient().GetID() != requester.GetClient().GetID() {
		return errorsx.WithStack(oauthkit.ErrInvalidGrant.WithHint("The OAuth 2.0 Client ID from this request does not match the one from the authorize request."))
	}

	// Checking of POST client_id skipped, because
	// if the client type is confidential or the client was issued client credentials (or assigned other authentication requirements),
	// the client MUST authenticate with the authorization server as described in Section 3.2.1.
	requester.SetSession(ar.GetSession())
	requester.SetID(ar.GetID())

	atLifespan := oauthkit.GetEffectiveLifespan(requester.GetClient(), c.getGrantType(requester), oauthkit.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	requester.GetSession().SetExpiresAt(oauthkit.AccessToken, time.Now().UTC().Add(atLifespan).Round(time.Second))

	rtLifespan := oauthkit.GetEffectiveLifespan(requester.GetClient(), c.getGrantType(requester), oauthkit.RefreshToken, c.Config.GetRefreshTokenLifespan(ctx))
	if rtLifespan > -1 {
		requester.GetSession().SetExpiresAt(oauthkit.RefreshToken, time.Now().UTC().Add(rtLifespan).Round(time.Second))
	}

	return nil
}

func (c *DeviceCodeTokenEndpointHandler) canIssueRefreshToken(ctx context.Context, requester oauthkit.Requester) bool {
	scopes := c.Config.GetRefreshTokenScopes(ctx)

	// Require one of the refresh token scopes, if set.
	if len(scopes) > 0 && !requester.GetGrantedScopes().HasOneOf(scopes...) {
		return false
	}

	// Do not issue a refresh token to clients that cannot use the refresh token grant type.
	if !requester.GetClient().GetGrantTypes().Has("refresh_token") {
		return false
	}

	return true
}

func (c *DeviceCodeTokenEndpointHandler) revokeTokens(ctx context.Context, reqId string) error {
	hint := "The authorization code has already been used."
	var debug strings.Builder

	revokeAndAppendErr := func(tokenType string, revokeFunc func(context.Context, string) error) {
		if err := revokeFunc(ctx, reqId); err != nil {
			hint += fmt.Sprintf(" Additionally, an error occurred during processing the %s token revocation.", tokenType)
			debug.WriteString(fmt.Sprintf("Revocation of %s token lead to error %s.", tokenType, err.Error()))
		}
	}

	revokeAndAppendErr("access", c.TokenRevocationStorage.RevokeAccessToken)
	revokeAndAppendErr("refresh", c.TokenRevocationStorage.RevokeRefreshToken)

	return errorsx.WithStack(oauthkit.ErrInvalidGrant.WithHint(hint).WithDebug(debug.String()))
}

func (c DeviceCodeTokenEndpointHandler) deviceCode(ctx context.Context, requester oauthkit.AccessRequester) (code string, signature string, err error) {
	code = requester.GetRequestForm().Get("device_code")

	signature, err = c.DeviceCodeStrategy.DeviceCodeSignature(ctx, code)
	if err != nil {
		return "", "", errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	return
}

func (c DeviceCodeTokenEndpointHandler) validateCode(ctx context.Context, requester oauthkit.Requester, code string) error {
	shouldRateLimit, err := c.DeviceRateLimitStrategy.ShouldRateLimit(ctx, code)
	if err != nil {
		return err
	}
	if shouldRateLimit {
		return errorsx.WithStack(oauthkit.ErrSlowDown)
	}
	return nil
}

func (s DeviceCodeTokenEndpointHandler) session(ctx context.Context, requester oauthkit.AccessRequester, codeSignature string) (oauthkit.DeviceRequester, error) {
	req, err := s.CoreStorage.GetDeviceCodeSession(ctx, codeSignature, requester.GetSession())

	if err != nil && errors.Is(err, oauthkit.ErrInvalidatedDeviceCode) {
		if req != nil {
			return req, err
		}

		return req, oauthkit.ErrServerError.
			WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
			WithDebug("\"GetDeviceCodeSession\" must return a value for \"oauthkit.Requester\" when returning \"ErrInvalidatedDeviceCode\".")
	}

	if err != nil && errors.Is(err, oauthkit.ErrNotFound) {
		return nil, errorsx.WithStack(oauthkit.ErrInvalidGrant.WithWrap(err).WithDebug(err.Error()))
	}

	if err != nil {
		return nil, errorsx.WithStack(oauthkit.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	state := req.GetUserCodeState()

	if state == oauthkit.UserCodeUnused {
		return nil, oauthkit.ErrAuthorizationPending
	}
	if state == oauthkit.UserCodeRejected {
		return nil, oauthkit.ErrAccessDenied
	}

	return req, err
}

func (v DeviceCodeTokenEndpointHandler) validateGrantTypes(requester oauthkit.AccessRequester) error {
	if !requester.GetClient().GetGrantTypes().Has(string(oauthkit.GrantTypeDeviceCode)) {
		return errorsx.WithStack(oauthkit.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant \"urn:ietf:params:oauth:grant-type:device_code\"."))
	}

	return nil
}

func (v DeviceCodeTokenEndpointHandler) getGrantType(requester oauthkit.AccessRequester) oauthkit.GrantType {
	return oauthkit.GrantTypeDeviceCode
}

func getExpiresIn(r oauthkit.Requester, key oauthkit.TokenType, defaultLifespan time.Duration, now time.Time) time.Duration {
	if r.GetSession().GetExpiresAt(key).IsZero() {
		return defaultLifespan
	}
	return time.Duration(r.GetSession().GetExpiresAt(key).UnixNano() - now.UnixNano())
}

// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/opensecurity-dev/oauthkit/internal"
	"github.com/opensecurity-dev/oauthkit/internal/gen"

	cristaljwt "github.com/cristalhq/jwt/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomock "go.uber.org/mock/gomock"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/handler/oauth2"
	"github.com/opensecurity-dev/oauthkit/storage"
	"github.com/opensecurity-dev/oauthkit/token/hmac"
	"github.com/opensecurity-dev/oauthkit/token/jwt"
)

var hmacStrategy = oauth2.NewHMACSHAStrategy(
	&hmac.HMACStrategy{Config: &oauthkit.Config{GlobalSecret: []byte("some-super-cool-secret-that-nobody-knows-nobody-knows")}},
	nil,
)

func makeOpenIDConnectHybridHandler(minParameterEntropy int) OpenIDConnectHybridHandler {
	var idStrategy = &DefaultStrategy{
		Signer: &jwt.DefaultSigner{
			GetPrivateKey: func(_ context.Context) (interface{}, error) {
				return gen.MustRSAKey(), nil
			},
		},
		Config: &oauthkit.Config{
			MinParameterEntropy: minParameterEntropy,
		},
	}

	var j = &DefaultStrategy{
		Signer: &jwt.DefaultSigner{
			GetPrivateKey: func(_ context.Context) (interface{}, error) {
				return key, nil
			},
		},
		Config: &oauthkit.Config{
			MinParameterEntropy: minParameterEntropy,
		},
	}

	config := &oauthkit.Config{
		ScopeStrategy:         oauthkit.HierarchicScopeStrategy,
		MinParameterEntropy:   minParameterEntropy,
		AccessTokenLifespan:   time.Hour,
		AuthorizeCodeLifespan: time.Hour,
		RefreshTokenLifespan:  time.Hour,
	}
	return OpenIDConnectHybridHandler{
		AuthorizeExplicitGrantHandler: &oauth2.AuthorizeExplicitGrantHandler{
			AuthorizeCodeStrategy: hmacStrategy,
			AccessTokenStrategy:   hmacStrategy,
			CoreStorage:           storage.NewMemoryStore(),
			Config:                config,
		},
		AuthorizeImplicitGrantTypeHandler: &oauth2.AuthorizeImplicitGrantTypeHandler{
			Config: &oauthkit.Config{
				AccessTokenLifespan: time.Hour,
			},
			AccessTokenStrategy: hmacStrategy,
			AccessTokenStorage:  storage.NewMemoryStore(),
		},
		IDTokenHandleHelper: &IDTokenHandleHelper{
			IDTokenStrategy: idStrategy,
		},
		Config:                        config,
		OpenIDConnectRequestValidator: NewOpenIDConnectRequestValidator(j.Signer, config),
		OpenIDConnectRequestStorage:   storage.NewMemoryStore(),
	}
}

func TestHybrid_HandleAuthorizeEndpointRequest(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	aresp := oauthkit.NewAuthorizeResponse()
	areq := oauthkit.NewAuthorizeRequest()
	areq.Form = url.Values{"redirect_uri": {"https://foobar.com"}}

	for k, c := range []struct {
		description string
		setup       func() OpenIDConnectHybridHandler
		check       func()
		expectErr   error
	}{
		{
			description: "should not do anything because not a hybrid request",
			setup: func() OpenIDConnectHybridHandler {
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
		},
		{
			description: "should not do anything because not a hybrid request",
			setup: func() OpenIDConnectHybridHandler {
				areq.ResponseTypes = oauthkit.Arguments{"token", "id_token"}
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
		},
		{
			description: "should fail because nonce set but too short",
			setup: func() OpenIDConnectHybridHandler {
				areq.Form = url.Values{
					"redirect_uri": {"https://foobar.com"},
					"nonce":        {"short"},
				}
				areq.ResponseTypes = oauthkit.Arguments{"token", "code"}
				areq.Client = &oauthkit.DefaultClient{
					GrantTypes:    oauthkit.Arguments{"authorization_code", "implicit"},
					ResponseTypes: oauthkit.Arguments{"token", "code", "id_token"},
					Scopes:        []string{"openid"},
				}
				areq.GrantedScope = oauthkit.Arguments{"openid"}
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
			expectErr: oauthkit.ErrInsufficientEntropy,
		},
		{
			description: "should fail because nonce set but too short for non-default min entropy",
			setup: func() OpenIDConnectHybridHandler {
				areq.Form = url.Values{
					"nonce":        {"some-foobar-nonce-win"},
					"redirect_uri": {"https://foobar.com"},
				}
				areq.ResponseTypes = oauthkit.Arguments{"token", "code"}
				areq.Client = &oauthkit.DefaultClient{
					GrantTypes:    oauthkit.Arguments{"authorization_code", "implicit"},
					ResponseTypes: oauthkit.Arguments{"token", "code", "id_token"},
					Scopes:        []string{"openid"},
				}
				areq.GrantedScope = oauthkit.Arguments{"openid"}
				return makeOpenIDConnectHybridHandler(42)
			},
			expectErr: oauthkit.ErrInsufficientEntropy,
		},
		{
			description: "should fail because session not given",
			setup: func() OpenIDConnectHybridHandler {
				areq.Form = url.Values{
					"nonce":        {"long-enough"},
					"redirect_uri": {"https://foobar.com"},
				}
				areq.ResponseTypes = oauthkit.Arguments{"token", "code"}
				areq.Client = &oauthkit.DefaultClient{
					GrantTypes:    oauthkit.Arguments{"authorization_code", "implicit"},
					ResponseTypes: oauthkit.Arguments{"token", "code", "id_token"},
					Scopes:        []string{"openid"},
				}
				areq.GrantedScope = oauthkit.Arguments{"openid"}
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
			expectErr: ErrInvalidSession,
		},
		{
			description: "should fail because client missing response types",
			setup: func() OpenIDConnectHybridHandler {
				areq.ResponseTypes = oauthkit.Arguments{"token", "code", "id_token"}
				areq.Client = &oauthkit.DefaultClient{
					GrantTypes:    oauthkit.Arguments{"implicit"},
					ResponseTypes: oauthkit.Arguments{"token", "code", "id_token"},
					Scopes:        []string{"openid"},
				}
				areq.Session = &DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject: "peter",
					},
					Headers: &jwt.Headers{},
					Subject: "peter",
				}
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
			expectErr: oauthkit.ErrInvalidGrant,
		},
		{
			description: "should pass with exact one state parameter in response",
			setup: func() OpenIDConnectHybridHandler {
				areq.Form = url.Values{
					"redirect_uri": {"https://foobar.com"},
					"nonce":        {"long-enough"},
					"state":        {""},
				}
				areq.Client = &oauthkit.DefaultClient{
					GrantTypes:    oauthkit.Arguments{"authorization_code", "implicit"},
					ResponseTypes: oauthkit.Arguments{"token", "code", "id_token"},
					Scopes:        []string{"openid"},
				}
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
			check: func() {
				params := aresp.GetParameters()
				var stateParam []string
				for k, v := range params {
					if k == "state" {
						stateParam = v
						break
					}
				}
				assert.Len(t, stateParam, 1)
			},
		},
		{
			description: "should pass because nonce was set with sufficient entropy",
			setup: func() OpenIDConnectHybridHandler {
				areq.Form.Set("nonce", "some-foobar-nonce-win")
				areq.Client = &oauthkit.DefaultClient{
					GrantTypes:    oauthkit.Arguments{"authorization_code", "implicit"},
					ResponseTypes: oauthkit.Arguments{"token", "code", "id_token"},
					Scopes:        []string{"openid"},
				}
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
		},
		{
			description: "should pass even if nonce was not set",
			setup: func() OpenIDConnectHybridHandler {
				areq.Client = &oauthkit.DefaultClient{
					GrantTypes:    oauthkit.Arguments{"authorization_code", "implicit"},
					ResponseTypes: oauthkit.Arguments{"token", "code", "id_token"},
					Scopes:        []string{"openid"},
				}
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
		},
		{
			description: "should pass because nonce was set with low entropy but also with low min entropy",
			setup: func() OpenIDConnectHybridHandler {
				areq.Form.Set("nonce", "short")
				areq.Client = &oauthkit.DefaultClient{
					GrantTypes:    oauthkit.Arguments{"authorization_code", "implicit"},
					ResponseTypes: oauthkit.Arguments{"token", "code", "id_token"},
					Scopes:        []string{"openid"},
				}
				return makeOpenIDConnectHybridHandler(4)
			},
		},
		{
			description: "should pass because AuthorizeCode's ExpiresAt is set, even if AuthorizeCodeLifespan is zero",
			setup: func() OpenIDConnectHybridHandler {
				areq.Form.Set("nonce", "some-foobar-nonce-win")
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
			check: func() {
				assert.True(t, !areq.Session.GetExpiresAt(oauthkit.AuthorizeCode).IsZero())
			},
		},
		{
			description: "should pass",
			setup: func() OpenIDConnectHybridHandler {
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
			check: func() {
				assert.NotEmpty(t, aresp.GetParameters().Get("id_token"))
				assert.NotEmpty(t, aresp.GetParameters().Get("code"))
				assert.NotEmpty(t, aresp.GetParameters().Get("access_token"))
				internal.RequireEqualTime(t, time.Now().Add(time.Hour).UTC(), areq.GetSession().GetExpiresAt(oauthkit.AuthorizeCode), time.Second)
			},
		},
		{
			description: "should fail if redirect_uri is missing",
			setup: func() OpenIDConnectHybridHandler {
				areq.Form.Del("redirect_uri")
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
			expectErr: oauthkit.ErrInvalidRequest,
		},
		{
			description: "should pass with custom client lifespans",
			setup: func() OpenIDConnectHybridHandler {
				aresp = oauthkit.NewAuthorizeResponse()
				areq = oauthkit.NewAuthorizeRequest()
				areq.Form.Set("nonce", "some-foobar-nonce-win")
				areq.Form.Set("redirect_uri", "https://foobar.com")
				areq.ResponseTypes = oauthkit.Arguments{"token", "code", "id_token"}
				areq.Client = &oauthkit.DefaultClientWithCustomTokenLifespans{
					DefaultClient: &oauthkit.DefaultClient{
						GrantTypes:    oauthkit.Arguments{"authorization_code", "implicit"},
						ResponseTypes: oauthkit.Arguments{"token", "code", "id_token"},
						Scopes:        []string{"openid"},
					},
				}
				areq.GrantedScope = oauthkit.Arguments{"openid"}
				areq.Session = &DefaultSession{
					Claims: &jwt.IDTokenClaims{
						Subject: "peter",
					},
					Headers: &jwt.Headers{},
					Subject: "peter",
				}
				areq.GetClient().(*oauthkit.DefaultClientWithCustomTokenLifespans).SetTokenLifespans(&internal.TestLifespans)
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
			check: func() {
				assert.NotEmpty(t, aresp.GetParameters().Get("code"))
				internal.RequireEqualTime(t, time.Now().Add(1*time.Hour).UTC(), areq.GetSession().GetExpiresAt(oauthkit.AuthorizeCode), time.Second)

				idToken := aresp.GetParameters().Get("id_token")
				assert.NotEmpty(t, idToken)
				assert.True(t, areq.GetSession().GetExpiresAt(oauthkit.IDToken).IsZero())
				jwt, err := cristaljwt.ParseNoVerify([]byte(idToken))
				require.NoError(t, err)
				claims := &cristaljwt.RegisteredClaims{}
				require.NoError(t, json.Unmarshal(jwt.Claims(), claims))
				internal.RequireEqualTime(t, time.Now().Add(*internal.TestLifespans.ImplicitGrantIDTokenLifespan), claims.ExpiresAt.Time, time.Minute)

				assert.NotEmpty(t, aresp.GetParameters().Get("access_token"))
				internal.RequireEqualTime(t, time.Now().Add(*internal.TestLifespans.ImplicitGrantAccessTokenLifespan).UTC(), areq.GetSession().GetExpiresAt(oauthkit.AccessToken), time.Second)
			},
		},
		{
			description: "Default responseMode check",
			setup: func() OpenIDConnectHybridHandler {
				return makeOpenIDConnectHybridHandler(oauthkit.MinParameterEntropy)
			},
			check: func() {
				assert.NotEmpty(t, aresp.GetParameters().Get("id_token"))
				assert.NotEmpty(t, aresp.GetParameters().Get("code"))
				assert.NotEmpty(t, aresp.GetParameters().Get("access_token"))
				assert.Equal(t, oauthkit.ResponseModeFragment, areq.GetResponseMode())
				assert.WithinDuration(t, time.Now().Add(time.Hour).UTC(), areq.GetSession().GetExpiresAt(oauthkit.AuthorizeCode), 5*time.Second)
			},
		},
	} {
		t.Run(fmt.Sprintf("case=%d", k), func(t *testing.T) {
			h := c.setup()
			err := h.HandleAuthorizeEndpointRequest(context.Background(), areq, aresp)

			if c.expectErr != nil {
				require.EqualError(t, err, c.expectErr.Error())
			} else {
				require.NoError(t, err)
			}

			if c.check != nil {
				c.check()
			}
		})
	}
}

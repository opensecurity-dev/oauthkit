// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/internal"
	"github.com/opensecurity-dev/oauthkit/token/jwt"
)

func TestOpenIDConnectRefreshHandler_HandleTokenEndpointRequest(t *testing.T) {
	h := &OpenIDConnectRefreshHandler{Config: &oauthkit.Config{}}
	for _, c := range []struct {
		areq        *oauthkit.AccessRequest
		expectedErr error
		description string
	}{
		{
			description: "should not pass because grant_type is wrong",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"foo"},
			},
			expectedErr: oauthkit.ErrUnknownRequest,
		},
		{
			description: "should not pass because grant_type is right but scope is missing",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"refresh_token"},
				Request: oauthkit.Request{
					GrantedScope: []string{"something"},
				},
			},
			expectedErr: oauthkit.ErrUnknownRequest,
		},
		{
			description: "should not pass because client may not execute this grant type",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"refresh_token"},
				Request: oauthkit.Request{
					GrantedScope: []string{"openid"},
					Client:       &oauthkit.DefaultClient{},
				},
			},
			expectedErr: oauthkit.ErrUnauthorizedClient,
		},
		{
			description: "should pass",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"refresh_token"},
				Request: oauthkit.Request{
					GrantedScope: []string{"openid"},
					Client: &oauthkit.DefaultClient{
						GrantTypes: []string{"refresh_token"},
						//ResponseTypes: []string{"id_token"},
					},
					Session: &DefaultSession{},
				},
			},
		},
	} {
		t.Run("case="+c.description, func(t *testing.T) {
			err := h.HandleTokenEndpointRequest(context.Background(), c.areq)
			if c.expectedErr != nil {
				require.EqualError(t, err, c.expectedErr.Error(), "%v", err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestOpenIDConnectRefreshHandler_PopulateTokenEndpointResponse(t *testing.T) {
	var j = &DefaultStrategy{
		Signer: &jwt.DefaultSigner{
			GetPrivateKey: func(ctx context.Context) (interface{}, error) {
				return key, nil
			},
		},
		Config: &oauthkit.Config{
			MinParameterEntropy: oauthkit.MinParameterEntropy,
		},
	}

	h := &OpenIDConnectRefreshHandler{
		IDTokenHandleHelper: &IDTokenHandleHelper{
			IDTokenStrategy: j,
		},
		Config: &oauthkit.Config{},
	}
	for _, c := range []struct {
		areq        *oauthkit.AccessRequest
		expectedErr error
		check       func(t *testing.T, aresp *oauthkit.AccessResponse)
		description string
	}{
		{
			description: "should not pass because grant_type is wrong",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"foo"},
			},
			expectedErr: oauthkit.ErrUnknownRequest,
		},
		{
			description: "should not pass because grant_type is right but scope is missing",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"refresh_token"},
				Request: oauthkit.Request{
					GrantedScope: []string{"something"},
				},
			},
			expectedErr: oauthkit.ErrUnknownRequest,
		},
		// Disabled because this is already handled at the authorize_request_handler
		//{
		//	description: "should not pass because client may not ask for id_token",
		//	areq: &oauthkit.AccessRequest{
		//		GrantTypes: []string{"refresh_token"},
		//		Request: oauthkit.Request{
		//			GrantedScope: []string{"openid"},
		//			Client: &oauthkit.DefaultClient{
		//				GrantTypes: []string{"refresh_token"},
		//			},
		//		},
		//	},
		//	expectedErr: oauthkit.ErrUnknownRequest,
		//},
		{
			description: "should pass",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"refresh_token"},
				Request: oauthkit.Request{
					GrantedScope: []string{"openid"},
					Client: &oauthkit.DefaultClient{
						GrantTypes: []string{"refresh_token"},
						//ResponseTypes: []string{"id_token"},
					},
					Session: &DefaultSession{
						Subject: "foo",
						Claims: &jwt.IDTokenClaims{
							Subject: "foo",
						},
					},
				},
			},
			check: func(t *testing.T, aresp *oauthkit.AccessResponse) {
				assert.NotEmpty(t, aresp.GetExtra("id_token"))
				idToken, _ := aresp.GetExtra("id_token").(string)
				decodedIdToken, err := jwt.Parse(idToken, func(token *jwt.Token) (interface{}, error) {
					return key.PublicKey, nil
				})
				require.NoError(t, err)
				claims := decodedIdToken.Claims
				assert.NotEmpty(t, claims["at_hash"])
				idTokenExp := internal.ExtractJwtExpClaim(t, idToken)
				require.NotEmpty(t, idTokenExp)
				internal.RequireEqualTime(t, time.Now().Add(time.Hour).UTC(), *idTokenExp, time.Minute)
			},
		},
		{
			description: "should pass",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"refresh_token"},
				Request: oauthkit.Request{
					GrantedScope: []string{"openid"},
					Client: &oauthkit.DefaultClientWithCustomTokenLifespans{
						DefaultClient: &oauthkit.DefaultClient{
							GrantTypes: []string{"refresh_token"},
							//ResponseTypes: []string{"id_token"},
						},
						TokenLifespans: &internal.TestLifespans,
					},
					Session: &DefaultSession{
						Subject: "foo",
						Claims: &jwt.IDTokenClaims{
							Subject: "foo",
						},
					},
				},
			},
			check: func(t *testing.T, aresp *oauthkit.AccessResponse) {
				assert.NotEmpty(t, aresp.GetExtra("id_token"))
				idToken, _ := aresp.GetExtra("id_token").(string)
				decodedIdToken, err := jwt.Parse(idToken, func(token *jwt.Token) (interface{}, error) {
					return key.PublicKey, nil
				})
				require.NoError(t, err)
				claims := decodedIdToken.Claims
				assert.NotEmpty(t, claims["at_hash"])
				idTokenExp := internal.ExtractJwtExpClaim(t, idToken)
				require.NotEmpty(t, idTokenExp)
				internal.RequireEqualTime(t, time.Now().Add(*internal.TestLifespans.RefreshTokenGrantIDTokenLifespan).UTC(), *idTokenExp, time.Minute)
			},
		},
		{
			description: "should fail because missing subject claim",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"refresh_token"},
				Request: oauthkit.Request{
					GrantedScope: []string{"openid"},
					Client: &oauthkit.DefaultClient{
						GrantTypes: []string{"refresh_token"},
						//ResponseTypes: []string{"id_token"},
					},
					Session: &DefaultSession{
						Subject: "foo",
						Claims:  &jwt.IDTokenClaims{},
					},
				},
			},
			expectedErr: oauthkit.ErrServerError,
		},
		{
			description: "should fail because missing session",
			areq: &oauthkit.AccessRequest{
				GrantTypes: []string{"refresh_token"},
				Request: oauthkit.Request{
					GrantedScope: []string{"openid"},
					Client: &oauthkit.DefaultClient{
						GrantTypes: []string{"refresh_token"},
					},
				},
			},
			expectedErr: oauthkit.ErrServerError,
		},
	} {
		t.Run("case="+c.description, func(t *testing.T) {
			aresp := oauthkit.NewAccessResponse()
			err := h.PopulateTokenEndpointResponse(context.Background(), c.areq, aresp)
			if c.expectedErr != nil {
				require.EqualError(t, err, c.expectedErr.Error(), "%v", err)
			} else {
				require.NoError(t, err)
			}

			if c.check != nil {
				c.check(t, aresp)
			}
		})
	}
}

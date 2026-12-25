// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/pkg/errors"

	"github.com/stretchr/testify/require"

	"github.com/opensecurity-dev/oauthkit/handler/rfc8628"
	"github.com/opensecurity-dev/oauthkit/internal"
	"github.com/opensecurity-dev/oauthkit/token/hmac"
	"github.com/opensecurity-dev/oauthkit/token/jwt"
	gomock "go.uber.org/mock/gomock"

	"github.com/stretchr/testify/assert"

	"github.com/opensecurity-dev/oauthkit"
)

func TestDeviceToken_HandleTokenEndpointRequest(t *testing.T) {
	h := OpenIDConnectDeviceHandler{
		Config: &oauthkit.Config{},
	}
	areq := oauthkit.NewAccessRequest(nil)
	areq.Client = &oauthkit.DefaultClient{
		ResponseTypes: oauthkit.Arguments{"code"},
	}

	err := h.HandleTokenEndpointRequest(context.Background(), areq)
	assert.EqualError(t, err, oauthkit.ErrUnknownRequest.Error())
}

func TestDeviceToken_PopulateTokenEndpointResponse(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	store := internal.NewMockOpenIDConnectRequestStorage(ctrl)

	config := &oauthkit.Config{
		MinParameterEntropy:       oauthkit.MinParameterEntropy,
		DeviceAndUserCodeLifespan: time.Hour * 24,
		IDTokenLifespan:           time.Hour * 24,
	}

	signer := &jwt.DefaultSigner{
		GetPrivateKey: func(ctx context.Context) (interface{}, error) {
			return key, nil
		},
	}

	h := OpenIDConnectDeviceHandler{
		OpenIDConnectRequestStorage: store,
		DeviceCodeStrategy: &rfc8628.DefaultDeviceStrategy{
			Enigma: &hmac.HMACStrategy{Config: &oauthkit.Config{GlobalSecret: []byte("foobar")}},
			Config: config,
		},
		Config: config,
		IDTokenHandleHelper: &IDTokenHandleHelper{
			IDTokenStrategy: &DefaultStrategy{
				Signer: signer,
				Config: config,
			},
		},
	}

	session := &DefaultSession{
		Claims: &jwt.IDTokenClaims{
			Subject: "foo",
		},
		Headers: &jwt.Headers{},
	}

	client := &oauthkit.DefaultClient{
		ID:         "foo",
		GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
	}

	testCases := []struct {
		description string
		areq        *oauthkit.AccessRequest
		aresp       *oauthkit.AccessResponse
		setup       func(areq *oauthkit.AccessRequest)
		check       func(t *testing.T, aresp *oauthkit.AccessResponse)
		expectErr   error
	}{
		{
			description: "should fail because the grant type is invalid",
			areq: &oauthkit.AccessRequest{
				GrantTypes: oauthkit.Arguments{"authorization_code"},
				Request: oauthkit.Request{
					Client:  client,
					Form:    url.Values{"device_code": []string{"device_code"}},
					Session: session,
				},
			},
			aresp:     oauthkit.NewAccessResponse(),
			expectErr: oauthkit.ErrUnknownRequest,
		},
		{
			description: "should fail because session not found",
			areq: &oauthkit.AccessRequest{
				GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
				Request: oauthkit.Request{
					Client:  client,
					Form:    url.Values{"device_code": []string{"device_code"}},
					Session: session,
				},
			},
			aresp: oauthkit.NewAccessResponse(),
			setup: func(areq *oauthkit.AccessRequest) {
				store.EXPECT().GetOpenIDConnectSession(gomock.Any(), gomock.Any(), areq).Return(nil, ErrNoSessionFound)
			},
			expectErr: oauthkit.ErrUnknownRequest,
		},
		{
			description: "should fail because session lookup fails",
			areq: &oauthkit.AccessRequest{
				GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
				Request: oauthkit.Request{
					Client:  client,
					Form:    url.Values{"device_code": []string{"device_code"}},
					Session: session,
				},
			},
			setup: func(areq *oauthkit.AccessRequest) {
				store.EXPECT().GetOpenIDConnectSession(gomock.Any(), gomock.Any(), areq).Return(nil, errors.New(""))
			},
			expectErr: oauthkit.ErrServerError,
		},
		{
			description: "should fail because auth request grant scope is invalid",
			areq: &oauthkit.AccessRequest{
				GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
				Request: oauthkit.Request{
					Client:  client,
					Form:    url.Values{"device_code": []string{"device_code"}},
					Session: session,
				},
			},
			setup: func(areq *oauthkit.AccessRequest) {
				authreq := &oauthkit.DeviceRequest{
					Request: oauthkit.Request{
						Client:       client,
						GrantedScope: oauthkit.Arguments{"email"},
						Session:      session,
					},
				}
				store.EXPECT().GetOpenIDConnectSession(gomock.Any(), gomock.Any(), areq).Return(authreq, nil)
			},
			expectErr: oauthkit.ErrMisconfiguration,
		},
		{
			description: "should fail because auth request is missing session",
			areq: &oauthkit.AccessRequest{
				GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
				Request: oauthkit.Request{
					Client:  client,
					Form:    url.Values{"device_code": []string{"device_code"}},
					Session: session,
				},
			},
			setup: func(areq *oauthkit.AccessRequest) {
				authreq := &oauthkit.DeviceRequest{
					Request: oauthkit.Request{
						Client:       client,
						GrantedScope: oauthkit.Arguments{"openid", "email"},
					},
				}
				store.EXPECT().GetOpenIDConnectSession(gomock.Any(), gomock.Any(), areq).Return(authreq, nil)
			},
			expectErr: oauthkit.ErrServerError,
		},
		{
			description: "should fail because auth request session is missing subject claims",
			areq: &oauthkit.AccessRequest{
				GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
				Request: oauthkit.Request{
					Client:  client,
					Form:    url.Values{"device_code": []string{"device_code"}},
					Session: session,
				},
			},
			setup: func(areq *oauthkit.AccessRequest) {
				authreq := &oauthkit.DeviceRequest{
					Request: oauthkit.Request{
						Client:       client,
						GrantedScope: oauthkit.Arguments{"openid", "email"},
						Session:      NewDefaultSession(),
					},
				}
				store.EXPECT().GetOpenIDConnectSession(gomock.Any(), gomock.Any(), areq).Return(authreq, nil)
			},
			expectErr: oauthkit.ErrServerError,
		},
		{
			description: "should pass",
			areq: &oauthkit.AccessRequest{
				GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
				Request: oauthkit.Request{
					Client:  client,
					Form:    url.Values{"device_code": []string{"device_code"}},
					Session: session,
				},
			},
			setup: func(areq *oauthkit.AccessRequest) {
				authreq := &oauthkit.DeviceRequest{
					Request: oauthkit.Request{
						Client:       client,
						GrantedScope: oauthkit.Arguments{"openid", "email"},
						Session:      session,
					},
				}
				store.EXPECT().GetOpenIDConnectSession(gomock.Any(), gomock.Any(), areq).Return(authreq, nil)
				store.EXPECT().DeleteOpenIDConnectSession(gomock.Any(), gomock.Any()).Return(nil)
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
				internal.RequireEqualTime(t, time.Now().Add(time.Hour*24), *idTokenExp, time.Minute)
			},
		},
	}

	for i, testCase := range testCases {
		t.Run(fmt.Sprintf("case=%d/description=%s", i, testCase.description), func(t *testing.T) {
			if testCase.setup != nil {
				testCase.setup(testCase.areq)
			}

			aresp := oauthkit.NewAccessResponse()
			err := h.PopulateTokenEndpointResponse(context.Background(), testCase.areq, aresp)
			if testCase.expectErr != nil {
				require.EqualError(t, err, testCase.expectErr.Error(), "%+v", err)
			} else {
				require.NoError(t, err, "%+v", err)
			}

			if testCase.check != nil {
				testCase.check(t, aresp)
			}
		})
	}
}

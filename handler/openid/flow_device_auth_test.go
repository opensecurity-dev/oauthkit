// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/opensecurity-dev/oauthkit/internal"
	gomock "go.uber.org/mock/gomock"

	"github.com/stretchr/testify/require"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/handler/rfc8628"
	"github.com/opensecurity-dev/oauthkit/token/hmac"
	"github.com/opensecurity-dev/oauthkit/token/jwt"
)

func TestDeviceAuth_HandleDeviceEndpointRequest(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	store := internal.NewMockOpenIDConnectRequestStorage(ctrl)

	config := &oauthkit.Config{
		MinParameterEntropy:       oauthkit.MinParameterEntropy,
		DeviceAndUserCodeLifespan: time.Hour * 24,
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
		authreq     *oauthkit.DeviceRequest
		authresp    *oauthkit.DeviceResponse
		setup       func(authreq *oauthkit.DeviceRequest)
		expectErr   error
	}{
		{
			description: "should ignore because scope openid is not set",
			authreq: &oauthkit.DeviceRequest{
				Request: oauthkit.Request{
					RequestedScope: oauthkit.Arguments{"email"},
				},
			},
		},
		{
			description: "should ignore because client grant type is invalid",
			authreq: &oauthkit.DeviceRequest{
				Request: oauthkit.Request{
					RequestedScope: oauthkit.Arguments{"openid", "email"},
					Client: &oauthkit.DefaultClient{
						GrantTypes: []string{"authorization_code"},
					},
				},
			},
		},
		{
			description: "should pass",
			authreq: &oauthkit.DeviceRequest{
				Request: oauthkit.Request{
					RequestedScope: oauthkit.Arguments{"openid", "email"},
					Client:         client,
					Session:        session,
				},
			},
			authresp: &oauthkit.DeviceResponse{
				DeviceCode: "device_code",
			},
		},
	}

	for i, testCase := range testCases {
		t.Run(fmt.Sprintf("case=%d/description=%s", i, testCase.description), func(t *testing.T) {
			if testCase.setup != nil {
				testCase.setup(testCase.authreq)
			}

			err := h.HandleDeviceEndpointRequest(context.Background(), testCase.authreq, testCase.authresp)
			if testCase.expectErr != nil {
				require.EqualError(t, err, testCase.expectErr.Error(), "%+v", err)
			} else {
				require.NoError(t, err, "%+v", err)
			}
		})
	}
}

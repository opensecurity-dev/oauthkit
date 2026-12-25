// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rfc8628

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/pkg/errors"

	"github.com/opensecurity-dev/oauthkit/internal"
	gomock "go.uber.org/mock/gomock"

	"github.com/opensecurity-dev/oauthkit/handler/oauth2"
	"github.com/opensecurity-dev/oauthkit/token/hmac"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var hmacshaStrategy = oauth2.NewHMACSHAStrategy(
	&hmac.HMACStrategy{Config: &oauthkit.Config{GlobalSecret: []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar")}},
	&oauthkit.Config{
		AccessTokenLifespan:   time.Hour * 24,
		AuthorizeCodeLifespan: time.Hour * 24,
	},
)

var RFC8628HMACSHAStrategy = DefaultDeviceStrategy{
	Enigma: &hmac.HMACStrategy{Config: &oauthkit.Config{GlobalSecret: []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar")}},
	Config: &oauthkit.Config{
		DeviceAndUserCodeLifespan: time.Minute * 30,
	},
}

func TestDeviceUserCode_HandleTokenEndpointRequest(t *testing.T) {
	for k, strategy := range map[string]struct {
		oauth2.CoreStrategy
		RFC8628CodeStrategy
	}{
		"hmac": {hmacshaStrategy, &RFC8628HMACSHAStrategy},
	} {
		t.Run("strategy="+k, func(t *testing.T) {
			store := storage.NewMemoryStore()

			h := DeviceCodeTokenEndpointHandler{
				DeviceRateLimitStrategy: strategy,
				DeviceCodeStrategy:      strategy,
				UserCodeStrategy:        strategy,
				CoreStorage:             store,
				AccessTokenStrategy:     strategy.CoreStrategy,
				RefreshTokenStrategy:    strategy.CoreStrategy,
				Config: &oauthkit.Config{
					ScopeStrategy:             oauthkit.HierarchicScopeStrategy,
					AudienceMatchingStrategy:  oauthkit.DefaultAudienceMatchingStrategy,
					DeviceAndUserCodeLifespan: time.Minute,
				},
			}

			testCases := []struct {
				description string
				areq        *oauthkit.AccessRequest
				authreq     *oauthkit.DeviceRequest
				setup       func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest)
				check       func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest)
				expectErr   error
			}{
				{
					description: "should fail because not responsible for handling the request",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					expectErr: oauthkit.ErrUnknownRequest,
				},
				{
					description: "should fail because client is not granted the correct grant type",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ID:         "foo",
								GrantTypes: []string{""},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					expectErr: oauthkit.ErrUnauthorizedClient,
				},
				{
					description: "should fail because device code could not be retrieved",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ID:         "foo",
								GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, _ *oauthkit.DeviceRequest) {
						deviceCode, _, err := strategy.GenerateDeviceCode(context.TODO())
						require.NoError(t, err)
						areq.Form = url.Values{"device_code": {deviceCode}}
					},
					expectErr: oauthkit.ErrInvalidGrant,
				},
				{
					description: "should fail because user has not completed the browser flow",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								ID:         "foo",
								GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					authreq: &oauthkit.DeviceRequest{
						UserCodeState: oauthkit.UserCodeUnused,
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ID:         "foo",
								GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							RequestedScope: oauthkit.Arguments{"foo"},
							GrantedScope:   oauthkit.Arguments{"foo"},
							Session: &oauthkit.DefaultSession{
								ExpiresAt: map[oauthkit.TokenType]time.Time{
									oauthkit.DeviceCode: time.Now().Add(-time.Hour).UTC(),
								},
							},
							RequestedAt: time.Now().Add(-2 * time.Hour).UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest) {
						code, signature, err := strategy.GenerateDeviceCode(context.TODO())
						require.NoError(t, err)
						_, userCodeSignature, err := strategy.GenerateUserCode(context.TODO())
						require.NoError(t, err)
						areq.Form.Add("device_code", code)

						require.NoError(t, store.CreateDeviceAuthSession(context.TODO(), signature, userCodeSignature, authreq))
					},
					expectErr: oauthkit.ErrAuthorizationPending,
				},
				{
					description: "should fail because device code has expired",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								ID:         "foo",
								GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							GrantedScope: oauthkit.Arguments{"foo", "offline"},
							Session:      &oauthkit.DefaultSession{},
							RequestedAt:  time.Now().UTC(),
						},
					},
					authreq: &oauthkit.DeviceRequest{
						UserCodeState: oauthkit.UserCodeAccepted,
						Request: oauthkit.Request{
							Client:         &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}},
							RequestedScope: oauthkit.Arguments{"foo"},
							GrantedScope:   oauthkit.Arguments{"foo"},
							Session: &oauthkit.DefaultSession{
								ExpiresAt: map[oauthkit.TokenType]time.Time{
									oauthkit.DeviceCode: time.Now().Add(-time.Hour).UTC(),
								},
							},
							RequestedAt: time.Now().Add(-2 * time.Hour).UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest) {
						code, signature, err := strategy.GenerateDeviceCode(context.TODO())
						require.NoError(t, err)
						_, userCodeSignature, err := strategy.GenerateUserCode(context.TODO())
						require.NoError(t, err)
						areq.Form.Add("device_code", code)

						require.NoError(t, store.CreateDeviceAuthSession(context.TODO(), signature, userCodeSignature, authreq))
					},
					expectErr: oauthkit.ErrDeviceExpiredToken,
				},
				{
					description: "should fail because client mismatch",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ID:         "foo",
								GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					authreq: &oauthkit.DeviceRequest{
						UserCodeState: oauthkit.UserCodeAccepted,
						Request: oauthkit.Request{
							Client:         &oauthkit.DefaultClient{ID: "bar"},
							RequestedScope: oauthkit.Arguments{"foo"},
							GrantedScope:   oauthkit.Arguments{"foo"},
							Session: &oauthkit.DefaultSession{
								ExpiresAt: map[oauthkit.TokenType]time.Time{
									oauthkit.DeviceCode: time.Now().Add(time.Hour).UTC(),
								},
							},
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest) {
						token, signature, err := strategy.GenerateDeviceCode(context.TODO())
						require.NoError(t, err)
						_, userCodeSignature, err := strategy.GenerateUserCode(context.TODO())
						require.NoError(t, err)
						areq.Form = url.Values{"device_code": {token}}

						require.NoError(t, store.CreateDeviceAuthSession(context.TODO(), signature, userCodeSignature, authreq))
					},
					expectErr: oauthkit.ErrInvalidGrant,
				},
				{
					description: "should pass",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ID:         "foo",
								GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					authreq: &oauthkit.DeviceRequest{
						UserCodeState: oauthkit.UserCodeAccepted,
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ID:         "foo",
								GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							RequestedScope: oauthkit.Arguments{"foo"},
							GrantedScope:   oauthkit.Arguments{"foo"},
							Session:        &oauthkit.DefaultSession{},
							RequestedAt:    time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest) {
						token, signature, err := strategy.GenerateDeviceCode(context.TODO())
						require.NoError(t, err)
						_, userCodeSignature, err := strategy.GenerateUserCode(context.TODO())
						require.NoError(t, err)

						areq.Form = url.Values{"device_code": {token}}
						require.NoError(t, store.CreateDeviceAuthSession(context.TODO(), signature, userCodeSignature, authreq))
					},
				},
			}

			for i, testCase := range testCases {
				t.Run(fmt.Sprintf("case=%d/description=%s", i, testCase.description), func(t *testing.T) {
					if testCase.setup != nil {
						testCase.setup(t, testCase.areq, testCase.authreq)
					}

					t.Logf("Processing %+v", testCase.areq.Client)

					err := h.HandleTokenEndpointRequest(context.Background(), testCase.areq)
					if testCase.expectErr != nil {
						require.EqualError(t, err, testCase.expectErr.Error(), "%+v", err)
					} else {
						require.NoError(t, err, "%+v", err)
						if testCase.check != nil {
							testCase.check(t, testCase.areq, testCase.authreq)
						}
					}
				})
			}
		})
	}
}

func TestDeviceUserCode_HandleTokenEndpointRequest_RateLimiting(t *testing.T) {
	for k, strategy := range map[string]struct {
		oauth2.CoreStrategy
		RFC8628CodeStrategy
	}{
		"hmac": {hmacshaStrategy, &RFC8628HMACSHAStrategy},
	} {
		t.Run("strategy="+k, func(t *testing.T) {
			store := storage.NewMemoryStore()

			h := DeviceCodeTokenEndpointHandler{
				DeviceRateLimitStrategy: strategy,
				DeviceCodeStrategy:      strategy,
				UserCodeStrategy:        strategy,
				CoreStorage:             store,
				AccessTokenStrategy:     strategy.CoreStrategy,
				RefreshTokenStrategy:    strategy.CoreStrategy,
				Config: &oauthkit.Config{
					ScopeStrategy:             oauthkit.HierarchicScopeStrategy,
					AudienceMatchingStrategy:  oauthkit.DefaultAudienceMatchingStrategy,
					DeviceAndUserCodeLifespan: time.Minute,
				},
			}
			areq := &oauthkit.AccessRequest{
				GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
				Request: oauthkit.Request{
					Form: url.Values{},
					Client: &oauthkit.DefaultClient{
						ID:         "foo",
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
					},
					Session:     &oauthkit.DefaultSession{},
					RequestedAt: time.Now().UTC(),
				},
			}
			authreq := &oauthkit.DeviceRequest{
				UserCodeState: oauthkit.UserCodeAccepted,
				Request: oauthkit.Request{
					Client:         &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}},
					RequestedScope: oauthkit.Arguments{"foo"},
					GrantedScope:   oauthkit.Arguments{"foo"},
					Session:        &oauthkit.DefaultSession{},
					RequestedAt:    time.Now().UTC(),
				},
			}

			token, signature, err := strategy.GenerateDeviceCode(context.TODO())
			require.NoError(t, err)
			_, userCodeSignature, err := strategy.GenerateUserCode(context.TODO())
			require.NoError(t, err)

			areq.Form = url.Values{"device_code": {token}}
			require.NoError(t, store.CreateDeviceAuthSession(context.TODO(), signature, userCodeSignature, authreq))
			err = h.HandleTokenEndpointRequest(context.Background(), areq)
			require.NoError(t, err, "%+v", err)
			err = h.HandleTokenEndpointRequest(context.Background(), areq)
			require.Error(t, oauthkit.ErrSlowDown, err)
			time.Sleep(10 * time.Second)
			err = h.HandleTokenEndpointRequest(context.Background(), areq)
			require.NoError(t, err, "%+v", err)
		})
	}
}

func TestDeviceUserCode_PopulateTokenEndpointResponse(t *testing.T) {
	for k, strategy := range map[string]struct {
		oauth2.CoreStrategy
		RFC8628CodeStrategy
	}{
		"hmac": {hmacshaStrategy, &RFC8628HMACSHAStrategy},
	} {
		t.Run("strategy="+k, func(t *testing.T) {
			store := storage.NewMemoryStore()

			testCases := []struct {
				description string
				areq        *oauthkit.AccessRequest
				authreq     *oauthkit.DeviceRequest
				setup       func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest, config *oauthkit.Config)
				check       func(t *testing.T, aresp *oauthkit.AccessResponse)
				expectErr   error
			}{
				{
					description: "should fail because not responsible for handling the request",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					expectErr: oauthkit.ErrUnknownRequest,
				},
				{
					description: "should fail because device code cannot be retrieved",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, _ *oauthkit.DeviceRequest, _ *oauthkit.Config) {
						code, _, err := strategy.GenerateDeviceCode(context.TODO())
						require.NoError(t, err)
						areq.Form.Set("device_code", code)
					},
					expectErr: oauthkit.ErrServerError,
				},
				{
					description: "should pass with offline scope and refresh token grant type",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code", "refresh_token"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					authreq: &oauthkit.DeviceRequest{
						UserCodeState: oauthkit.UserCodeAccepted,
						Request: oauthkit.Request{
							Client:         &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}},
							RequestedScope: oauthkit.Arguments{"foo", "bar", "offline"},
							GrantedScope:   oauthkit.Arguments{"foo", "offline"},
							Session:        &oauthkit.DefaultSession{},
							RequestedAt:    time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest, _ *oauthkit.Config) {
						code, signature, err := strategy.GenerateDeviceCode(context.TODO())
						require.NoError(t, err)
						_, userCodeSignature, err := strategy.GenerateUserCode(context.TODO())
						require.NoError(t, err)
						areq.Form.Add("device_code", code)

						require.NoError(t, store.CreateDeviceAuthSession(context.TODO(), signature, userCodeSignature, authreq))
					},
					check: func(t *testing.T, aresp *oauthkit.AccessResponse) {
						assert.NotEmpty(t, aresp.AccessToken)
						assert.Equal(t, "bearer", aresp.TokenType)
						assert.NotEmpty(t, aresp.GetExtra("refresh_token"))
						assert.NotEmpty(t, aresp.GetExtra("expires_in"))
						assert.Equal(t, "foo offline", aresp.GetExtra("scope"))
					},
				},
				{
					description: "should pass with refresh token grant type",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code", "refresh_token"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					authreq: &oauthkit.DeviceRequest{
						UserCodeState: oauthkit.UserCodeAccepted,
						Request: oauthkit.Request{
							Client:         &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}},
							RequestedScope: oauthkit.Arguments{"foo", "bar"},
							GrantedScope:   oauthkit.Arguments{"foo"},
							Session:        &oauthkit.DefaultSession{},
							RequestedAt:    time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest, config *oauthkit.Config) {
						config.RefreshTokenScopes = []string{}
						code, signature, err := strategy.GenerateDeviceCode(context.TODO())
						require.NoError(t, err)
						_, userCodeSignature, err := strategy.GenerateUserCode(context.TODO())
						require.NoError(t, err)
						areq.Form.Add("device_code", code)

						require.NoError(t, store.CreateDeviceAuthSession(context.TODO(), signature, userCodeSignature, authreq))
					},
					check: func(t *testing.T, aresp *oauthkit.AccessResponse) {
						assert.NotEmpty(t, aresp.AccessToken)
						assert.Equal(t, "bearer", aresp.TokenType)
						assert.NotEmpty(t, aresp.GetExtra("refresh_token"))
						assert.NotEmpty(t, aresp.GetExtra("expires_in"))
						assert.Equal(t, "foo", aresp.GetExtra("scope"))
					},
				},
				{
					description: "pass and response should not have refresh token",
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					authreq: &oauthkit.DeviceRequest{
						UserCodeState: oauthkit.UserCodeAccepted,
						Request: oauthkit.Request{
							Client:         &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}},
							RequestedScope: oauthkit.Arguments{"foo", "bar"},
							GrantedScope:   oauthkit.Arguments{"foo"},
							Session:        &oauthkit.DefaultSession{},
							RequestedAt:    time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.DeviceRequest, config *oauthkit.Config) {
						code, signature, err := strategy.GenerateDeviceCode(context.TODO())
						require.NoError(t, err)
						_, userCodeSignature, err := strategy.GenerateUserCode(context.TODO())
						require.NoError(t, err)
						areq.Form.Add("device_code", code)

						require.NoError(t, store.CreateDeviceAuthSession(context.TODO(), signature, userCodeSignature, authreq))
					},
					check: func(t *testing.T, aresp *oauthkit.AccessResponse) {
						assert.NotEmpty(t, aresp.AccessToken)
						assert.Equal(t, "bearer", aresp.TokenType)
						assert.Empty(t, aresp.GetExtra("refresh_token"))
						assert.NotEmpty(t, aresp.GetExtra("expires_in"))
						assert.Equal(t, "foo", aresp.GetExtra("scope"))
					},
				},
			}

			for _, testCase := range testCases {
				t.Run("case="+testCase.description, func(t *testing.T) {
					config := &oauthkit.Config{
						ScopeStrategy:            oauthkit.HierarchicScopeStrategy,
						AudienceMatchingStrategy: oauthkit.DefaultAudienceMatchingStrategy,
						AccessTokenLifespan:      time.Minute,
						RefreshTokenScopes:       []string{"offline"},
					}
					h := DeviceCodeTokenEndpointHandler{
						DeviceRateLimitStrategy: strategy,
						DeviceCodeStrategy:      strategy,
						UserCodeStrategy:        strategy,
						AccessTokenStrategy:     strategy.CoreStrategy,
						RefreshTokenStrategy:    strategy.CoreStrategy,
						Config:                  config,
						CoreStorage:             store,
						TokenRevocationStorage:  store,
					}

					if testCase.setup != nil {
						testCase.setup(t, testCase.areq, testCase.authreq, config)
					}

					aresp := oauthkit.NewAccessResponse()
					err := h.PopulateTokenEndpointResponse(context.TODO(), testCase.areq, aresp)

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
		})
	}
}

func TestDeviceUserCodeTransactional_HandleTokenEndpointRequest(t *testing.T) {
	var mockTransactional *internal.MockTransactional
	var mockCoreStore *internal.MockRFC8628CoreStorage
	var mockDeviceRateLimitStrategy *internal.MockDeviceRateLimitStrategy
	strategy := hmacshaStrategy
	deviceStrategy := RFC8628HMACSHAStrategy

	authreq := &oauthkit.DeviceRequest{
		UserCodeState: oauthkit.UserCodeAccepted,
		Request: oauthkit.Request{
			Client:         &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}},
			RequestedScope: oauthkit.Arguments{"foo", "offline"},
			GrantedScope:   oauthkit.Arguments{"foo", "offline"},
			Session:        &oauthkit.DefaultSession{},
			RequestedAt:    time.Now().UTC(),
		},
	}

	areq := &oauthkit.AccessRequest{
		GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code"},
		Request: oauthkit.Request{
			Client: &oauthkit.DefaultClient{
				GrantTypes: oauthkit.Arguments{"urn:ietf:params:oauth:grant-type:device_code", "refresh_token"},
			},
			Session:     &oauthkit.DefaultSession{},
			RequestedAt: time.Now().UTC(),
		},
	}
	aresp := oauthkit.NewAccessResponse()
	propagatedContext := context.Background()

	code, _, err := deviceStrategy.GenerateDeviceCode(context.Background())
	require.NoError(t, err)
	areq.Form = url.Values{"device_code": {code}}

	// some storage implementation that has support for transactions, notice the embedded type `storage.Transactional`

	type deviceTransactionalStore struct {
		storage.Transactional
		RFC8628CoreStorage
	}

	testCases := []struct {
		description string
		setup       func()
		expectError error
	}{
		{
			description: "transaction should be committed successfully if no errors occur",
			setup: func() {
				mockCoreStore.
					EXPECT().
					GetDeviceCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(authreq, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateDeviceCodeSession(gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockCoreStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockCoreStore.
					EXPECT().
					CreateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockTransactional.
					EXPECT().
					Commit(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			description: "transaction should be rolled back if `InvalidateDeviceCodeSession` returns an error",
			setup: func() {
				mockCoreStore.
					EXPECT().
					GetDeviceCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(authreq, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateDeviceCodeSession(gomock.Any(), gomock.Any()).
					Return(errors.New("Whoops, a nasty database error occurred!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
			expectError: oauthkit.ErrServerError,
		},
		{
			description: "transaction should be rolled back if `CreateAccessTokenSession` returns an error",
			setup: func() {
				mockCoreStore.
					EXPECT().
					GetDeviceCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(authreq, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateDeviceCodeSession(gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockCoreStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(errors.New("Whoops, a nasty database error occurred!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
			expectError: oauthkit.ErrServerError,
		},
		{
			description: "should result in a server error if transaction cannot be created",
			setup: func() {
				mockCoreStore.
					EXPECT().
					GetDeviceCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(authreq, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(nil, errors.New("Whoops, unable to create transaction!"))
			},
			expectError: oauthkit.ErrServerError,
		},
		{
			description: "should result in a server error if transaction cannot be rolled back",
			setup: func() {
				mockCoreStore.
					EXPECT().
					GetDeviceCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(authreq, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateDeviceCodeSession(gomock.Any(), gomock.Any()).
					Return(errors.New("Whoops, a nasty database error occurred!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(errors.New("Whoops, unable to rollback transaction!")).
					Times(1)
			},
			expectError: oauthkit.ErrServerError,
		},
		{
			description: "should result in a server error if transaction cannot be committed",
			setup: func() {
				mockCoreStore.
					EXPECT().
					GetDeviceCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(authreq, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateDeviceCodeSession(gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockCoreStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockCoreStore.
					EXPECT().
					CreateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockTransactional.
					EXPECT().
					Commit(propagatedContext).
					Return(errors.New("Whoops, unable to commit transaction!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
			expectError: oauthkit.ErrServerError,
		},
	}

	for _, testCase := range testCases {
		t.Run(fmt.Sprintf("scenario=%s", testCase.description), func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockTransactional = internal.NewMockTransactional(ctrl)
			mockCoreStore = internal.NewMockRFC8628CoreStorage(ctrl)
			mockDeviceRateLimitStrategy = internal.NewMockDeviceRateLimitStrategy(ctrl)
			testCase.setup()

			h := DeviceCodeTokenEndpointHandler{
				DeviceCodeStrategy:      &deviceStrategy,
				UserCodeStrategy:        &deviceStrategy,
				DeviceRateLimitStrategy: mockDeviceRateLimitStrategy,
				CoreStorage: deviceTransactionalStore{
					mockTransactional,
					mockCoreStore,
				},
				AccessTokenStrategy:  strategy,
				RefreshTokenStrategy: strategy,
				Config: &oauthkit.Config{
					ScopeStrategy:             oauthkit.HierarchicScopeStrategy,
					AudienceMatchingStrategy:  oauthkit.DefaultAudienceMatchingStrategy,
					DeviceAndUserCodeLifespan: time.Minute,
				},
			}

			if err = h.PopulateTokenEndpointResponse(propagatedContext, areq, aresp); testCase.expectError != nil {
				assert.EqualError(t, err, testCase.expectError.Error())
			}
		})
	}
}

// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"net/url"
	"testing" //"time"

	"time"

	gomock "go.uber.org/mock/gomock"

	"github.com/opensecurity-dev/oauthkit/internal"

	"github.com/opensecurity-dev/oauthkit" //"github.com/opensecurity-dev/oauthkit/internal"
	"github.com/opensecurity-dev/oauthkit/storage"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorizeCode_PopulateTokenEndpointResponse(t *testing.T) {
	for k, strategy := range map[string]CoreStrategy{
		"hmac": hmacshaStrategy,
	} {
		t.Run("strategy="+k, func(t *testing.T) {
			store := storage.NewMemoryStore()

			var h AuthorizeExplicitGrantHandler
			for _, c := range []struct {
				areq        *oauthkit.AccessRequest
				description string
				setup       func(t *testing.T, areq *oauthkit.AccessRequest, config *oauthkit.Config)
				check       func(t *testing.T, aresp *oauthkit.AccessResponse)
				expectErr   error
			}{
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"123"},
					},
					description: "should fail because not responsible",
					expectErr:   oauthkit.ErrUnknownRequest,
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"authorization_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					description: "should fail because authcode not found",
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, config *oauthkit.Config) {
						code, _, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)
						areq.Form.Set("code", code)
					},
					expectErr: oauthkit.ErrServerError,
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Form: url.Values{"code": []string{"foo.bar"}},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"authorization_code"},
							},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					description: "should fail because validation failed",
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, config *oauthkit.Config) {
						require.NoError(t, store.CreateAuthorizeCodeSession(context.Background(), "bar", areq))
					},
					expectErr: oauthkit.ErrInvalidRequest,
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"authorization_code", "refresh_token"},
							},
							GrantedScope: oauthkit.Arguments{"foo", "offline"},
							Session:      &oauthkit.DefaultSession{},
							RequestedAt:  time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, config *oauthkit.Config) {
						code, sig, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)
						areq.Form.Add("code", code)

						require.NoError(t, store.CreateAuthorizeCodeSession(context.Background(), sig, areq))
					},
					description: "should pass with offline scope and refresh token",
					check: func(t *testing.T, aresp *oauthkit.AccessResponse) {
						assert.NotEmpty(t, aresp.AccessToken)
						assert.Equal(t, "bearer", aresp.TokenType)
						assert.NotEmpty(t, aresp.GetExtra("refresh_token"))
						assert.NotEmpty(t, aresp.GetExtra("expires_in"))
						assert.Equal(t, "foo offline", aresp.GetExtra("scope"))
					},
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"authorization_code", "refresh_token"},
							},
							GrantedScope: oauthkit.Arguments{"foo"},
							Session:      &oauthkit.DefaultSession{},
							RequestedAt:  time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, config *oauthkit.Config) {
						config.RefreshTokenScopes = []string{}
						code, sig, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)
						areq.Form.Add("code", code)

						require.NoError(t, store.CreateAuthorizeCodeSession(context.Background(), sig, areq))
					},
					description: "should pass with refresh token always provided",
					check: func(t *testing.T, aresp *oauthkit.AccessResponse) {
						assert.NotEmpty(t, aresp.AccessToken)
						assert.Equal(t, "bearer", aresp.TokenType)
						assert.NotEmpty(t, aresp.GetExtra("refresh_token"))
						assert.NotEmpty(t, aresp.GetExtra("expires_in"))
						assert.Equal(t, "foo", aresp.GetExtra("scope"))
					},
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"authorization_code"},
							},
							GrantedScope: oauthkit.Arguments{},
							Session:      &oauthkit.DefaultSession{},
							RequestedAt:  time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, config *oauthkit.Config) {
						config.RefreshTokenScopes = []string{}
						code, sig, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)
						areq.Form.Add("code", code)

						require.NoError(t, store.CreateAuthorizeCodeSession(context.Background(), sig, areq))
					},
					description: "should pass with no refresh token",
					check: func(t *testing.T, aresp *oauthkit.AccessResponse) {
						assert.NotEmpty(t, aresp.AccessToken)
						assert.Equal(t, "bearer", aresp.TokenType)
						assert.Empty(t, aresp.GetExtra("refresh_token"))
						assert.NotEmpty(t, aresp.GetExtra("expires_in"))
						assert.Empty(t, aresp.GetExtra("scope"))
					},
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"authorization_code"},
							},
							GrantedScope: oauthkit.Arguments{"foo"},
							Session:      &oauthkit.DefaultSession{},
							RequestedAt:  time.Now().UTC(),
						},
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, config *oauthkit.Config) {
						code, sig, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)
						areq.Form.Add("code", code)

						require.NoError(t, store.CreateAuthorizeCodeSession(context.Background(), sig, areq))
					},
					description: "should not have refresh token",
					check: func(t *testing.T, aresp *oauthkit.AccessResponse) {
						assert.NotEmpty(t, aresp.AccessToken)
						assert.Equal(t, "bearer", aresp.TokenType)
						assert.Empty(t, aresp.GetExtra("refresh_token"))
						assert.NotEmpty(t, aresp.GetExtra("expires_in"))
						assert.Equal(t, "foo", aresp.GetExtra("scope"))
					},
				},
			} {
				t.Run("case="+c.description, func(t *testing.T) {
					config := &oauthkit.Config{
						ScopeStrategy:            oauthkit.HierarchicScopeStrategy,
						AudienceMatchingStrategy: oauthkit.DefaultAudienceMatchingStrategy,
						AccessTokenLifespan:      time.Minute,
						RefreshTokenScopes:       []string{"offline"},
					}
					h = AuthorizeExplicitGrantHandler{
						CoreStorage:           store,
						AuthorizeCodeStrategy: strategy,
						AccessTokenStrategy:   strategy,
						RefreshTokenStrategy:  strategy,
						Config:                config,
					}

					if c.setup != nil {
						c.setup(t, c.areq, config)
					}

					aresp := oauthkit.NewAccessResponse()
					err := h.PopulateTokenEndpointResponse(context.Background(), c.areq, aresp)

					if c.expectErr != nil {
						require.EqualError(t, err, c.expectErr.Error(), "%+v", err)
					} else {
						require.NoError(t, err, "%+v", err)
					}

					if c.check != nil {
						c.check(t, aresp)
					}
				})
			}
		})
	}
}

func TestAuthorizeCode_HandleTokenEndpointRequest(t *testing.T) {
	for k, strategy := range map[string]CoreStrategy{
		"hmac": hmacshaStrategy,
	} {
		t.Run("strategy="+k, func(t *testing.T) {
			store := storage.NewMemoryStore()

			h := AuthorizeExplicitGrantHandler{
				CoreStorage:            store,
				AuthorizeCodeStrategy:  hmacshaStrategy,
				TokenRevocationStorage: store,
				Config: &oauthkit.Config{
					ScopeStrategy:            oauthkit.HierarchicScopeStrategy,
					AudienceMatchingStrategy: oauthkit.DefaultAudienceMatchingStrategy,
					AuthorizeCodeLifespan:    time.Minute,
				},
			}
			for i, c := range []struct {
				areq        *oauthkit.AccessRequest
				authreq     *oauthkit.AuthorizeRequest
				description string
				setup       func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.AuthorizeRequest)
				check       func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.AuthorizeRequest)
				expectErr   error
			}{
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"12345678"},
					},
					description: "should fail because not responsible",
					expectErr:   oauthkit.ErrUnknownRequest,
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Client:      &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{""}},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					description: "should fail because client is not granted this grant type",
					expectErr:   oauthkit.ErrUnauthorizedClient,
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Client:      &oauthkit.DefaultClient{GrantTypes: []string{"authorization_code"}},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					description: "should fail because authcode could not be retrieved (1)",
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.AuthorizeRequest) {
						token, _, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)
						areq.Form = url.Values{"code": {token}}
					},
					expectErr: oauthkit.ErrInvalidGrant,
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Form:        url.Values{"code": {"foo.bar"}},
							Client:      &oauthkit.DefaultClient{GrantTypes: []string{"authorization_code"}},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					description: "should fail because authcode validation failed",
					expectErr:   oauthkit.ErrInvalidGrant,
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Client:      &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"authorization_code"}},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					authreq: &oauthkit.AuthorizeRequest{
						Request: oauthkit.Request{
							Client:         &oauthkit.DefaultClient{ID: "bar"},
							RequestedScope: oauthkit.Arguments{"a", "b"},
						},
					},
					description: "should fail because client mismatch",
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.AuthorizeRequest) {
						token, signature, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)
						areq.Form = url.Values{"code": {token}}

						require.NoError(t, store.CreateAuthorizeCodeSession(context.Background(), signature, authreq))
					},
					expectErr: oauthkit.ErrInvalidGrant,
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Client:      &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"authorization_code"}},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					authreq: &oauthkit.AuthorizeRequest{
						Request: oauthkit.Request{
							Client:  &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"authorization_code"}},
							Form:    url.Values{"redirect_uri": []string{"request-redir"}},
							Session: &oauthkit.DefaultSession{},
						},
					},
					description: "should fail because redirect uri was set during /authorize call, but not in /token call",
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.AuthorizeRequest) {
						token, signature, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)
						areq.Form = url.Values{"code": {token}}

						require.NoError(t, store.CreateAuthorizeCodeSession(context.Background(), signature, authreq))
					},
					expectErr: oauthkit.ErrInvalidGrant,
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Client:      &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"authorization_code"}},
							Form:        url.Values{"redirect_uri": []string{"request-redir"}},
							Session:     &oauthkit.DefaultSession{},
							RequestedAt: time.Now().UTC(),
						},
					},
					authreq: &oauthkit.AuthorizeRequest{
						Request: oauthkit.Request{
							Client:         &oauthkit.DefaultClient{ID: "foo", GrantTypes: []string{"authorization_code"}},
							Session:        &oauthkit.DefaultSession{},
							RequestedScope: oauthkit.Arguments{"a", "b"},
							RequestedAt:    time.Now().UTC(),
						},
					},
					description: "should pass",
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.AuthorizeRequest) {
						token, signature, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)

						areq.Form = url.Values{"code": {token}}
						require.NoError(t, store.CreateAuthorizeCodeSession(context.Background(), signature, authreq))
					},
				},
				{
					areq: &oauthkit.AccessRequest{
						GrantTypes: oauthkit.Arguments{"authorization_code"},
						Request: oauthkit.Request{
							Form: url.Values{},
							Client: &oauthkit.DefaultClient{
								GrantTypes: oauthkit.Arguments{"authorization_code"},
							},
							GrantedScope: oauthkit.Arguments{"foo", "offline"},
							Session:      &oauthkit.DefaultSession{},
							RequestedAt:  time.Now().UTC(),
						},
					},
					check: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.AuthorizeRequest) {
						assert.Equal(t, time.Now().Add(time.Minute).UTC().Round(time.Second), areq.GetSession().GetExpiresAt(oauthkit.AccessToken))
						assert.Equal(t, time.Now().Add(time.Minute).UTC().Round(time.Second), areq.GetSession().GetExpiresAt(oauthkit.RefreshToken))
					},
					setup: func(t *testing.T, areq *oauthkit.AccessRequest, authreq *oauthkit.AuthorizeRequest) {
						code, sig, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
						require.NoError(t, err)
						areq.Form.Add("code", code)

						require.NoError(t, store.CreateAuthorizeCodeSession(context.Background(), sig, areq))
						require.NoError(t, store.InvalidateAuthorizeCodeSession(context.Background(), sig))
					},
					description: "should fail because code has been used already",
					expectErr:   oauthkit.ErrInvalidGrant,
				},
			} {
				t.Run(fmt.Sprintf("case=%d/description=%s", i, c.description), func(t *testing.T) {
					if c.setup != nil {
						c.setup(t, c.areq, c.authreq)
					}

					t.Logf("Processing %+v", c.areq.Client)

					err := h.HandleTokenEndpointRequest(context.Background(), c.areq)
					if c.expectErr != nil {
						require.EqualError(t, err, c.expectErr.Error(), "%+v", err)
					} else {
						require.NoError(t, err, "%+v", err)
						if c.check != nil {
							c.check(t, c.areq, c.authreq)
						}
					}
				})
			}
		})
	}
}

func TestAuthorizeCodeTransactional_HandleTokenEndpointRequest(t *testing.T) {
	var mockTransactional *internal.MockTransactional
	var mockCoreStore *internal.MockCoreStorage
	strategy := hmacshaStrategy
	request := &oauthkit.AccessRequest{
		GrantTypes: oauthkit.Arguments{"authorization_code"},
		Request: oauthkit.Request{
			Client: &oauthkit.DefaultClient{
				GrantTypes: oauthkit.Arguments{"authorization_code", "refresh_token"},
			},
			GrantedScope: oauthkit.Arguments{"offline"},
			Session:      &oauthkit.DefaultSession{},
			RequestedAt:  time.Now().UTC(),
		},
	}
	token, _, err := strategy.GenerateAuthorizeCode(context.Background(), nil)
	require.NoError(t, err)
	request.Form = url.Values{"code": {token}}
	response := oauthkit.NewAccessResponse()
	propagatedContext := context.Background()

	// some storage implementation that has support for transactions, notice the embedded type `storage.Transactional`
	type transactionalStore struct {
		storage.Transactional
		CoreStorage
	}

	for _, testCase := range []struct {
		description string
		setup       func()
		expectError error
	}{
		{
			description: "transaction should be committed successfully if no errors occur",
			setup: func() {
				mockCoreStore.
					EXPECT().
					GetAuthorizeCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(request, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateAuthorizeCodeSession(gomock.Any(), gomock.Any()).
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
			description: "transaction should be rolled back if `InvalidateAuthorizeCodeSession` returns an error",
			setup: func() {
				mockCoreStore.
					EXPECT().
					GetAuthorizeCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(request, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateAuthorizeCodeSession(gomock.Any(), gomock.Any()).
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
					GetAuthorizeCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(request, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateAuthorizeCodeSession(gomock.Any(), gomock.Any()).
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
					GetAuthorizeCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(request, nil).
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
					GetAuthorizeCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(request, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateAuthorizeCodeSession(gomock.Any(), gomock.Any()).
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
					GetAuthorizeCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(request, nil).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil)
				mockCoreStore.
					EXPECT().
					InvalidateAuthorizeCodeSession(gomock.Any(), gomock.Any()).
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
	} {
		t.Run(fmt.Sprintf("scenario=%s", testCase.description), func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockTransactional = internal.NewMockTransactional(ctrl)
			mockCoreStore = internal.NewMockCoreStorage(ctrl)
			testCase.setup()

			handler := AuthorizeExplicitGrantHandler{
				CoreStorage: transactionalStore{
					mockTransactional,
					mockCoreStore,
				},
				AccessTokenStrategy:   strategy,
				RefreshTokenStrategy:  strategy,
				AuthorizeCodeStrategy: strategy,
				Config: &oauthkit.Config{
					ScopeStrategy:            oauthkit.HierarchicScopeStrategy,
					AudienceMatchingStrategy: oauthkit.DefaultAudienceMatchingStrategy,
					AuthorizeCodeLifespan:    time.Minute,
				},
			}

			if err := handler.PopulateTokenEndpointResponse(propagatedContext, request, response); testCase.expectError != nil {
				assert.EqualError(t, err, testCase.expectError.Error())
			}
		})
	}
}

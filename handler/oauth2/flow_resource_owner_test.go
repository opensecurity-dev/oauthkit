// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomock "go.uber.org/mock/gomock"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/internal"
)

func TestResourceOwnerFlow_HandleTokenEndpointRequest(t *testing.T) {
	ctrl := gomock.NewController(t)
	store := internal.NewMockResourceOwnerPasswordCredentialsGrantStorage(ctrl)
	defer ctrl.Finish()

	areq := oauthkit.NewAccessRequest(new(oauthkit.DefaultSession))
	areq.Form = url.Values{}
	for k, c := range []struct {
		description string
		setup       func(config *oauthkit.Config)
		expectErr   error
		check       func(areq *oauthkit.AccessRequest)
	}{
		{
			description: "should fail because not responsible",
			expectErr:   oauthkit.ErrUnknownRequest,
			setup: func(config *oauthkit.Config) {
				areq.GrantTypes = oauthkit.Arguments{"123"}
			},
		},
		{
			description: "should fail because scope missing",
			setup: func(config *oauthkit.Config) {
				areq.GrantTypes = oauthkit.Arguments{"password"}
				areq.Client = &oauthkit.DefaultClient{GrantTypes: oauthkit.Arguments{"password"}, Scopes: []string{}}
				areq.RequestedScope = []string{"foo-scope"}
			},
			expectErr: oauthkit.ErrInvalidScope,
		},
		{
			description: "should fail because audience missing",
			setup: func(config *oauthkit.Config) {
				areq.RequestedAudience = oauthkit.Arguments{"https://www.ory.sh/api"}
				areq.Client = &oauthkit.DefaultClient{GrantTypes: oauthkit.Arguments{"password"}, Scopes: []string{"foo-scope"}}
			},
			expectErr: oauthkit.ErrInvalidRequest,
		},
		{
			description: "should fail because invalid grant_type specified",
			setup: func(config *oauthkit.Config) {
				areq.GrantTypes = oauthkit.Arguments{"password"}
				areq.Client = &oauthkit.DefaultClient{GrantTypes: oauthkit.Arguments{"authorization_code"}, Scopes: []string{"foo-scope"}}
			},
			expectErr: oauthkit.ErrUnauthorizedClient,
		},
		{
			description: "should fail because invalid credentials",
			setup: func(config *oauthkit.Config) {
				areq.Form.Set("username", "peter")
				areq.Form.Set("password", "pan")
				areq.Client = &oauthkit.DefaultClient{GrantTypes: oauthkit.Arguments{"password"}, Scopes: []string{"foo-scope"}, Audience: []string{"https://www.ory.sh/api"}}

				store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("", oauthkit.ErrNotFound)
			},
			expectErr: oauthkit.ErrInvalidGrant,
		},
		{
			description: "should fail because error on lookup",
			setup: func(config *oauthkit.Config) {
				store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("", errors.New(""))
			},
			expectErr: oauthkit.ErrServerError,
		},
		{
			description: "should pass",
			setup: func(config *oauthkit.Config) {
				store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("", nil)
			},
			check: func(areq *oauthkit.AccessRequest) {
				//assert.NotEmpty(t, areq.GetSession().GetExpiresAt(oauthkit.AccessToken))
				assert.Equal(t, time.Now().Add(time.Hour).UTC().Round(time.Second), areq.GetSession().GetExpiresAt(oauthkit.AccessToken))
				assert.Equal(t, time.Now().Add(time.Hour).UTC().Round(time.Second), areq.GetSession().GetExpiresAt(oauthkit.RefreshToken))
			},
		},
	} {
		t.Run(fmt.Sprintf("case=%d/description=%s", k, c.description), func(t *testing.T) {
			config := &oauthkit.Config{
				AccessTokenLifespan:      time.Hour,
				RefreshTokenLifespan:     time.Hour,
				ScopeStrategy:            oauthkit.HierarchicScopeStrategy,
				AudienceMatchingStrategy: oauthkit.DefaultAudienceMatchingStrategy,
			}
			h := ResourceOwnerPasswordCredentialsGrantHandler{
				ResourceOwnerPasswordCredentialsGrantStorage: store,
				HandleHelper: &HandleHelper{
					AccessTokenStorage: store,
					Config:             config,
				},
				Config: config,
			}
			c.setup(config)
			err := h.HandleTokenEndpointRequest(context.Background(), areq)

			if c.expectErr != nil {
				require.EqualError(t, err, c.expectErr.Error())
			} else {
				require.NoError(t, err)
				if c.check != nil {
					c.check(areq)
				}
			}
		})
	}
}

func TestResourceOwnerFlow_PopulateTokenEndpointResponse(t *testing.T) {
	ctrl := gomock.NewController(t)
	store := internal.NewMockResourceOwnerPasswordCredentialsGrantStorage(ctrl)
	chgen := internal.NewMockAccessTokenStrategy(ctrl)
	rtstr := internal.NewMockRefreshTokenStrategy(ctrl)
	mockAT := "accesstoken.foo.bar"
	mockRT := "refreshtoken.bar.foo"
	defer ctrl.Finish()

	var areq *oauthkit.AccessRequest
	var aresp *oauthkit.AccessResponse
	config := &oauthkit.Config{}
	var h ResourceOwnerPasswordCredentialsGrantHandler
	h.Config = config

	for k, c := range []struct {
		description string
		setup       func(*oauthkit.Config)
		expectErr   error
		expect      func()
	}{
		{
			description: "should fail because not responsible",
			expectErr:   oauthkit.ErrUnknownRequest,
			setup: func(config *oauthkit.Config) {
				areq.GrantTypes = oauthkit.Arguments{""}
			},
		},
		{
			description: "should pass",
			setup: func(config *oauthkit.Config) {
				areq.GrantTypes = oauthkit.Arguments{"password"}
				chgen.EXPECT().GenerateAccessToken(gomock.Any(), areq).Return(mockAT, "bar", nil)
				store.EXPECT().CreateAccessTokenSession(gomock.Any(), "bar", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
			},
			expect: func() {
				assert.Nil(t, aresp.GetExtra("refresh_token"), "unexpected refresh token")
			},
		},
		{
			description: "should pass - offline scope",
			setup: func(config *oauthkit.Config) {
				areq.GrantTypes = oauthkit.Arguments{"password"}
				areq.GrantScope("offline")
				rtstr.EXPECT().GenerateRefreshToken(gomock.Any(), areq).Return(mockRT, "bar", nil)
				store.EXPECT().CreateRefreshTokenSession(gomock.Any(), "bar", "bar", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
				chgen.EXPECT().GenerateAccessToken(gomock.Any(), areq).Return(mockAT, "bar", nil)
				store.EXPECT().CreateAccessTokenSession(gomock.Any(), "bar", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
			},
			expect: func() {
				assert.NotNil(t, aresp.GetExtra("refresh_token"), "expected refresh token")
			},
		},
		{
			description: "should pass - refresh token without offline scope",
			setup: func(config *oauthkit.Config) {
				config.RefreshTokenScopes = []string{}
				areq.GrantTypes = oauthkit.Arguments{"password"}
				chgen.EXPECT().GenerateAccessToken(gomock.Any(), areq).Return(mockAT, "bar", nil)
				store.EXPECT().CreateAccessTokenSession(gomock.Any(), "bar", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
				rtstr.EXPECT().GenerateRefreshToken(gomock.Any(), areq).Return(mockRT, "bar", nil)
				store.EXPECT().CreateRefreshTokenSession(gomock.Any(), "bar", "bar", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
			},
			expect: func() {
				assert.NotNil(t, aresp.GetExtra("refresh_token"), "expected refresh token")
			},
		},
	} {
		t.Run(fmt.Sprintf("case=%d", k), func(t *testing.T) {
			areq = oauthkit.NewAccessRequest(nil)
			aresp = oauthkit.NewAccessResponse()
			areq.Session = &oauthkit.DefaultSession{}
			config := &oauthkit.Config{
				RefreshTokenScopes:  []string{"offline"},
				AccessTokenLifespan: time.Hour,
			}
			h = ResourceOwnerPasswordCredentialsGrantHandler{
				ResourceOwnerPasswordCredentialsGrantStorage: store,
				HandleHelper: &HandleHelper{
					AccessTokenStorage:  store,
					AccessTokenStrategy: chgen, Config: config,
				},
				RefreshTokenStrategy: rtstr, Config: config,
			}
			c.setup(config)
			err := h.PopulateTokenEndpointResponse(context.Background(), areq, aresp)
			if c.expectErr != nil {
				require.EqualError(t, err, c.expectErr.Error())
			} else {
				require.NoError(t, err)
				if c.expect != nil {
					c.expect()
				}
			}
		})
	}
}

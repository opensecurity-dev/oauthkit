// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/storage"
)

func parseUrl(uu string) *url.URL {
	u, _ := url.Parse(uu)
	return u
}

func TestAuthorizeCode_HandleAuthorizeEndpointRequest(t *testing.T) {
	for k, strategy := range map[string]CoreStrategy{
		"hmac": hmacshaStrategy,
	} {
		t.Run("strategy="+k, func(t *testing.T) {
			store := storage.NewMemoryStore()
			handler := AuthorizeExplicitGrantHandler{
				CoreStorage:           store,
				AuthorizeCodeStrategy: strategy,
				Config: &oauthkit.Config{
					AudienceMatchingStrategy: oauthkit.DefaultAudienceMatchingStrategy,
					ScopeStrategy:            oauthkit.HierarchicScopeStrategy,
				},
			}
			for _, c := range []struct {
				handler     AuthorizeExplicitGrantHandler
				areq        *oauthkit.AuthorizeRequest
				description string
				expectErr   error
				expect      func(t *testing.T, areq *oauthkit.AuthorizeRequest, aresp *oauthkit.AuthorizeResponse)
			}{
				{
					handler: handler,
					areq: &oauthkit.AuthorizeRequest{
						ResponseTypes: oauthkit.Arguments{""},
						Request:       *oauthkit.NewRequest(),
					},
					description: "should pass because not responsible for handling an empty response type",
				},
				{
					handler: handler,
					areq: &oauthkit.AuthorizeRequest{
						ResponseTypes: oauthkit.Arguments{"foo"},
						Request:       *oauthkit.NewRequest(),
					},
					description: "should pass because not responsible for handling an invalid response type",
				},
				{
					handler: handler,
					areq: &oauthkit.AuthorizeRequest{
						ResponseTypes: oauthkit.Arguments{"code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ResponseTypes: oauthkit.Arguments{"code"},
								RedirectURIs:  []string{"http://asdf.com/cb"},
							},
						},
						RedirectURI: parseUrl("http://asdf.com/cb"),
					},
					description: "should fail because redirect uri is not https",
					expectErr:   oauthkit.ErrInvalidRequest,
				},
				{
					handler: handler,
					areq: &oauthkit.AuthorizeRequest{
						ResponseTypes: oauthkit.Arguments{"code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ResponseTypes: oauthkit.Arguments{"code"},
								RedirectURIs:  []string{"https://asdf.com/cb"},
								Audience:      []string{"https://www.ory.sh/api"},
							},
							RequestedAudience: []string{"https://www.ory.sh/not-api"},
						},
						RedirectURI: parseUrl("https://asdf.com/cb"),
					},
					description: "should fail because audience doesn't match",
					expectErr:   oauthkit.ErrInvalidRequest,
				},
				{
					handler: handler,
					areq: &oauthkit.AuthorizeRequest{
						ResponseTypes: oauthkit.Arguments{"code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ResponseTypes: oauthkit.Arguments{"code"},
								RedirectURIs:  []string{"https://asdf.de/cb"},
								Audience:      []string{"https://www.ory.sh/api"},
							},
							RequestedAudience: []string{"https://www.ory.sh/api"},
							GrantedScope:      oauthkit.Arguments{"a", "b"},
							Session: &oauthkit.DefaultSession{
								ExpiresAt: map[oauthkit.TokenType]time.Time{oauthkit.AccessToken: time.Now().UTC().Add(time.Hour)},
							},
							RequestedAt: time.Now().UTC(),
						},
						State:       "superstate",
						RedirectURI: parseUrl("https://asdf.de/cb"),
					},
					description: "should pass",
					expect: func(t *testing.T, areq *oauthkit.AuthorizeRequest, aresp *oauthkit.AuthorizeResponse) {
						code := aresp.GetParameters().Get("code")
						assert.NotEmpty(t, code)

						assert.Equal(t, strings.Join(areq.GrantedScope, " "), aresp.GetParameters().Get("scope"))
						assert.Equal(t, areq.State, aresp.GetParameters().Get("state"))
						assert.Equal(t, oauthkit.ResponseModeQuery, areq.GetResponseMode())
					},
				},
				{
					handler: AuthorizeExplicitGrantHandler{
						CoreStorage:           store,
						AuthorizeCodeStrategy: strategy,
						Config: &oauthkit.Config{
							ScopeStrategy:            oauthkit.HierarchicScopeStrategy,
							AudienceMatchingStrategy: oauthkit.DefaultAudienceMatchingStrategy,
							OmitRedirectScopeParam:   true,
						},
					},
					areq: &oauthkit.AuthorizeRequest{
						ResponseTypes: oauthkit.Arguments{"code"},
						Request: oauthkit.Request{
							Client: &oauthkit.DefaultClient{
								ResponseTypes: oauthkit.Arguments{"code"},
								RedirectURIs:  []string{"https://asdf.de/cb"},
								Audience:      []string{"https://www.ory.sh/api"},
							},
							RequestedAudience: []string{"https://www.ory.sh/api"},
							GrantedScope:      oauthkit.Arguments{"a", "b"},
							Session: &oauthkit.DefaultSession{
								ExpiresAt: map[oauthkit.TokenType]time.Time{oauthkit.AccessToken: time.Now().UTC().Add(time.Hour)},
							},
							RequestedAt: time.Now().UTC(),
						},
						State:       "superstate",
						RedirectURI: parseUrl("https://asdf.de/cb"),
					},
					description: "should pass but no scope in redirect uri",
					expect: func(t *testing.T, areq *oauthkit.AuthorizeRequest, aresp *oauthkit.AuthorizeResponse) {
						code := aresp.GetParameters().Get("code")
						assert.NotEmpty(t, code)

						assert.Empty(t, aresp.GetParameters().Get("scope"))
						assert.Equal(t, areq.State, aresp.GetParameters().Get("state"))
						assert.Equal(t, oauthkit.ResponseModeQuery, areq.GetResponseMode())
					},
				},
			} {
				t.Run("case="+c.description, func(t *testing.T) {
					aresp := oauthkit.NewAuthorizeResponse()
					err := c.handler.HandleAuthorizeEndpointRequest(context.Background(), c.areq, aresp)
					if c.expectErr != nil {
						require.EqualError(t, err, c.expectErr.Error())
					} else {
						require.NoError(t, err)
					}

					if c.expect != nil {
						c.expect(t, c.areq, aresp)
					}
				})
			}
		})
	}
}

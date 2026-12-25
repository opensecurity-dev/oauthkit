// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package par_test

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/opensecurity-dev/oauthkit/storage"

	"github.com/opensecurity-dev/oauthkit"
	. "github.com/opensecurity-dev/oauthkit/handler/par"
)

func parseURL(uu string) *url.URL {
	u, _ := url.Parse(uu)
	return u
}

func TestAuthorizeCode_HandleAuthorizeEndpointRequest(t *testing.T) {
	requestURIPrefix := "urn:ietf:params:oauth:request_uri_diff:"
	store := storage.NewMemoryStore()
	handler := PushedAuthorizeHandler{
		Storage: store,
		Config: &oauthkit.Config{
			PushedAuthorizeContextLifespan:  30 * time.Minute,
			PushedAuthorizeRequestURIPrefix: requestURIPrefix,
			ScopeStrategy:                   oauthkit.HierarchicScopeStrategy,
			AudienceMatchingStrategy:        oauthkit.DefaultAudienceMatchingStrategy,
		},
	}
	for _, c := range []struct {
		handler     PushedAuthorizeHandler
		areq        *oauthkit.AuthorizeRequest
		description string
		expectErr   error
		expect      func(t *testing.T, areq *oauthkit.AuthorizeRequest, aresp *oauthkit.PushedAuthorizeResponse)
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
				RedirectURI: parseURL("http://asdf.com/cb"),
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
				RedirectURI: parseURL("https://asdf.com/cb"),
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
				RedirectURI: parseURL("https://asdf.de/cb"),
			},
			description: "should pass",
			expect: func(t *testing.T, areq *oauthkit.AuthorizeRequest, aresp *oauthkit.PushedAuthorizeResponse) {
				requestURI := aresp.RequestURI
				assert.NotEmpty(t, requestURI)
				assert.True(t, strings.HasPrefix(requestURI, requestURIPrefix), "requestURI does not match: %s", requestURI)
			},
		},
	} {
		t.Run("case="+c.description, func(t *testing.T) {
			aresp := &oauthkit.PushedAuthorizeResponse{}
			err := c.handler.HandlePushedAuthorizeEndpointRequest(context.Background(), c.areq, aresp)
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
}

// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/opensecurity-dev/oauthkit/internal/gen"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/token/jwt"
)

func TestIntrospectJWT(t *testing.T) {
	rsaKey := gen.MustRSAKey()
	strat := &DefaultJWTStrategy{
		Signer: &jwt.DefaultSigner{
			GetPrivateKey: func(_ context.Context) (interface{}, error) {
				return rsaKey, nil
			},
		},
		Config: &oauthkit.Config{},
	}

	var v = &StatelessJWTValidator{
		Signer: strat,
		Config: &oauthkit.Config{
			ScopeStrategy: oauthkit.HierarchicScopeStrategy,
		},
	}
	for k, c := range []struct {
		description string
		token       func() string
		expectErr   error
		scopes      []string
	}{
		{
			description: "should fail because jwt is expired",
			token: func() string {
				jwt := jwtExpiredCase(oauthkit.AccessToken)
				token, _, err := strat.GenerateAccessToken(context.Background(), jwt)
				assert.NoError(t, err)
				return token
			},
			expectErr: oauthkit.ErrTokenExpired,
		},
		{
			description: "should pass because scope was granted",
			token: func() string {
				jwt := jwtValidCase(oauthkit.AccessToken)
				jwt.GrantedScope = []string{"foo", "bar"}
				token, _, err := strat.GenerateAccessToken(context.Background(), jwt)
				assert.NoError(t, err)
				return token
			},
			scopes: []string{"foo"},
		},
		{
			description: "should fail because scope was not granted",
			token: func() string {
				jwt := jwtValidCase(oauthkit.AccessToken)
				token, _, err := strat.GenerateAccessToken(context.Background(), jwt)
				assert.NoError(t, err)
				return token
			},
			scopes:    []string{"foo"},
			expectErr: oauthkit.ErrInvalidScope,
		},
		{
			description: "should fail because signature is invalid",
			token: func() string {
				jwt := jwtValidCase(oauthkit.AccessToken)
				token, _, err := strat.GenerateAccessToken(context.Background(), jwt)
				assert.NoError(t, err)
				parts := strings.Split(token, ".")
				require.Len(t, parts, 3, "%s - %v", token, parts)
				dec, err := base64.RawURLEncoding.DecodeString(parts[1])
				assert.NoError(t, err)
				s := strings.Replace(string(dec), "peter", "piper", -1)
				parts[1] = base64.RawURLEncoding.EncodeToString([]byte(s))
				return strings.Join(parts, ".")
			},
			expectErr: oauthkit.ErrTokenSignatureMismatch,
		},
		{
			description: "should pass",
			token: func() string {
				jwt := jwtValidCase(oauthkit.AccessToken)
				token, _, err := strat.GenerateAccessToken(context.Background(), jwt)
				assert.NoError(t, err)
				return token
			},
		},
	} {
		t.Run(fmt.Sprintf("case=%d:%v", k, c.description), func(t *testing.T) {
			if c.scopes == nil {
				c.scopes = []string{}
			}

			areq := oauthkit.NewAccessRequest(nil)
			_, err := v.IntrospectToken(context.Background(), c.token(), oauthkit.AccessToken, areq, c.scopes)

			if c.expectErr != nil {
				require.EqualError(t, err, c.expectErr.Error())
			} else {
				require.NoError(t, err)
				assert.Equal(t, "peter", areq.Session.GetSubject())
			}
		})
	}
}

func BenchmarkIntrospectJWT(b *testing.B) {
	strat := &DefaultJWTStrategy{
		Signer: &jwt.DefaultSigner{GetPrivateKey: func(_ context.Context) (interface{}, error) {
			return gen.MustRSAKey(), nil
		},
		},
		Config: &oauthkit.Config{},
	}

	v := &StatelessJWTValidator{
		Signer: strat,
	}

	jwt := jwtValidCase(oauthkit.AccessToken)
	token, _, err := strat.GenerateAccessToken(context.Background(), jwt)
	assert.NoError(b, err)
	areq := oauthkit.NewAccessRequest(nil)

	for n := 0; n < b.N; n++ {
		_, err = v.IntrospectToken(context.Background(), token, oauthkit.AccessToken, areq, []string{})
	}

	assert.NoError(b, err)
}

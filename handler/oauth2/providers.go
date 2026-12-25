// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import "github.com/opensecurity-dev/oauthkit"

type LifespanConfigProvider interface {
	oauthkit.AccessTokenLifespanProvider
	oauthkit.RefreshTokenLifespanProvider
	oauthkit.AuthorizeCodeLifespanProvider
}

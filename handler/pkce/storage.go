// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package pkce

import (
	"context"

	"github.com/opensecurity-dev/oauthkit"
)

type PKCERequestStorage interface {
	GetPKCERequestSession(ctx context.Context, signature string, session oauthkit.Session) (oauthkit.Requester, error)
	CreatePKCERequestSession(ctx context.Context, signature string, requester oauthkit.Requester) error
	DeletePKCERequestSession(ctx context.Context, signature string) error
}

// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"

	"github.com/opensecurity-dev/oauthkit/handler/rfc8628"

	"github.com/opensecurity-dev/oauthkit"
)

// OpenIDConnectDeviceHandler a response handler for the Device Authorization Grant with OpenID Connect identity layer
type OpenIDConnectDeviceHandler struct {
	OpenIDConnectRequestStorage OpenIDConnectRequestStorage
	DeviceCodeStrategy          rfc8628.DeviceCodeStrategy

	Config interface {
		oauthkit.IDTokenLifespanProvider
	}

	*IDTokenHandleHelper
}

func (c *OpenIDConnectDeviceHandler) HandleDeviceEndpointRequest(ctx context.Context, dar oauthkit.DeviceRequester, resp oauthkit.DeviceResponder) error {
	// We don't want to create the openid session on this call, because we don't know if the user
	// will actually complete the flow and give consent. The implementer MUST call the CreateOpenIDConnectSession
	// methods when the user logs in to instantiate the session.
	return nil
}

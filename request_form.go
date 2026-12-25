// SPDX-License-Identifier: Apache-2.0

package oauthkit

import (
	"errors"
	"net/http"
)

// MaxRequestBodySize is the largest request body an endpoint reads when it
// parses form parameters. OAuth 2.0 and OpenID Connect requests carry small
// form-encoded parameters; a request object sent by value is the largest
// expected, and stays well below this.
const MaxRequestBodySize = 1 << 20

// parseRequestForm parses the request's form parameters, reading at most
// MaxRequestBodySize bytes of body. Multipart bodies are accepted for
// compatibility and bounded by the same limit.
func parseRequestForm(r *http.Request) error {
	if r.Body == nil {
		// A server request always has a body; one built by hand may not.
		r.Body = http.NoBody
	}
	r.Body = http.MaxBytesReader(nil, r.Body, MaxRequestBodySize)
	// ParseMultipartForm reports only ErrNotMultipart for a non-multipart
	// body and drops ParseForm's error, so parse the form first. Both reads
	// are bounded by the MaxBytesReader above.
	if err := r.ParseForm(); err != nil { //nolint:gosec // G120: bounded above.
		return err
	}
	err := r.ParseMultipartForm(MaxRequestBodySize) //nolint:gosec // G120: bounded above.
	if err != nil && !errors.Is(err, http.ErrNotMultipart) {
		return err
	}
	return nil
}

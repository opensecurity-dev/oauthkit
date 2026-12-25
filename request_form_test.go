// SPDX-License-Identifier: Apache-2.0

package oauthkit

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestParseRequestForm(t *testing.T) {
	t.Run("form within the limit", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := parseRequestForm(r); err != nil {
			t.Fatalf("parseRequestForm: %v", err)
		}
		if got := r.PostForm.Get("grant_type"); got != "client_credentials" {
			t.Fatalf("grant_type = %q, want client_credentials", got)
		}
	})

	t.Run("form over the limit", func(t *testing.T) {
		body := "grant_type=client_credentials&pad=" + strings.Repeat("a", MaxRequestBodySize)
		r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := parseRequestForm(r); err == nil {
			t.Fatal("parseRequestForm accepted a body over MaxRequestBodySize")
		}
	})

	t.Run("multipart over the limit", func(t *testing.T) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("upload", "big.bin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(bytes.Repeat([]byte("a"), 2*MaxRequestBodySize)); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/token", &buf)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		if err := parseRequestForm(r); err == nil {
			t.Fatal("parseRequestForm accepted a multipart body over MaxRequestBodySize")
		}
	})

	t.Run("no body", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/auth?response_type=code", nil)
		if err := parseRequestForm(r); err != nil {
			t.Fatalf("parseRequestForm: %v", err)
		}
		if got := r.Form.Get("response_type"); got != "code" {
			t.Fatalf("response_type = %q, want code", got)
		}
	})
}

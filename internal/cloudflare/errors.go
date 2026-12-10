/*
Copyright 2026 Byeonghoon Yoo.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package cloudflare

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
)

// StatusCode returns the Cloudflare HTTP status wrapped by err.
func StatusCode(err error) (int, bool) {
	var apiError *cloudflaresdk.Error
	if !errors.As(err, &apiError) {
		return 0, false
	}
	return apiError.StatusCode, true
}

// IsNotFound reports whether err wraps a Cloudflare HTTP 404 response.
func IsNotFound(err error) bool {
	statusCode, ok := StatusCode(err)
	return ok && statusCode == http.StatusNotFound
}

// IsConflict reports whether err wraps a Cloudflare HTTP 409 response.
func IsConflict(err error) bool {
	statusCode, ok := StatusCode(err)
	return ok && statusCode == http.StatusConflict
}

// IsRateLimited reports whether err wraps a Cloudflare HTTP 429 response.
func IsRateLimited(err error) bool {
	statusCode, ok := StatusCode(err)
	return ok && statusCode == http.StatusTooManyRequests
}

// IsDefiniteNonCreationClientError reports whether err wraps an HTTP 4xx
// Cloudflare response proving the create request was rejected without creating
// a remote resource. Ambiguous client statuses (408, 409, 421, 423, 425, 429,
// 499) return false so recovery retains fail-closed tracking.
func IsDefiniteNonCreationClientError(err error) bool {
	statusCode, ok := StatusCode(err)
	if !ok {
		return false
	}
	switch statusCode {
	case http.StatusBadRequest,
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
		http.StatusMethodNotAllowed,
		http.StatusNotAcceptable,
		http.StatusGone,
		http.StatusLengthRequired,
		http.StatusPreconditionFailed,
		http.StatusRequestEntityTooLarge,
		http.StatusRequestURITooLong,
		http.StatusUnsupportedMediaType,
		http.StatusUnprocessableEntity:
		return true
	default:
		return false
	}
}

// IsDefinitiveClientError reports whether err wraps a definitive non-transient
// HTTP 4xx Cloudflare rejection (including 409 Conflict, excluding 408/421/423/425/429/499).
func IsDefinitiveClientError(err error) bool {
	if IsDefiniteNonCreationClientError(err) {
		return true
	}
	return IsConflict(err)
}

// IsTransient reports whether err represents a transient rate-limit, timeout,
// 5xx/520-530 server/edge error, or transport/EOF failure rather than a
// definitive client rejection or local validation error.
func IsTransient(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrRateLimitWait) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	if errors.Is(err, ErrIdentityProviderPreSend) {
		return false
	}
	var unsupported *UnsupportedAccessPolicyFieldError
	if errors.As(err, &unsupported) {
		return false
	}
	if statusCode, ok := StatusCode(err); ok {
		if statusCode >= http.StatusInternalServerError && statusCode <= 599 {
			return true
		}
		switch statusCode {
		case http.StatusRequestTimeout,
			http.StatusMisdirectedRequest,
			http.StatusLocked,
			http.StatusTooEarly,
			http.StatusTooManyRequests,
			499:
			return true
		default:
			return false
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var (
		netErr       net.Error
		urlErr       *url.Error
		syntaxErr    *json.SyntaxError
		transientErr *TransientTransportError
		tlsErr       *tls.CertificateVerificationError
		authority    x509.UnknownAuthorityError
		hostname     x509.HostnameError
		certificate  x509.CertificateInvalidError
	)
	return errors.As(err, &netErr) ||
		errors.As(err, &urlErr) ||
		errors.As(err, &syntaxErr) ||
		errors.As(err, &transientErr) ||
		errors.As(err, &tlsErr) ||
		errors.As(err, &authority) ||
		errors.As(err, &hostname) ||
		errors.As(err, &certificate)
}

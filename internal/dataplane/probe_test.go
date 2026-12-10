/*
Copyright 2026 The Flareway Authors.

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

package dataplane

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWave3D_HTTPProberConfigVersionLargeBody(t *testing.T) {
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/config" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	// Rewrite requests from PodIP:2000 to the httptest server address while keeping
	// maximumConfigBody and JSON decoding logic under test unchanged.
	prober := &httpProber{
		client: &http.Client{
			Timeout: 5 * time.Second,
			Transport: rewriteHostTransport{
				targetHost: strings.TrimPrefix(server.URL, "http://"),
				base:       http.DefaultTransport,
			},
		},
	}

	padding := strings.Repeat("a", 256<<10)
	body = fmt.Sprintf(`{"version":42,"config":{"ingress":[{"hostname":"%s.example.com"}]}}`, padding)
	version, err := prober.ConfigVersion(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatalf("ConfigVersion failed on valid 256KiB response: %v", err)
	}
	if version != 42 {
		t.Fatalf("ConfigVersion = %d, want 42", version)
	}

	oversize := strings.Repeat("b", 5<<20)
	body = fmt.Sprintf(`{"version":43,"config":{"padding":"%s"}}`, oversize)
	if _, err := prober.ConfigVersion(context.Background(), "127.0.0.1"); err == nil {
		t.Fatal("ConfigVersion accepted response exceeding 4MiB cap, want truncation error")
	}
}

type rewriteHostTransport struct {
	targetHost string
	base       http.RoundTripper
}

func (t rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = "http"
	clone.URL.Host = t.targetHost
	clone.Host = t.targetHost
	return t.base.RoundTrip(clone)
}

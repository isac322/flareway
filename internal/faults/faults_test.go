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

package faults_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/isac322/flareway/internal/faults"
)

type fakeNetError struct{ msg string }

func (e fakeNetError) Error() string   { return e.msg }
func (e fakeNetError) Timeout() bool   { return false }
func (e fakeNetError) Temporary() bool { return true }

func TestIsTransientUnified(t *testing.T) {
	cf409 := &cloudflaresdk.Error{StatusCode: http.StatusConflict}
	cf429 := &cloudflaresdk.Error{StatusCode: http.StatusTooManyRequests}
	cf403 := &cloudflaresdk.Error{StatusCode: http.StatusForbidden}
	k8sConflict := apierrors.NewConflict(schema.GroupResource{Group: "flareway.bhyoo.com", Resource: "accessapplications"}, "app", errors.New("rv mismatch"))
	k8sTooMany := apierrors.NewTooManyRequests("busy", 1)
	k8sNotFound := apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, "tok")

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "cf 409 conflict is not transient", err: cf409, want: false},
		{name: "cf 403 forbidden is not transient", err: cf403, want: false},
		{name: "cf 429 is transient", err: cf429, want: true},
		{name: "k8s optimistic conflict is transient", err: k8sConflict, want: true},
		{name: "k8s 429 is transient", err: k8sTooMany, want: true},
		{name: "k8s not found is not transient", err: k8sNotFound, want: false},
		{name: "context deadline", err: context.DeadlineExceeded, want: true},
		{name: "eof", err: io.ErrUnexpectedEOF, want: true},
		{name: "net error", err: fakeNetError{msg: "reset"}, want: true},
		{name: "explicit security fault wrapping 404 is not transient", err: faults.Wrap(faults.ClassGrantDenied, "RefNotPermitted", k8sNotFound), want: false},
		{name: "wrapped transient fault", err: faults.WrapTransient("CloudflareError", cf429), want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := faults.IsTransient(tc.err); got != tc.want {
				t.Fatalf("IsTransient(%v) = %t, want %t", tc.err, got, tc.want)
			}
		})
	}
}

func TestAuditPrecedence(t *testing.T) {
	cf403 := &cloudflaresdk.Error{StatusCode: http.StatusForbidden}
	if got := faults.ClassOf(cf403); got != faults.ClassInvalid || got.IsSecurity() {
		t.Fatalf("ClassOf(403) = %v, want non-security ClassInvalid so converged accounts hold LKG", got)
	}

	var audit faults.Audit
	audit.RecordError(errors.New("typo-policy-missing"), faults.ClassInvalid, "TargetNotFound")
	audit.RecordError(io.ErrUnexpectedEOF, faults.ClassTransient, "CloudflareError")
	audit.RecordError(faults.New(faults.ClassGrantDenied, "RefNotPermitted", "namespace grant removed"), faults.ClassInvalid, "Invalid")

	dominant, ok := audit.Dominant()
	if !ok {
		t.Fatal("expected dominant fault")
	}
	if dominant.Class != faults.ClassGrantDenied || !audit.HasSecurity() {
		t.Fatalf("Dominant() = %+v, want ClassGrantDenied security fault", dominant)
	}
}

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

package controller

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/faults"
)

func TestClassifyReconcileErrorMatrix(t *testing.T) {
	t.Parallel()

	notFoundErr := &cloudflareAccountNotFoundError{
		account: "missing",
		cause:   apierrors.NewNotFound(schema.GroupResource{Group: "flareway.bhyoo.com", Resource: "cloudflareaccounts"}, "missing"),
	}
	if !apierrors.IsNotFound(notFoundErr) {
		t.Fatal("expected cloudflareAccountNotFoundError to unwrap StatusError NotFound")
	}

	unreadyAccountErr := &cloudflareAccountNotReadyError{account: "acc"}
	if _, ok := cloudflareAccountNotReady(unreadyAccountErr); !ok || !errors.Is(unreadyAccountErr, errCloudflareAccountUnavailable) {
		t.Fatalf("unexpected cloudflareAccountNotReadyError unwrap: %v", unreadyAccountErr)
	}

	secretLagErr := &cloudflareAccountNotReadyError{account: "acc", secretLag: true, detail: "secret RV mismatch"}
	if _, ok := cloudflareAccountNotReady(secretLagErr); !ok || !errors.Is(secretLagErr, errCloudflareAccountUnavailable) {
		t.Fatalf("unexpected secret-lag cloudflareAccountNotReadyError unwrap: %v", secretLagErr)
	}

	transientErr := errors.New("apiserver 500")
	wrappedMismatch := fmt.Errorf("wrapped: %w", errRecordedAccountMismatch)

	kubeNotFound := classifyKubeLookupError(
		apierrors.NewNotFound(schema.GroupResource{Group: "flareway.bhyoo.com", Resource: "virtualnetworks"}, "missing"),
		"TargetNotFound",
		"get VirtualNetwork default/missing",
	)
	if !apierrors.IsNotFound(kubeNotFound) {
		t.Fatalf("expected classifyKubeLookupError to preserve apierrors.IsNotFound: %v", kubeNotFound)
	}

	kubeTransient := classifyKubeLookupError(
		apierrors.NewInternalError(errors.New("etcd timeout")),
		"TargetNotFound",
		"get VirtualNetwork default/missing",
	)
	if apierrors.IsNotFound(kubeTransient) {
		t.Fatalf("transient K8s error must not match NotFound: %v", kubeTransient)
	}

	cf404 := &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	cf503 := &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable}

	remote404 := classifyRemoteRefError(cf404, "TargetNotFound", externalRefNotFoundRequeue, "external AccessPolicy \"ext\"")
	if !flarecloudflare.IsNotFound(remote404) {
		t.Fatalf("expected classifyRemoteRefError(404) to unwrap CF NotFound: %v", remote404)
	}

	remote503 := classifyRemoteRefError(cf503, "TargetNotFound", externalRefNotFoundRequeue, "external AccessPolicy \"ext\"")
	if flarecloudflare.IsNotFound(remote503) || !flarecloudflare.IsTransient(remote503) {
		t.Fatalf("expected classifyRemoteRefError(503) to remain transient non-404: %v", remote503)
	}

	cases := []struct {
		name          string
		err           error
		defaultReason string
		wantReason    string
		wantCleanup   string
		wantDisp      errorDisposition
		wantRequeue   time.Duration
		wantErrNil    bool
	}{
		{
			name:          "RefNotPermitted_privateInvalid",
			err:           privateInvalid(authz.ReasonRefNotPermitted, "denied"),
			defaultReason: "Pending",
			wantReason:    authz.ReasonRefNotPermitted,
			wantCleanup:   authz.ReasonRefNotPermitted,
			wantDisp:      dispositionWaitWatch,
			wantErrNil:    true,
		},
		{
			name:          "UnsupportedValue_privateInvalid",
			err:           privateInvalid(authz.ReasonUnsupportedValue, "unsupported"),
			defaultReason: "Pending",
			wantReason:    authz.ReasonUnsupportedValue,
			wantCleanup:   authz.ReasonUnsupportedValue,
			wantDisp:      dispositionTerminal,
			wantErrNil:    true,
		},
		{
			name:          "InvalidAccountRef_privateInvalid",
			err:           privateInvalid("InvalidAccountRef", "accountRef.name is required"),
			defaultReason: "Pending",
			wantReason:    "InvalidAccountRef",
			wantCleanup:   "InvalidAccountRef",
			wantDisp:      dispositionWaitWatch,
			wantErrNil:    true,
		},
		{
			name:          "CloudflareAccount_NotFound",
			err:           notFoundErr,
			defaultReason: "Pending",
			wantReason:    "Pending",
			wantCleanup:   "Pending",
			wantDisp:      dispositionWaitWatch,
			wantErrNil:    true,
		},
		{
			name:          "CloudflareAccount_unready",
			err:           unreadyAccountErr,
			defaultReason: "Pending",
			wantReason:    "Pending",
			wantCleanup:   "AccountUnavailable",
			wantDisp:      dispositionWaitWatch,
			wantErrNil:    true,
		},
		{
			name:          "CloudflareAccount_secret_lag",
			err:           secretLagErr,
			defaultReason: "Pending",
			wantReason:    "Pending",
			wantCleanup:   "AccountUnavailable",
			wantDisp:      dispositionWaitPoll,
			wantRequeue:   accessApplicationRequeue,
			wantErrNil:    true,
		},
		{
			name:          "accessReferencePendingError",
			err:           accessReferencePendingError{message: "waiting"},
			defaultReason: "CloudflareError",
			wantReason:    "Pending",
			wantCleanup:   "Pending",
			wantDisp:      dispositionWaitPoll,
			wantRequeue:   accessApplicationRequeue,
			wantErrNil:    true,
		},
		{
			name:          "accessValidationError_Invalid",
			err:           accessValidationError{reason: "Invalid", message: "bad spec"},
			defaultReason: "CloudflareError",
			wantReason:    "Invalid",
			wantCleanup:   "Invalid",
			wantDisp:      dispositionTerminal,
			wantErrNil:    true,
		},
		{
			name:          "infrastructureTargetInvalid_Pending",
			err:           infrastructureTargetInvalid("Pending", "vnet pending"),
			defaultReason: "CloudflareError",
			wantReason:    "Pending",
			wantCleanup:   "Pending",
			wantDisp:      dispositionWaitWatch,
			wantErrNil:    true,
		},
		{
			name:          "standaloneApplicationInvalid_Conflict",
			err:           standaloneApplicationInvalid("Conflict", "conflict"),
			defaultReason: "CloudflareError",
			wantReason:    "Conflict",
			wantCleanup:   "Conflict",
			wantDisp:      dispositionTerminal,
			wantErrNil:    true,
		},
		{
			name:          "classifyKubeLookupError_NotFound",
			err:           kubeNotFound,
			defaultReason: "CloudflareError",
			wantReason:    "TargetNotFound",
			wantCleanup:   "TargetNotFound",
			wantDisp:      dispositionWaitWatch,
			wantErrNil:    true,
		},
		{
			name:          "classifyKubeLookupError_transient_retries",
			err:           kubeTransient,
			defaultReason: "CloudflareError",
			wantReason:    "CloudflareError",
			wantCleanup:   "RemoteError",
			wantDisp:      dispositionRetry,
			wantErrNil:    false,
		},
		{
			name:          "classifyRemoteRefError_404_polls_30s",
			err:           remote404,
			defaultReason: "CloudflareError",
			wantReason:    "TargetNotFound",
			wantCleanup:   "TargetNotFound",
			wantDisp:      dispositionWaitPoll,
			wantRequeue:   externalRefNotFoundRequeue,
			wantErrNil:    true,
		},
		{
			name:          "classifyRemoteRefError_503_retries",
			err:           remote503,
			defaultReason: "CloudflareError",
			wantReason:    "CloudflareError",
			wantCleanup:   "RemoteError",
			wantDisp:      dispositionRetry,
			wantErrNil:    false,
		},
		{
			name:          "remoteObservedMissingError_polls_30s",
			err:           remoteObservedMissingError(externalRefNotFoundRequeue, "not observed"),
			defaultReason: "CloudflareError",
			wantReason:    "TargetNotFound",
			wantCleanup:   "TargetNotFound",
			wantDisp:      dispositionWaitPoll,
			wantRequeue:   externalRefNotFoundRequeue,
			wantErrNil:    true,
		},
		{
			name:          "recorded_account_mismatch_wrapped",
			err:           wrappedMismatch,
			defaultReason: "Pending",
			wantReason:    "Conflict",
			wantCleanup:   "Conflict",
			wantDisp:      dispositionTerminal,
			wantErrNil:    true,
		},
		{
			name:          "recorded_zone_unverified",
			err:           errRecordedZoneNotVerified,
			defaultReason: "Pending",
			wantReason:    "Invalid",
			wantCleanup:   "Invalid",
			wantDisp:      dispositionTerminal,
			wantErrNil:    true,
		},
		{
			name:          "errAmbiguousAccountScoped404_retries",
			err:           fmt.Errorf("%w: missing", errAmbiguousAccountScoped404),
			defaultReason: "Pending",
			wantReason:    "Pending",
			wantCleanup:   "Conflict",
			wantDisp:      dispositionRetry,
			wantErrNil:    false,
		},
		{
			name:          "transient_unclassified_error_retries",
			err:           transientErr,
			defaultReason: "CloudflareError",
			wantReason:    "CloudflareError",
			wantCleanup:   "RemoteError",
			wantDisp:      dispositionRetry,
			wantErrNil:    false,
		},
		{
			name:          "faults_account_mismatch_cleanup",
			err:           checkDeleteAccountMatch("AccessPolicy", "acc-1", "acc-2"),
			defaultReason: "Conflict",
			wantReason:    "AccountMismatch",
			wantCleanup:   "AccountMismatch",
			wantDisp:      dispositionTerminal,
			wantErrNil:    true,
		},
		{
			name:          "faults_poll_wait_inside_audit_preserves_30s_poll",
			err: func() error {
				var a faults.Audit
				a.RecordError(remote404, faults.ClassInvalid, "TargetNotFound")
				d, _ := a.Dominant()
				return d
			}(),
			defaultReason: "CloudflareError",
			wantReason:    "TargetNotFound",
			wantCleanup:   "TargetNotFound",
			wantDisp:      dispositionWaitPoll,
			wantRequeue:   externalRefNotFoundRequeue,
			wantErrNil:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reason, disp, requeue := classifyReconcileError(tc.err, tc.defaultReason)
			if reason != tc.wantReason || disp != tc.wantDisp || requeue != tc.wantRequeue {
				t.Fatalf("classifyReconcileError() = (%q, %v, %v), want (%q, %v, %v)", reason, disp, requeue, tc.wantReason, tc.wantDisp, tc.wantRequeue)
			}
			if gotCleanup := cleanupErrorReason(tc.err, "RemoteError"); gotCleanup != tc.wantCleanup {
				t.Fatalf("cleanupErrorReason() = %q, want %q", gotCleanup, tc.wantCleanup)
			}

			var patchedReason string
			res, err := finishClassifiedError(tc.err, tc.defaultReason, func(r, _ string) error {
				patchedReason = r
				return nil
			})
			if patchedReason != tc.wantReason {
				t.Fatalf("finishClassifiedError patched reason = %q, want %q", patchedReason, tc.wantReason)
			}
			if (err == nil) != tc.wantErrNil {
				t.Fatalf("finishClassifiedError err = %v, wantErrNil=%v", err, tc.wantErrNil)
			}
			if res != (ctrl.Result{RequeueAfter: tc.wantRequeue}) {
				t.Fatalf("finishClassifiedError res = %#v, want RequeueAfter=%v", res, tc.wantRequeue)
			}

			var cleanupPatchedReason string
			cleanupRes, cleanupErr := finishCleanupError(tc.err, "RemoteError", func(r, _ string) error {
				cleanupPatchedReason = r
				return nil
			})
			if cleanupPatchedReason != tc.wantCleanup {
				t.Fatalf("finishCleanupError patched reason = %q, want %q", cleanupPatchedReason, tc.wantCleanup)
			}
			if (cleanupErr == nil) != tc.wantErrNil {
				t.Fatalf("finishCleanupError err = %v, wantErrNil=%v", cleanupErr, tc.wantErrNil)
			}
			if cleanupRes != (ctrl.Result{RequeueAfter: tc.wantRequeue}) {
				t.Fatalf("finishCleanupError res = %#v, want RequeueAfter=%v", cleanupRes, tc.wantRequeue)
			}
		})
	}

	t.Run("patch_error_never_swallowed", func(t *testing.T) {
		t.Parallel()
		patchErr := errors.New("patch conflict")
		classified := privateInvalid(authz.ReasonRefNotPermitted, "denied")
		if _, err := finishClassifiedError(classified, "Pending", func(_, _ string) error { return patchErr }); !errors.Is(err, patchErr) {
			t.Fatalf("finishClassifiedError swallowed patch error: %v", err)
		}
		if _, err := finishCleanupError(classified, "RemoteError", func(_, _ string) error { return patchErr }); !errors.Is(err, patchErr) {
			t.Fatalf("finishCleanupError swallowed patch error: %v", err)
		}
		if _, err := finishClassifiedError(transientErr, "CloudflareError", func(_, _ string) error { return patchErr }); !errors.Is(err, patchErr) || !errors.Is(err, transientErr) {
			t.Fatalf("finishClassifiedError retry path must join both errors, got %v", err)
		}
	})
}

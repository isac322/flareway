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
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/faults"
)

// externalRefNotFoundRequeue bounds recovery latency for remote-only Cloudflare
// resources (ExternalID/ExternalRef or name-based ObserveOnly) that have no
// Kubernetes watch events, without pressuring Cloudflare account rate limits.
const externalRefNotFoundRequeue = 30 * time.Second

// errorDisposition controls how controller-runtime's workqueue treats a
// classified reconcile error. The zero value (dispositionRetry) fails safe by
// returning the Go error so unclassified errors continue using exponential backoff.
type errorDisposition int

const (
	dispositionRetry errorDisposition = iota
	dispositionTerminal
	dispositionWaitWatch
	dispositionWaitPoll
)

// classifiedReconcileError adapts legacy non-Fault domain errors (such as
// cloudflareAccountNotReadyError and accessValidationError) to explicit
// workqueue dispositions.
type classifiedReconcileError interface {
	error
	reconcileErrorClass() (reason string, disp errorDisposition, requeueAfter time.Duration)
}

// pollWaitCause sits inside Fault.Cause so faults.Audit preserves bounded
// polling metadata across multi-phase audits while keeping *faults.Fault as
// the single primary classified error type.
type pollWaitCause struct {
	requeueAfter time.Duration
	cause        error
}

func (e *pollWaitCause) Error() string {
	if e != nil && e.cause != nil {
		return e.cause.Error()
	}
	if e == nil {
		return ""
	}
	return fmt.Sprintf("requeue after %s", e.requeueAfter)
}

func (e *pollWaitCause) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

func classForValidationReason(reason string) faults.Class {
	switch reason {
	case authz.ReasonRefNotPermitted:
		return faults.ClassGrantDenied
	case "Conflict", "OwnershipLost":
		return faults.ClassOwnershipConflict
	case "InvalidAccountRef":
		return faults.ClassAccountMissing
	case "AccountUnavailable", "AccountNotReady", "CredentialsUnavailable", "Pending":
		return faults.ClassPending
	default:
		return faults.ClassInvalid
	}
}

func newTerminalError(reason, format string, args ...any) error {
	return faults.New(classForValidationReason(reason), reason, fmt.Sprintf(format, args...))
}

func newWatchWaitError(reason string, cause error, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if cause == nil {
		return faults.New(faults.ClassPending, reason, msg)
	}
	return faults.WrapMessage(faults.ClassPending, reason, msg, cause)
}

func newPollWaitFault(class faults.Class, reason string, pollInterval time.Duration, cause error, format string, args ...any) *faults.Fault {
	msg := fmt.Sprintf(format, args...)
	inner := cause
	if pollInterval > 0 {
		inner = &pollWaitCause{requeueAfter: pollInterval, cause: cause}
	}
	return faults.WrapMessage(class, reason, msg, inner)
}

func newPollWaitError(reason string, pollInterval time.Duration, cause error, format string, args ...any) error {
	return newPollWaitFault(classForValidationReason(reason), reason, pollInterval, cause, format, args...)
}

func classifyKubeLookupError(err error, notFoundReason, prefix string) error {
	if err == nil {
		return nil
	}
	if apierrors.IsNotFound(err) {
		class := faults.ClassInvalid
		switch notFoundReason {
		case authz.ReasonRefNotPermitted:
			class = faults.ClassGrantDenied
		case "Pending":
			class = faults.ClassPending
		}
		return faults.WrapMessage(class, notFoundReason, fmt.Sprintf("%s: %v", prefix, err), err)
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func classifyRemoteRefError(err error, notFoundReason string, pollInterval time.Duration, prefix string) error {
	if err == nil {
		return nil
	}
	if flarecloudflare.IsNotFound(err) {
		return newPollWaitFault(faults.ClassInvalid, notFoundReason, pollInterval, err, "%s: %v", prefix, err)
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func remoteObservedMissingError(pollInterval time.Duration, format string, args ...any) error {
	return newPollWaitFault(faults.ClassInvalid, "TargetNotFound", pollInterval, nil, format, args...)
}

func isWatchDrivenReason(reason string) bool {
	switch reason {
	case authz.ReasonRefNotPermitted, "InvalidAccountRef", "AccountUnavailable", "AccountNotReady", "CredentialsUnavailable", "Pending":
		return true
	default:
		return false
	}
}

func classifyReconcileError(err error, defaultReason string) (string, errorDisposition, time.Duration) {
	if err == nil {
		return "", dispositionRetry, 0
	}
	if f, ok := faults.Classify(err); ok {
		reason := f.Reason
		if reason == "" {
			reason = defaultReason
		}
		if f.Transient || f.Class == faults.ClassTransient {
			return reason, dispositionRetry, 0
		}
		var poll *pollWaitCause
		if errors.As(err, &poll) && poll.requeueAfter > 0 {
			return reason, dispositionWaitPoll, poll.requeueAfter
		}
		var classified classifiedReconcileError
		if errors.As(err, &classified) {
			_, disp, requeueAfter := classified.reconcileErrorClass()
			if disp == dispositionWaitPoll && requeueAfter > 0 {
				return reason, dispositionWaitPoll, requeueAfter
			}
		}
		if f.Class == faults.ClassPending || isWatchDrivenReason(reason) || apierrors.IsNotFound(err) {
			return reason, dispositionWaitWatch, 0
		}
		return reason, dispositionTerminal, 0
	}
	var classified classifiedReconcileError
	if errors.As(err, &classified) {
		reason, disp, requeueAfter := classified.reconcileErrorClass()
		if reason == "" {
			reason = defaultReason
		}
		return reason, disp, requeueAfter
	}
	return defaultReason, dispositionRetry, 0
}

func (d errorDisposition) reconcileResult(err error, requeueAfter time.Duration) (ctrl.Result, error) {
	switch d {
	case dispositionTerminal, dispositionWaitWatch:
		return ctrl.Result{}, nil
	case dispositionWaitPoll:
		return ctrl.Result{RequeueAfter: requeueAfter}, nil
	default:
		return ctrl.Result{}, err
	}
}

func finishClassifiedError(err error, defaultReason string, patch func(reason, message string) error) (ctrl.Result, error) {
	reason, disp, requeueAfter := classifyReconcileError(err, defaultReason)
	if patch != nil {
		if patchErr := patch(reason, err.Error()); patchErr != nil {
			if disp == dispositionRetry {
				return ctrl.Result{}, errors.Join(err, patchErr)
			}
			return ctrl.Result{}, patchErr
		}
	}
	return disp.reconcileResult(err, requeueAfter)
}

func cleanupErrorReason(err error, defaultReason string) string {
	if errors.Is(err, errRecordedAccountMismatch) || errors.Is(err, errAmbiguousAccountScoped404) {
		return "Conflict"
	}
	if errors.Is(err, errRecordedZoneNotVerified) {
		return "Invalid"
	}
	if _, notReady := cloudflareAccountNotReady(err); notReady {
		return "AccountUnavailable"
	}
	if reason, disp, _ := classifyReconcileError(err, ""); disp != dispositionRetry && reason != "" {
		return reason
	}
	return defaultReason
}

func finishCleanupError(err error, defaultReason string, patch func(reason, message string) error) (ctrl.Result, error) {
	reason := cleanupErrorReason(err, defaultReason)
	_, disp, requeueAfter := classifyReconcileError(err, defaultReason)
	if patch != nil {
		if patchErr := patch(reason, err.Error()); patchErr != nil {
			if disp == dispositionRetry {
				return ctrl.Result{}, errors.Join(err, patchErr)
			}
			return ctrl.Result{}, patchErr
		}
	}
	return disp.reconcileResult(err, requeueAfter)
}

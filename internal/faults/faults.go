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

// Package faults provides typed failure classification, unified transient error
// detection, and multi-fault security precedence aggregation for Flareway
// controllers and translators.
package faults

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"syscall"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

// Class identifies the structural category of a reconciliation or translation fault.
// Classes are totally ordered by Severity so multi-phase audits deterministically
// pick the highest-precedence fault and security failures always override typos,
// pending dependencies, and transient errors.
type Class uint8

const (
	// ClassNone represents the absence of a fault.
	ClassNone Class = iota
	// ClassTransient represents a retryable API, transport, or Kubernetes conflict error.
	ClassTransient
	// ClassPending represents an unready dependency or initial convergence wait.
	ClassPending
	// ClassInvalid represents a non-security configuration or spec typo.
	ClassInvalid

	// Security / fail-closed classes (B1-B10, matching docs/concepts/security-model.md):

	// ClassCollision represents hostname/resource collision precedence loss or unprovisioned weakening (B9).
	ClassCollision
	// ClassOriginJWTWeakening represents security-weakening OriginJWT/AccessBinding transitions (B9).
	ClassOriginJWTWeakening
	// ClassBoundDepDeleted represents deletion/absence of an already-bound dependency or ObserveOnly/AdoptById target (B7).
	ClassBoundDepDeleted
	// ClassTargetLoss represents total loss or deletion of backing targetsleaving zero targets (B8).
	ClassTargetLoss
	// ClassAUDHandoffLost represents loss or corruption of an already-published Gateway AUD handoff Secret (B6).
	ClassAUDHandoffLost
	// ClassGrantDenied represents tenant authorization denial or allow-origin-jwt-disable removal (B2).
	ClassGrantDenied
	// ClassAccountMissing represents a missing CloudflareAccount (B3).
	ClassAccountMissing
	// ClassAccountMismatch represents cross-account AccountID mismatch across Account, Tunnel, or Secrets (B4).
	ClassAccountMismatch
	// ClassOwnershipConflict represents remote/local ownership or adoption verification failure (B5).
	ClassOwnershipConflict
	// ClassRevocationLatched represents completing an already-persisted access-revocation latch (B10).
	ClassRevocationLatched
	// ClassDeletion represents explicit deletion or remote tunnel deletedAt (B1).
	ClassDeletion
)

// String returns a stable symbolic name for the fault class.
func (c Class) String() string {
	switch c {
	case ClassNone:
		return "None"
	case ClassTransient:
		return "Transient"
	case ClassPending:
		return "Pending"
	case ClassInvalid:
		return "Invalid"
	case ClassCollision:
		return "Collision"
	case ClassOriginJWTWeakening:
		return "OriginJWTWeakening"
	case ClassBoundDepDeleted:
		return "BoundDependencyDeleted"
	case ClassTargetLoss:
		return "TargetLoss"
	case ClassAUDHandoffLost:
		return "AUDHandoffLost"
	case ClassGrantDenied:
		return "GrantDenied"
	case ClassAccountMissing:
		return "AccountMissing"
	case ClassAccountMismatch:
		return "AccountMismatch"
	case ClassOwnershipConflict:
		return "OwnershipConflict"
	case ClassRevocationLatched:
		return "RevocationLatched"
	case ClassDeletion:
		return "Deletion"
	default:
		return "Unknown"
	}
}

// IsSecurity reports whether the fault class requires fail-closed handling and
// forbids last-known-good (LKG) preservation.
func (c Class) IsSecurity() bool {
	return c >= ClassCollision
}

// Severity returns the precedence rank of c. Higher severity strictly dominates
// lower severity, and every security class dominates every non-security class.
func (c Class) Severity() int {
	return int(c)
}

// Dominates reports whether a has strictly higher precedence than b.
func Dominates(a, b Class) bool {
	return a.Severity() > b.Severity()
}

// Fault is a classified error carrying structured reason and transience metadata.
type Fault struct {
	Class     Class
	Reason    string
	Message   string
	Transient bool
	Cause     error
}

// Error implements error.
func (f *Fault) Error() string {
	if f == nil {
		return ""
	}
	if f.Message != "" {
		return f.Message
	}
	if f.Cause != nil {
		return f.Cause.Error()
	}
	if f.Reason != "" {
		return f.Reason
	}
	return f.Class.String()
}

// Unwrap returns the underlying cause for errors.Is / errors.As traversal.
func (f *Fault) Unwrap() error {
	if f == nil {
		return nil
	}
	return f.Cause
}

// New constructs a typed Fault without an underlying error.
func New(class Class, reason, message string) *Fault {
	return &Fault{
		Class:     class,
		Reason:    reason,
		Message:   message,
		Transient: class == ClassTransient,
	}
}

// Wrap wraps cause with a fault Class and status Reason.
func Wrap(class Class, reason string, cause error) *Fault {
	if cause == nil {
		return nil
	}
	return &Fault{
		Class:     class,
		Reason:    reason,
		Transient: class == ClassTransient,
		Cause:     cause,
	}
}

// WrapMessage wraps cause with a fault Class, status Reason, and explicit message.
func WrapMessage(class Class, reason, message string, cause error) *Fault {
	if cause == nil && message == "" {
		return nil
	}
	return &Fault{
		Class:     class,
		Reason:    reason,
		Message:   message,
		Transient: class == ClassTransient,
		Cause:     cause,
	}
}

// WrapTransient wraps cause as a transient retryable fault.
func WrapTransient(reason string, cause error) *Fault {
	if cause == nil {
		return nil
	}
	return &Fault{
		Class:     ClassTransient,
		Reason:    reason,
		Transient: true,
		Cause:     cause,
	}
}

// Classify extracts the outermost *Fault from err if present.
func Classify(err error) (*Fault, bool) {
	var f *Fault
	if errors.As(err, &f) && f != nil {
		return f, true
	}
	return nil, false
}

// ClassOf returns the structural fault Class of err, falling back to unified
// transient/not-found detection for untyped errors.
func ClassOf(err error) Class {
	if err == nil {
		return ClassNone
	}
	if f, ok := Classify(err); ok {
		if f.Transient {
			return ClassTransient
		}
		if f.Class != ClassNone {
			return f.Class
		}
	}
	if IsTransient(err) {
		return ClassTransient
	}
	if code, ok := flarecloudflare.StatusCode(err); ok {
		if code == http.StatusConflict {
			return ClassInvalid
		}
	}
	if apierrors.IsNotFound(err) {
		return ClassInvalid
	}
	return ClassInvalid
}

// ReasonOf returns the status Reason carried by err, or fallback when none can
// be inferred.
func ReasonOf(err error, fallback string) string {
	if err == nil {
		return ""
	}
	if f, ok := Classify(err); ok && f.Reason != "" {
		return f.Reason
	}
	if IsTransient(err) {
		return "CloudflareError"
	}
	if code, ok := flarecloudflare.StatusCode(err); ok {
		switch code {
		case http.StatusUnauthorized, http.StatusForbidden:
			return "AccountUnavailable"
		case http.StatusNotFound:
			return "TargetNotFound"
		}
	}
	if apierrors.IsNotFound(err) {
		return "TargetNotFound"
	}
	return fallback
}

// IsTransient reports whether err represents a transient failure across
// Cloudflare APIs, transport sockets, contexts, or Kubernetes API requests.
func IsTransient(err error) bool {
	if err == nil {
		return false
	}
	if f, ok := Classify(err); ok {
		if f.Transient || f.Class == ClassTransient {
			return true
		}
		if f.Class.IsSecurity() || f.Class == ClassInvalid {
			return false
		}
	}
	if flarecloudflare.IsTransient(err) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ETIMEDOUT) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	return apierrors.IsTimeout(err) ||
		apierrors.IsServerTimeout(err) ||
		apierrors.IsTooManyRequests(err) ||
		apierrors.IsServiceUnavailable(err) ||
		apierrors.IsInternalError(err) ||
		apierrors.IsConflict(err)
}

// Audit collects all faults observed across multi-step verification phases so
// the highest-precedence fault deterministically drives LKG vs fail-closed
// enforcement regardless of evaluation order.
type Audit struct {
	dominant *Fault
	all      []*Fault
}

// RecordFault adds a Fault to the audit and updates Dominant according to Class severity.
func (a *Audit) RecordFault(f *Fault) {
	if f == nil || f.Class == ClassNone {
		return
	}
	a.all = append(a.all, f)
	if a.dominant == nil || Dominates(f.Class, a.dominant.Class) {
		a.dominant = f
	}
}

// RecordError classifies err and records it in the audit. Transient errors are
// promoted to ClassTransient with reason "CloudflareError" unless already
// explicitly classified with a higher-precedence security class.
func (a *Audit) RecordError(err error, defaultClass Class, defaultReason string) {
	if err == nil {
		return
	}
	if f, ok := Classify(err); ok && f.Class != ClassNone {
		if IsTransient(err) && !f.Class.IsSecurity() {
			a.RecordFault(&Fault{
				Class:     ClassTransient,
				Reason:    ReasonOf(err, "CloudflareError"),
				Message:   f.Error(),
				Transient: true,
				Cause:     err,
			})
			return
		}
		a.RecordFault(f)
		return
	}
	if IsTransient(err) {
		a.RecordFault(&Fault{
			Class:     ClassTransient,
			Reason:    "CloudflareError",
			Message:   err.Error(),
			Transient: true,
			Cause:     err,
		})
		return
	}
	class := defaultClass
	if inferred := ClassOf(err); inferred.IsSecurity() {
		class = inferred
	} else if class == ClassNone {
		class = inferred
	}
	reason := defaultReason
	if reason == "" || class.IsSecurity() {
		reason = ReasonOf(err, defaultReason)
		if reason == "" {
			reason = "Invalid"
		}
	}
	a.RecordFault(WrapMessage(class, reason, err.Error(), err))
}

// Dominant returns the highest-precedence recorded Fault, if any.
func (a *Audit) Dominant() (*Fault, bool) {
	if a.dominant == nil {
		return nil, false
	}
	return a.dominant, true
}

// HasSecurity reports whether any recorded fault is a security class.
func (a *Audit) HasSecurity() bool {
	return a.dominant != nil && a.dominant.Class.IsSecurity()
}

// Faults returns a copy of all recorded faults in observation order.
func (a *Audit) Faults() []*Fault {
	if len(a.all) == 0 {
		return nil
	}
	out := make([]*Fault, len(a.all))
	copy(out, a.all)
	return out
}

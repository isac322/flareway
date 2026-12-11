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
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	"github.com/isac322/flareway/internal/faults"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/observability"
)

// evaluateOutOfBandDrift distinguishes an out-of-band remote change at the
// already-converged generation from a legitimate Kubernetes spec edit. Under
// --drift-policy=Hold, only converged resources whose spec generation has not
// changed are held in DriftHold; spec edits proceed to Update cleanly.
func evaluateOutOfBandDrift(
	policy DriftPolicy,
	rec recorder.EventRecorder,
	latch *freshness.Latch,
	kind string,
	object client.Object,
	action string,
	remoteDesc string,
	generation int64,
	appliedGeneration int64,
	appliedAccountID string,
	accountID string,
	conditions []metav1.Condition,
	readyType string,
) (shouldHold, alreadyHeld bool, message string) {
	if policy == DriftPolicyHold {
		if held := meta.FindStatusCondition(conditions, readyType); held != nil &&
			held.Status == metav1.ConditionFalse &&
			held.Reason == "DriftHold" &&
			held.ObservedGeneration == generation &&
			appliedCheckpointCurrent(generation, appliedGeneration, appliedAccountID, accountID) {
			return true, true, ""
		}
	}
	if !appliedCheckpointCurrent(generation, appliedGeneration, appliedAccountID, accountID) ||
		!conditionTrueAtGeneration(conditions, readyType, generation) {
		return false, false, ""
	}
	verb := "overwriting with desired configuration"
	if policy == DriftPolicyHold {
		verb = "automatic overwrite held by drift policy"
	}
	message = fmt.Sprintf("%s differs from applied state; %s", remoteDesc, verb)
	if rec != nil {
		rec.Eventf(object, nil, corev1.EventTypeWarning, observability.EventReasonOutOfBandChange, action, "%s", message)
	}
	observability.ObserveDrift(kind, observability.DriftCaseMismatch)
	if policy == DriftPolicyHold {
		forgetGate(latch, kind, client.ObjectKeyFromObject(object))
		return true, false, message
	}
	return false, false, ""
}

// checkDeleteAccountMatch refuses managed remote deletion when the recorded
// provisioning account differs from the currently resolved CloudflareAccount.
func checkDeleteAccountMatch(kind, recordedAccountID, currentAccountID string) error {
	if recordedAccountID != "" && currentAccountID != "" && recordedAccountID != currentAccountID {
		return faults.New(
			faults.ClassAccountMismatch,
			"AccountMismatch",
			fmt.Sprintf("%s was provisioned under Cloudflare account %q, not current account %q; restore spec.accountRef to delete it cleanly", kind, recordedAccountID, currentAccountID),
		)
	}
	return nil
}

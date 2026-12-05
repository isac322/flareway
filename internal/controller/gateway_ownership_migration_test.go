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
	"encoding/json"
	"testing"

	jsonpatch "github.com/evanphx/json-patch/v5"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestGatewayOwnershipMigration(t *testing.T) {
	entry := func(manager string, operation metav1.ManagedFieldsOperationType, apiVersion, subresource, fields string) metav1.ManagedFieldsEntry {
		return metav1.ManagedFieldsEntry{
			Manager:     manager,
			Operation:   operation,
			APIVersion:  apiVersion,
			Subresource: subresource,
			FieldsType:  "FieldsV1",
			FieldsV1:    metav1.NewFieldsV1(fields),
		}
	}
	const (
		apply  = metav1.ManagedFieldsOperationApply
		update = metav1.ManagedFieldsOperationUpdate
	)
	statusWriter := entry("status-writer", update, "apps/v1", "status", `{"f:status":{"f:replicas":{}}}`)
	otherManager := entry("kubectl", update, "apps/v1", "", `{"f:metadata":{"f:labels":{"f:team":{}}}}`)

	tests := []struct {
		name    string
		entries []metav1.ManagedFieldsEntry
		want    []metav1.ManagedFieldsEntry // nil: no patch expected
	}{
		{
			name:    "Apply only needs no patch",
			entries: []metav1.ManagedFieldsEntry{entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:replicas":{}}}`), statusWriter},
		},
		{
			name: "Update entries of other managers and subresources are ignored",
			entries: []metav1.ManagedFieldsEntry{
				entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:replicas":{}}}`),
				entry(gatewayFieldManager, update, "apps/v1", "status", `{"f:status":{"f:observedGeneration":{}}}`),
				otherManager,
			},
		},
		{
			name:    "Create-time Update entry becomes the Apply entry",
			entries: []metav1.ManagedFieldsEntry{statusWriter, entry(gatewayFieldManager, update, "apps/v1", "", `{"f:spec":{"f:replicas":{}}}`)},
			want:    []metav1.ManagedFieldsEntry{statusWriter, entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:replicas":{}}}`)},
		},
		{
			name: "earlier Update entry folds into a later Apply entry",
			entries: []metav1.ManagedFieldsEntry{
				entry(gatewayFieldManager, update, "apps/v1", "", `{"f:spec":{"f:paused":{},"f:replicas":{}}}`),
				otherManager,
				entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:replicas":{},"f:revisionHistoryLimit":{}}}`),
			},
			want: []metav1.ManagedFieldsEntry{
				otherManager,
				entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:paused":{},"f:replicas":{},"f:revisionHistoryLimit":{}}}`),
			},
		},
		{
			name: "later Update entry folds into an earlier Apply entry",
			entries: []metav1.ManagedFieldsEntry{
				entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:replicas":{}}}`),
				statusWriter,
				entry(gatewayFieldManager, update, "apps/v1", "", `{"f:spec":{"f:paused":{}}}`),
			},
			want: []metav1.ManagedFieldsEntry{
				entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:paused":{},"f:replicas":{}}}`),
				statusWriter,
			},
		},
		{
			name: "Update entry for another API version is left alone",
			entries: []metav1.ManagedFieldsEntry{
				entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:replicas":{}}}`),
				entry(gatewayFieldManager, update, "apps/v1beta2", "", `{"f:spec":{"f:paused":{}}}`),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ops, err := gatewayOwnershipMigration(tt.entries)
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == nil {
				if ops != nil {
					t.Fatalf("expected no patch, got %v", ops)
				}
				return
			}
			got := applyManagedFieldsPatch(t, tt.entries, ops)
			wantJSON, err := json.Marshal(tt.want)
			if err != nil {
				t.Fatal(err)
			}
			gotJSON, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if !jsonpatch.Equal(gotJSON, wantJSON) {
				t.Fatalf("managedFields after patch:\n got %s\nwant %s", gotJSON, wantJSON)
			}
		})
	}

	t.Run("patch fails when an entry changed after it was read", func(t *testing.T) {
		read := []metav1.ManagedFieldsEntry{
			entry(gatewayFieldManager, update, "apps/v1", "", `{"f:spec":{"f:paused":{}}}`),
			entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:replicas":{}}}`),
		}
		ops, err := gatewayOwnershipMigration(read)
		if err != nil {
			t.Fatal(err)
		}
		live := []metav1.ManagedFieldsEntry{
			read[0],
			entry(gatewayFieldManager, apply, "apps/v1", "", `{"f:spec":{"f:minReadySeconds":{}}}`),
		}
		document := managedFieldsDocument(t, live)
		patch := mustDecodePatch(t, ops)
		if _, err := patch.Apply(document); err == nil {
			t.Fatal("expected the patch test operations to reject an Apply entry that changed after the read")
		}
	})
}

func managedFieldsDocument(t *testing.T, entries []metav1.ManagedFieldsEntry) []byte {
	t.Helper()
	document, err := json.Marshal(map[string]any{"metadata": map[string]any{"managedFields": entries}})
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func mustDecodePatch(t *testing.T, ops []map[string]any) jsonpatch.Patch {
	t.Helper()
	raw, err := json.Marshal(ops)
	if err != nil {
		t.Fatal(err)
	}
	patch, err := jsonpatch.DecodePatch(raw)
	if err != nil {
		t.Fatal(err)
	}
	return patch
}

func applyManagedFieldsPatch(t *testing.T, entries []metav1.ManagedFieldsEntry, ops []map[string]any) []metav1.ManagedFieldsEntry {
	t.Helper()
	patched, err := mustDecodePatch(t, ops).Apply(managedFieldsDocument(t, entries))
	if err != nil {
		t.Fatalf("apply migration patch: %v", err)
	}
	var object struct {
		Metadata struct {
			ManagedFields []metav1.ManagedFieldsEntry `json:"managedFields"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(patched, &object); err != nil {
		t.Fatal(err)
	}
	return object.Metadata.ManagedFields
}

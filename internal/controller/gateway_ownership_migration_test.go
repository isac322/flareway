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
	"reflect"
	"testing"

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
			before := managedFieldsJSON(t, tt.entries)
			got, err := gatewayOwnershipMigration(tt.entries)
			if err != nil {
				t.Fatal(err)
			}
			if after := managedFieldsJSON(t, tt.entries); !reflect.DeepEqual(after, before) {
				t.Fatalf("migration mutated its input:\n got %v\nwant %v", after, before)
			}
			if tt.want == nil {
				if got != nil {
					t.Fatalf("expected no migration, got %v", got)
				}
				return
			}
			if gotJSON, wantJSON := managedFieldsJSON(t, got), managedFieldsJSON(t, tt.want); !reflect.DeepEqual(gotJSON, wantJSON) {
				t.Fatalf("migrated managedFields:\n got %v\nwant %v", gotJSON, wantJSON)
			}
		})
	}
}

// managedFieldsJSON decodes entries into generic JSON so field sets compare by
// content rather than by byte layout.
func managedFieldsJSON(t *testing.T, entries []metav1.ManagedFieldsEntry) any {
	t.Helper()
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

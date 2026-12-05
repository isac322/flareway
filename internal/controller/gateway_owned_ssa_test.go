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
	"context"
	"encoding/json"
	"fmt"
	"time"

	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
)

var _ = ginkgo.Describe("Gateway-owned object field ownership", func() {
	var namespaceName, configName, className string
	var gatewayKey, deploymentKey types.NamespacedName

	schedulingToleration := corev1.Toleration{
		Key:      "flareway.test/dedicated",
		Operator: corev1.TolerationOpEqual,
		Value:    "gateway",
		Effect:   corev1.TaintEffectNoSchedule,
	}
	const schedulingNodeLabel = "flareway.test/pool"

	ginkgo.BeforeEach(func() {
		fixtureID := fixtureCounter.Add(1)
		namespaceName = fmt.Sprintf("gateway-owned-ssa-%d", fixtureID)
		configName = fmt.Sprintf("owned-ssa-%d", fixtureID)
		className = fmt.Sprintf("owned-ssa-%d", fixtureID)
		gatewayKey = types.NamespacedName{Namespace: namespaceName, Name: "gateway"}
		deploymentKey = types.NamespacedName{Namespace: namespaceName, Name: "flareway-gw-gateway"}
		gomega.Expect(client.IgnoreAlreadyExists(testClient.Create(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: dataplane.DefaultOperatorNamespace}}))).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespaceName}})).To(gomega.Succeed())
	})

	ginkgo.AfterEach(func() {
		gomega.Expect(client.IgnoreNotFound(testClient.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespaceName}}))).To(gomega.Succeed())
		gomega.Expect(client.IgnoreNotFound(testClient.Delete(context.Background(), &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: className}}))).To(gomega.Succeed())
		gomega.Expect(client.IgnoreNotFound(testClient.Delete(context.Background(), &v1alpha1.GatewayClassConfig{ObjectMeta: metav1.ObjectMeta{Name: configName}}))).To(gomega.Succeed())
	})

	setScheduling := func(scheduling v1alpha1.DataplaneSchedulingSpec) {
		gomega.Eventually(func() error {
			var config v1alpha1.GatewayClassConfig
			if err := testClient.Get(testContext, types.NamespacedName{Name: configName}, &config); err != nil {
				return err
			}
			config.Spec.Scheduling = scheduling
			return testClient.Update(testContext, &config)
		}).WithTimeout(5 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	}

	withScheduling := v1alpha1.DataplaneSchedulingSpec{
		NodeSelector: map[string]string{schedulingNodeLabel: "edge"},
		Tolerations:  []corev1.Toleration{schedulingToleration},
	}

	expectDeploymentScheduling := func(present bool) {
		gomega.Eventually(func(g gomega.Gomega) {
			var deployment appsv1.Deployment
			g.Expect(testClient.Get(testContext, deploymentKey, &deployment)).To(gomega.Succeed())
			pod := deployment.Spec.Template.Spec
			if present {
				g.Expect(pod.Tolerations).To(gomega.ContainElement(schedulingToleration))
				g.Expect(pod.NodeSelector).To(gomega.HaveKeyWithValue(schedulingNodeLabel, "edge"))
			} else {
				g.Expect(pod.Tolerations).NotTo(gomega.ContainElement(schedulingToleration))
				g.Expect(pod.NodeSelector).NotTo(gomega.HaveKey(schedulingNodeLabel))
			}
		}).WithTimeout(30 * time.Second).WithPolling(250 * time.Millisecond).Should(gomega.Succeed())
	}

	gatewayManagerEntries := func(object client.Object, operation metav1.ManagedFieldsOperationType) []metav1.ManagedFieldsEntry {
		var entries []metav1.ManagedFieldsEntry
		for _, entry := range object.GetManagedFields() {
			if entry.Manager == gatewayFieldManager && entry.Operation == operation && entry.Subresource == "" {
				entries = append(entries, entry)
			}
		}
		return entries
	}

	waitForCachedResourceVersion := func(object client.Object) {
		gomega.Eventually(func(g gomega.Gomega) {
			cached := object.DeepCopyObject().(client.Object)
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(object), cached)).To(gomega.Succeed())
			g.Expect(cached.GetResourceVersion()).To(gomega.Equal(object.GetResourceVersion()))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	}

	createClassAndGateway := func(scheduling v1alpha1.DataplaneSchedulingSpec) {
		config := conformanceConfig(configName, corev1.ServiceTypeClusterIP)
		config.Spec.Scheduling = scheduling
		gomega.Expect(testClient.Create(testContext, config)).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, gatewayClass(className, configName))).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, httpGateway(gatewayKey, className))).To(gomega.Succeed())
	}

	ginkgo.It("removes scheduling fields the dataplane Deployment was created with", func() {
		createClassAndGateway(withScheduling)
		expectDeploymentScheduling(true)

		gomega.Eventually(func(g gomega.Gomega) {
			var deployment appsv1.Deployment
			g.Expect(testClient.Get(testContext, deploymentKey, &deployment)).To(gomega.Succeed())
			g.Expect(gatewayManagerEntries(&deployment, metav1.ManagedFieldsOperationUpdate)).To(gomega.BeEmpty())
			g.Expect(gatewayManagerEntries(&deployment, metav1.ManagedFieldsOperationApply)).To(gomega.HaveLen(1))
		}).WithTimeout(10 * time.Second).WithPolling(250 * time.Millisecond).Should(gomega.Succeed())

		setScheduling(v1alpha1.DataplaneSchedulingSpec{})
		expectDeploymentScheduling(false)
	})

	ginkgo.It("folds the Create-time entry an earlier controller left beside its Apply entry", func() {
		createClassAndGateway(v1alpha1.DataplaneSchedulingSpec{})

		// Reshape the converged Deployment into what an earlier controller left
		// behind: a Create-time Update entry alongside the Apply entry.
		gomega.Eventually(func(g gomega.Gomega) {
			var deployment appsv1.Deployment
			g.Expect(testClient.Get(testContext, deploymentKey, &deployment)).To(gomega.Succeed())
			applied := gatewayManagerEntries(&deployment, metav1.ManagedFieldsOperationApply)
			g.Expect(applied).To(gomega.HaveLen(1))
			legacyUpdate := *applied[0].DeepCopy()
			legacyUpdate.Operation = metav1.ManagedFieldsOperationUpdate
			patch, err := json.Marshal([]map[string]any{
				{"op": "replace", "path": "/metadata/managedFields", "value": append(deployment.ManagedFields, legacyUpdate)},
				{"op": "replace", "path": "/metadata/resourceVersion", "value": deployment.ResourceVersion},
			})
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(testClient.Patch(testContext, &deployment, client.RawPatch(types.JSONPatchType, patch))).To(gomega.Succeed())
			g.Expect(gatewayManagerEntries(&deployment, metav1.ManagedFieldsOperationUpdate)).To(gomega.HaveLen(1))
		}).WithTimeout(30 * time.Second).WithPolling(250 * time.Millisecond).Should(gomega.Succeed())

		setScheduling(withScheduling)
		expectDeploymentScheduling(true)
		setScheduling(v1alpha1.DataplaneSchedulingSpec{})
		expectDeploymentScheduling(false)

		var deployment appsv1.Deployment
		gomega.Expect(testClient.Get(testContext, deploymentKey, &deployment)).To(gomega.Succeed())
		gomega.Expect(gatewayManagerEntries(&deployment, metav1.ManagedFieldsOperationUpdate)).To(gomega.BeEmpty(), "earlier-controller Update entry must be folded into the Apply entry")
		gomega.Expect(gatewayManagerEntries(&deployment, metav1.ManagedFieldsOperationApply)).To(gomega.HaveLen(1))
	})

	ginkgo.It("migrates a stale Create-time entry without dropping concurrent status ownership", func() {
		current, _ := deploymentDataplaneObjects(namespaceName, "dataplane")
		deployment := current.(*appsv1.Deployment)
		gomega.Expect(testClient.Create(testContext, deployment, client.FieldOwner(gatewayFieldManager))).To(gomega.Succeed())
		gomega.Expect(gatewayManagerEntries(deployment, metav1.ManagedFieldsOperationUpdate)).To(gomega.HaveLen(1))

		// Keep the Create-time view, then let another manager write status: the
		// live object gains a resourceVersion and a status managedFields entry
		// the stale copy does not know about.
		stale := deployment.DeepCopy()
		deployment.Status.ObservedGeneration = 1
		gomega.Expect(testClient.Status().Update(testContext, deployment, client.FieldOwner("status-writer"))).To(gomega.Succeed())
		gomega.Expect(deployment.ResourceVersion).NotTo(gomega.Equal(stale.ResourceVersion))
		// The migration re-reads through the manager cache after its first
		// patch conflicts; let the cache observe the status write first.
		waitForCachedResourceVersion(deployment)

		gomega.Expect(migrateGatewayCreateOwnership(testContext, testClient, stale)).To(gomega.Succeed())

		var migrated appsv1.Deployment
		gomega.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(deployment), &migrated)).To(gomega.Succeed())
		gomega.Expect(gatewayManagerEntries(&migrated, metav1.ManagedFieldsOperationApply)).To(gomega.HaveLen(1))
		gomega.Expect(gatewayManagerEntries(&migrated, metav1.ManagedFieldsOperationUpdate)).To(gomega.BeEmpty())
		var statusEntries []metav1.ManagedFieldsEntry
		for _, entry := range migrated.ManagedFields {
			if entry.Manager == "status-writer" && entry.Subresource == "status" {
				statusEntries = append(statusEntries, entry)
			}
		}
		gomega.Expect(statusEntries).To(gomega.HaveLen(1), "the other manager's status entry must survive the migration")
	})

	ginkgo.It("does not migrate an object whose controller changed after it was verified", func() {
		current, _ := deploymentDataplaneObjects(namespaceName, "dataplane")
		deployment := current.(*appsv1.Deployment)
		isController := true
		deployment.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: gatewayv1.GroupVersion.String(), Kind: "Gateway", Name: "verified", UID: "verified-uid", Controller: &isController,
		}}
		gomega.Expect(testClient.Create(testContext, deployment, client.FieldOwner(gatewayFieldManager))).To(gomega.Succeed())
		verified := deployment.DeepCopy()

		// Another writer hands the object to a different controller after the
		// reconciler verified it, so the migration's write conflicts and the
		// re-read shows the new controller.
		deployment.OwnerReferences[0].Name = "replacement"
		deployment.OwnerReferences[0].UID = "replacement-uid"
		gomega.Expect(testClient.Update(testContext, deployment, client.FieldOwner("other-writer"))).To(gomega.Succeed())
		waitForCachedResourceVersion(deployment)

		err := migrateGatewayCreateOwnership(testContext, testClient, verified)
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("changed identity or controller")))
		gomega.Expect(isDataplaneRejection(err)).To(gomega.BeFalse())

		var live appsv1.Deployment
		gomega.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(deployment), &live)).To(gomega.Succeed())
		gomega.Expect(gatewayManagerEntries(&live, metav1.ManagedFieldsOperationUpdate)).To(gomega.HaveLen(1), "the re-owned object must keep its managedFields")
		gomega.Expect(gatewayManagerEntries(&live, metav1.ManagedFieldsOperationApply)).To(gomega.BeEmpty())
	})

	ginkgo.It("fails a migration whose saved object no longer has the verified controller", func() {
		current, _ := deploymentDataplaneObjects(namespaceName, "dataplane")
		deployment := current.(*appsv1.Deployment)
		isController := true
		deployment.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: gatewayv1.GroupVersion.String(), Kind: "Gateway", Name: "verified", UID: "verified-uid", Controller: &isController,
		}}
		gomega.Expect(testClient.Create(testContext, deployment, client.FieldOwner(gatewayFieldManager))).To(gomega.Succeed())

		// Mutating admission can change the object a successful patch saves;
		// the caller must not continue with a version owned by someone else.
		admission := &controllerRewritingClient{Client: testClient, uid: "admission-uid"}
		err := migrateGatewayCreateOwnership(testContext, admission, deployment)
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("changed identity or controller")))
		gomega.Expect(isDataplaneRejection(err)).To(gomega.BeFalse())
	})

	ginkgo.It("leaves a created object Apply-owned on the first reconcile", func() {
		gateway := httpGateway(gatewayKey, className)
		gomega.Expect(testClient.Create(testContext, gateway)).To(gomega.Succeed())

		_, desired := configMapDataplaneObjects(namespaceName, "dataplane")
		gomega.Expect(reconcileGatewayOwnedObject(testContext, testClient, testClient.Scheme(), gateway, desired)).To(gomega.Succeed())

		var created corev1.ConfigMap
		gomega.Expect(testAPIReader.Get(testContext, client.ObjectKeyFromObject(desired), &created)).To(gomega.Succeed())
		gomega.Expect(created.Data).To(gomega.Equal(map[string]string{"desired": "value"}))
		gomega.Expect(gatewayManagerEntries(&created, metav1.ManagedFieldsOperationApply)).To(gomega.HaveLen(1))
		gomega.Expect(gatewayManagerEntries(&created, metav1.ManagedFieldsOperationUpdate)).To(gomega.BeEmpty())
	})
})

// controllerRewritingClient stands in for mutating admission: after a
// successful patch it rewrites the controller UID of the returned object.
type controllerRewritingClient struct {
	client.Client
	uid types.UID
}

func (c *controllerRewritingClient) Patch(ctx context.Context, object client.Object, patch client.Patch, options ...client.PatchOption) error {
	if err := c.Client.Patch(ctx, object, patch, options...); err != nil {
		return err
	}
	references := object.GetOwnerReferences()
	for i := range references {
		references[i].UID = c.uid
	}
	object.SetOwnerReferences(references)
	return nil
}

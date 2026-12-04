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

package sweep

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/observability"
	"github.com/isac322/flareway/test/cfstub"
)

// The production factory gives the sweep its own Cloudflare budget: a sweep
// pass completes even when the account's reconciler budget is exhausted.
func TestSweepDoesNotDrawOnReconcilerBudget(t *testing.T) {
	t.Parallel()

	stub := cfstub.New(t)
	exhausted := rate.NewLimiter(0, 0)
	fixture := newDNSProbeFixture(t, dnsProbeConfig{objects: []client.Object{probeAccount([]string{"*"})}})
	sweeper := NewAccountSweeper(AccountSweeperOptions{
		AccountName:       probeAccountName,
		AccountID:         "account-1",
		Token:             "token",
		Factory:           flarecloudflare.NewFactory(logr.Discard(), flarecloudflare.WithBaseURL(stub.URL), flarecloudflare.WithLimiter(exhausted)),
		Client:            fixture.kube,
		APIReader:         fixture.kube,
		OperatorNamespace: probeOperatorNamespace,
		RateLimit:         1e9,
		RateBurst:         1,
		Logger:            logr.Discard(),
	})

	if _, result, err := sweeper.RunTargetOnce(context.Background(), accessApplicationTarget()); result != observability.SweepResultOK || err != nil {
		t.Fatalf("RunTargetOnce() result = %q, err = %v; want ok on the sweep's own budget", result, err)
	}
	if len(stub.Journal()) == 0 {
		t.Fatal("sweep pass sent no Cloudflare requests")
	}
}

// Several CloudflareAccount objects can name the same Cloudflare account.
// Their sweeps share one budget, so together they never exceed the sweep's
// share of that account's limit; a different account keeps its own budget.
func TestSweepBudgetIsSharedPerCloudflareAccount(t *testing.T) {
	t.Parallel()

	stub := cfstub.New(t)
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	readyAccount := func(name, accountID string) *v1alpha1.CloudflareAccount {
		return &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: accountID,
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Namespace: probeOperatorNamespace, Name: "cloudflare-token", Key: "token",
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue},
			}},
		}
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(
		readyAccount("first", "account-1"),
		readyAccount("second", "account-1"),
		readyAccount("other", "account-2"),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: probeOperatorNamespace, Name: "cloudflare-token"},
			Data:       map[string][]byte{"token": []byte("token")},
		},
	).Build()
	worker := NewSweeper(SweeperOptions{
		Client:    kube,
		APIReader: kube,
		CloudflareFactory: flarecloudflare.NewFactory(logr.Discard(),
			flarecloudflare.WithBaseURL(stub.URL),
			flarecloudflare.WithRequestOptions(option.WithMaxRetries(0)),
		),
		Targets:           []TargetDescriptor{},
		Logger:            logr.Discard(),
		OperatorNamespace: probeOperatorNamespace,
		// One request per hour: the burst admits a single request per budget.
		SweepRateLimit: 1.0 / 3600,
		SweepRateBurst: 1,
	})
	worker.reconcileAccounts(context.Background())
	runners := make(map[string]*AccountSweeper, len(worker.accounts))
	for name, runner := range worker.accounts {
		runners[name] = runner
	}
	worker.stopAll()

	listOnce := TargetDescriptor{Kind: "CloudflareTunnel", SweepFunc: func(ctx context.Context, runner *AccountSweeper) ([]DriftItem, error) {
		api, wait := runner.remote()
		if err := wait(ctx); err != nil {
			return nil, err
		}
		if _, err := api.ListTunnels(ctx, flarecloudflare.TunnelListOptions{}); err != nil {
			return nil, err
		}
		return []DriftItem{}, nil
	}}
	run := func(name string) error {
		runner := runners[name]
		if runner == nil {
			t.Fatalf("ready account %q did not start a sweeper", name)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _, err := runner.RunTargetOnce(ctx, listOnce)
		return err
	}

	if err := run("first"); err != nil {
		t.Fatalf("first sweep on account-1 = %v, want it admitted", err)
	}
	if err := run("second"); !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
		t.Fatalf("second sweep on account-1 = %v, want it paced by the budget the first one spent", err)
	}
	if err := run("other"); err != nil {
		t.Fatalf("sweep on account-2 = %v, want its own budget", err)
	}
}

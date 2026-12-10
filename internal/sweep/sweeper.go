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
	"sync"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
)

const (
	// defaultSweepRateLimit is the dedicated request budget per Cloudflare
	// account. Together with the reconciler budget (3.5 req/s) it stays
	// within the Cloudflare account limit of 4.0 req/s.
	defaultSweepRateLimit = 0.5
	defaultSweepRateBurst = 1
	// defaultEventBuffer bounds the wakeup channel. A full buffer drops the
	// event, not the invalidation — the latch is the source of truth.
	defaultEventBuffer = 256
	// defaultAccountSyncInterval is how often the CloudflareAccount list is
	// re-read to start/stop per-account sweepers.
	defaultAccountSyncInterval = 30 * time.Second
)

// SweeperOptions carries the dependencies NewSweeper needs.
type SweeperOptions struct {
	// Client is the manager's cached client. CloudflareAccount, token
	// Secrets, and every swept CR kind are read through it — never through
	// APIReader — because they are already watched and the sweep is a
	// periodic job that tolerates cache lag.
	Client client.Client
	// APIReader is retained for the optional orphan-cleanup path (spec
	// defect #14): destructive verification must bypass the cache.
	APIReader client.Reader
	Scheme    *runtime.Scheme
	// CloudflareFactory builds account-scoped remote clients. When it also
	// implements sweepClientFactory the returned client is paced by the
	// sweep limiter directly.
	CloudflareFactory flarecloudflare.ClientFactory
	// Invalidator closes the desired-hash gate for drifted objects. It may
	// be nil while the gate implementation is unwired; events are still
	// emitted.
	Invalidator Invalidator
	Policy      freshness.Policy
	Logger      logr.Logger
	// OperatorNamespace hosts the cluster-local ownership key Secret.
	OperatorNamespace string
	// SweepRateLimit is the dedicated request budget in req/s, shared by
	// every sweeper for the same Cloudflare account ID.
	SweepRateLimit float64
	// SweepRateBurst is the limiter burst.
	SweepRateBurst int
	// EventBufferSize bounds Events(); default 256.
	EventBufferSize int
	// AccountSyncInterval overrides the 30s account re-list period (tests).
	AccountSyncInterval time.Duration
	// ControllerGroups selects the production controller groups when Targets
	// is nil. A non-nil empty Targets slice always wins and starts no loops.
	ControllerGroups *ControllerGroups
	// Targets overrides the default target registry (tests).
	Targets []TargetDescriptor
}

// Sweeper discovers CloudflareAccounts and runs one AccountSweeper per
// ready account. It is a leader-elected runnable: only the active leader
// replica executes it.
type Sweeper struct {
	client            client.Client
	apiReader         client.Reader
	scheme            *runtime.Scheme
	cloudflareFactory flarecloudflare.ClientFactory
	invalidator       Invalidator
	policy            freshness.Policy
	logger            logr.Logger
	operatorNamespace string
	rateLimit         float64
	rateBurst         int
	accountSync       time.Duration
	targets           []TargetDescriptor
	eventBufferSize   int

	subsMu   sync.RWMutex
	kindSubs map[string][]chan event.GenericEvent
	allSubs  []chan event.GenericEvent

	mu       sync.Mutex
	accounts map[string]*AccountSweeper
	// limiters holds the sweep budget per Cloudflare account ID.
	limiters map[string]*rate.Limiter
	// cooldowns shares per-account HTTP 429 cooldown state across sibling
	// CloudflareAccount CRs targeting the same Cloudflare account ID.
	cooldowns map[string]*sweepCooldown
}

var _ manager.Runnable = (*Sweeper)(nil)
var _ manager.LeaderElectionRunnable = (*Sweeper)(nil)

// NewSweeper constructs the production sweep worker.
func NewSweeper(opts SweeperOptions) *Sweeper {
	if opts.SweepRateLimit <= 0 {
		opts.SweepRateLimit = defaultSweepRateLimit
	}
	if opts.SweepRateBurst <= 0 {
		opts.SweepRateBurst = defaultSweepRateBurst
	}
	if opts.EventBufferSize <= 0 {
		opts.EventBufferSize = defaultEventBuffer
	}
	if opts.AccountSyncInterval <= 0 {
		opts.AccountSyncInterval = defaultAccountSyncInterval
	}
	if opts.OperatorNamespace == "" {
		opts.OperatorNamespace = dataplane.DefaultOperatorNamespace
	}
	if opts.Targets == nil {
		if opts.ControllerGroups == nil {
			opts.Targets = defaultTargets()
		} else {
			opts.Targets = targetsForGroups(*opts.ControllerGroups)
		}
	}
	return &Sweeper{
		client:            opts.Client,
		apiReader:         opts.APIReader,
		scheme:            opts.Scheme,
		cloudflareFactory: opts.CloudflareFactory,
		invalidator:       opts.Invalidator,
		policy:            opts.Policy,
		logger:            opts.Logger.WithName("sweeper"),
		operatorNamespace: opts.OperatorNamespace,
		rateLimit:         opts.SweepRateLimit,
		rateBurst:         opts.SweepRateBurst,
		accountSync:       opts.AccountSyncInterval,
		targets:           opts.Targets,
		eventBufferSize:   opts.EventBufferSize,
		kindSubs:          make(map[string][]chan event.GenericEvent),
		accounts:          make(map[string]*AccountSweeper),
		limiters:          make(map[string]*rate.Limiter),
		cooldowns:         make(map[string]*sweepCooldown),
	}
}

// Events returns a stream of all GenericEvents regardless of kind. Prefer
// EventsForKind so unrelated controllers do not compete over a single channel.
func (s *Sweeper) Events() <-chan event.GenericEvent {
	ch := make(chan event.GenericEvent, s.eventBufferSize)
	s.subsMu.Lock()
	s.allSubs = append(s.allSubs, ch)
	s.subsMu.Unlock()
	return ch
}

// EventsForKind returns a dedicated buffered channel that receives a copy of
// every drift GenericEvent emitted for TargetKind == kind. Multiple
// controllers (for example CloudflareTunnelReconciler and GatewayReconciler)
// may subscribe to the same kind without competing or starving each other,
// and unrelated kinds never steal events.
//
// The channel is a fast-wakeup optimization only. Sends never block: a full
// buffer drops the event and the item is re-emitted on the next pass while
// the Invalidator latch keeps the gate closed. Losing an event can delay a
// reconcile to the latch/TTL path; it can never lose the invalidation.
func (s *Sweeper) EventsForKind(kind string) <-chan event.GenericEvent {
	ch := make(chan event.GenericEvent, s.eventBufferSize)
	s.subsMu.Lock()
	s.kindSubs[kind] = append(s.kindSubs[kind], ch)
	s.subsMu.Unlock()
	return ch
}

func (s *Sweeper) dispatchEvent(targetKind string, object *unstructured.Unstructured) {
	s.subsMu.RLock()
	kindReceivers := s.kindSubs[targetKind]
	allReceivers := s.allSubs
	receivers := make([]chan event.GenericEvent, 0, len(kindReceivers)+len(allReceivers))
	receivers = append(receivers, kindReceivers...)
	receivers = append(receivers, allReceivers...)
	s.subsMu.RUnlock()

	for _, ch := range receivers {
		ev := event.GenericEvent{Object: object.DeepCopy()}
		select {
		case ch <- ev:
		default:
			s.logger.V(1).Info("sweep event buffer full; deferring wakeup to next pass",
				"kind", targetKind, "key", object.GetNamespace()+"/"+object.GetName())
		}
	}
}

// Start is invoked by the manager on the elected leader only.
func (s *Sweeper) Start(ctx context.Context) error {
	s.logger.Info("starting leader-elected sweep worker", "rateLimit", s.rateLimit, "rateBurst", s.rateBurst)
	defer s.stopAll()

	s.reconcileAccounts(ctx)
	ticker := time.NewTicker(s.accountSync)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.logger.Info("stopping sweep worker")
			return nil
		case <-ticker.C:
			s.reconcileAccounts(ctx)
		}
	}
}

// NeedLeaderElection restricts the worker to the leader replica, matching
// the internal/xds/server precedent.
func (s *Sweeper) NeedLeaderElection() bool {
	return true
}

// reconcileAccounts starts an AccountSweeper for every ready account and
// stops sweepers whose account disappeared or lost readiness.
func (s *Sweeper) reconcileAccounts(ctx context.Context) {
	var accountList v1alpha1.CloudflareAccountList
	if err := s.client.List(ctx, &accountList); err != nil {
		s.logger.Error(err, "failed to list CloudflareAccounts for sweep")
		return
	}

	active := make(map[string]struct{}, len(accountList.Items))
	for i := range accountList.Items {
		account := &accountList.Items[i]
		if !isAccountReadyForSweep(account) {
			continue
		}
		active[account.Name] = struct{}{}
		s.ensureAccountSweeper(ctx, account)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for name, sweeper := range s.accounts {
		if _, ok := active[name]; !ok {
			s.logger.Info("stopping sweeper for removed or unready account", "account", name)
			sweeper.Stop()
			delete(s.accounts, name)
		}
	}
	inUse := make(map[string]struct{}, len(s.accounts))
	for _, sweeper := range s.accounts {
		inUse[sweeper.accountID] = struct{}{}
	}
	for accountID := range s.limiters {
		if _, ok := inUse[accountID]; !ok {
			delete(s.limiters, accountID)
		}
	}
}

func (s *Sweeper) ensureAccountSweeper(ctx context.Context, account *v1alpha1.CloudflareAccount) {
	token, secretRV, err := s.resolveAccountToken(ctx, account)
	if err != nil {
		s.stopAccountSweeper(account.Name)
		s.logger.Info("cannot start sweeper for account: token resolution failed", "account", account.Name, "error", err.Error())
		return
	}
	if !secretRevisionVerified(account, secretRV) {
		s.stopAccountSweeper(account.Name)
		s.logger.Info("deferring sweeper until CloudflareAccount verifies current Secret revision", "account", account.Name)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.accounts[account.Name]; ok {
		if existing.token == token && existing.accountID == account.Spec.AccountID {
			return
		}
		s.logger.Info("restarting sweeper for account after token or account change", "account", account.Name)
		existing.Stop()
		delete(s.accounts, account.Name)
	}
	// Every sweeper for the same Cloudflare account shares one budget and 429
	// cooldown, so sibling CloudflareAccount objects naming that account
	// honor account-wide rate limits and backoff together.
	limiter := s.limiters[account.Spec.AccountID]
	if limiter == nil {
		limiter = rate.NewLimiter(rate.Limit(s.rateLimit), s.rateBurst)
		s.limiters[account.Spec.AccountID] = limiter
	}
	cooldown := s.cooldowns[account.Spec.AccountID]
	if cooldown == nil {
		cooldown = newSweepCooldown()
		s.cooldowns[account.Spec.AccountID] = cooldown
	}

	accountSweeper := NewAccountSweeper(AccountSweeperOptions{
		AccountName:       account.Name,
		AccountID:         account.Spec.AccountID,
		Token:             token,
		Factory:           s.cloudflareFactory,
		Client:            s.client,
		APIReader:         s.apiReader,
		Invalidator:       s.invalidator,
		Policy:            s.policy,
		OperatorNamespace: s.operatorNamespace,
		Limiter:           limiter,
		Cooldown:          cooldown,
		Targets:           s.targets,
		EventSink:         s.dispatchEvent,
		Logger:            s.logger.WithValues("account", account.Name),
	})
	s.accounts[account.Name] = accountSweeper
	accountSweeper.Start(ctx)
}

func (s *Sweeper) stopAccountSweeper(accountName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.accounts[accountName]; ok {
		existing.Stop()
		delete(s.accounts, accountName)
	}
}

// resolveAccountToken reads the API token Secret and its metadata.resourceVersion
// through the cached client.
func (s *Sweeper) resolveAccountToken(ctx context.Context, account *v1alpha1.CloudflareAccount) (string, string, error) {
	ref := account.Spec.Credentials.APITokenSecretRef
	var secret corev1.Secret
	if err := s.client.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &secret); err != nil {
		return "", "", err
	}
	key := ref.Key
	if key == "" {
		key = "token"
	}
	value := secret.Data[key]
	if len(value) == 0 {
		return "", "", apierrors.NewNotFound(corev1.Resource("secretKey"), key)
	}
	return string(value), secret.ResourceVersion, nil
}

// secretRevisionVerified reports whether CloudflareAccount.status.verified
// already covers the live Secret resourceVersion. When Generation > 0 and
// the Secret carries a resourceVersion, an unverified or stale Secret revision
// keeps the sweeper stopped until CloudflareAccountReconciler verifies it.
func secretRevisionVerified(account *v1alpha1.CloudflareAccount, secretRV string) bool {
	if account == nil {
		return false
	}
	if account.Status.Verified.SecretResourceVersion != "" {
		return secretRV == account.Status.Verified.SecretResourceVersion
	}
	if account.Generation > 0 && secretRV != "" {
		return false
	}
	return true
}

// isAccountReadyForSweep requires both Accepted and CredentialsValid at the
// current generation, and matching verified account identity when recorded.
func isAccountReadyForSweep(account *v1alpha1.CloudflareAccount) bool {
	var accepted, credentialsValid bool
	for _, condition := range account.Status.Conditions {
		switch condition.Type {
		case v1alpha1.CloudflareAccountConditionAccepted:
			accepted = condition.Status == metav1.ConditionTrue && condition.ObservedGeneration == account.Generation
		case v1alpha1.CloudflareAccountConditionCredentialsValid:
			credentialsValid = condition.Status == metav1.ConditionTrue && condition.ObservedGeneration == account.Generation
		}
	}
	if !accepted || !credentialsValid {
		return false
	}
	if account.Status.Verified.AccountID != "" && account.Status.Verified.AccountID != account.Spec.AccountID {
		return false
	}
	return true
}

// stopAll terminates every account sweeper and waits for their goroutines.
func (s *Sweeper) stopAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, sweeper := range s.accounts {
		sweeper.Stop()
		delete(s.accounts, name)
	}
	clear(s.limiters)
}

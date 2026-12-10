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

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/isac322/flareway/internal/xds/translator"
)

type orderedSnapshot struct {
	snapshot            cachev3.ResourceSnapshot
	clusterVersions     map[string]string
	rawEndpointVersions map[string]string
	targetEndpointVer   map[string]string
	typeFingerprints    map[string]string
}

type openDeltaWatch struct {
	id      int64
	request *cachev3.DeltaRequest
	sub     cachev3.Subscription
}

type provisionalEndpointRecord struct {
	version string
	target  string
}

type inFlightDeltaBatch struct {
	resources map[string]string
	removed   map[string]struct{}
}

type rejectedDeltaBatch struct {
	members map[string]string
}

type typeRejectionState struct {
	pending map[string]inFlightDeltaBatch
	batches []*rejectedDeltaBatch
	replay  map[string]struct{}
}

func newTypeRejectionState() *typeRejectionState {
	return &typeRejectionState{
		pending: make(map[string]inFlightDeltaBatch),
		replay:  make(map[string]struct{}),
	}
}

func (rs *typeRejectionState) rejectedVersion(name string) (string, bool) {
	for _, batch := range rs.batches {
		if ver, ok := batch.members[name]; ok {
			return ver, true
		}
	}
	return "", false
}

func (rs *typeRejectionState) recordNACK(sent map[string]string) {
	if len(sent) == 0 {
		return
	}
	merged := maps.Clone(sent)
	kept := make([]*rejectedDeltaBatch, 0, len(rs.batches)+1)
	for _, batch := range rs.batches {
		overlaps := false
		for name := range sent {
			if _, ok := batch.members[name]; ok {
				overlaps = true
				break
			}
		}
		if !overlaps {
			kept = append(kept, batch)
			continue
		}
		for name, ver := range batch.members {
			if _, replaced := sent[name]; !replaced {
				merged[name] = ver
			}
		}
	}
	kept = append(kept, &rejectedDeltaBatch{members: merged})
	rs.batches = kept
	for name := range sent {
		delete(rs.replay, name)
	}
}

func (rs *typeRejectionState) recordACK(sent inFlightDeltaBatch) {
	kept := make([]*rejectedDeltaBatch, 0, len(rs.batches))
	for _, batch := range rs.batches {
		touched := false
		for name := range sent.resources {
			if _, ok := batch.members[name]; ok {
				delete(batch.members, name)
				touched = true
			}
		}
		for name := range sent.removed {
			if _, ok := batch.members[name]; ok {
				delete(batch.members, name)
				touched = true
			}
		}
		if !touched {
			kept = append(kept, batch)
			continue
		}
		for name := range batch.members {
			rs.replay[name] = struct{}{}
		}
	}
	rs.batches = kept
}

func (rs *typeRejectionState) handleUnsubscribe(names []string) {
	if len(names) == 0 {
		return
	}
	removedSet := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name == "" {
			continue
		}
		removedSet[name] = struct{}{}
		delete(rs.replay, name)
	}
	if len(removedSet) == 0 {
		return
	}
	kept := make([]*rejectedDeltaBatch, 0, len(rs.batches))
	for _, batch := range rs.batches {
		touched := false
		for name := range removedSet {
			if _, ok := batch.members[name]; ok {
				delete(batch.members, name)
				touched = true
			}
		}
		if !touched {
			kept = append(kept, batch)
			continue
		}
		for name := range batch.members {
			rs.replay[name] = struct{}{}
		}
	}
	rs.batches = kept
}

func (rs *typeRejectionState) prune(resources map[string]cachetypes.Resource, isWildcard bool, subscribed map[string]struct{}, pendingRemoval map[string]struct{}) {
	inScope := func(name string) bool {
		if _, ok := resources[name]; !ok {
			return false
		}
		if !isWildcard {
			_, ok := subscribed[name]
			return ok
		}
		return true
	}
	for name := range rs.replay {
		if !inScope(name) {
			delete(rs.replay, name)
		}
	}
	kept := make([]*rejectedDeltaBatch, 0, len(rs.batches))
	for _, batch := range rs.batches {
		touched := false
		for name := range batch.members {
			if _, removing := pendingRemoval[name]; removing {
				continue
			}
			if !inScope(name) {
				delete(batch.members, name)
				touched = true
			}
		}
		if len(batch.members) == 0 {
			continue
		}
		if touched {
			for name := range batch.members {
				rs.replay[name] = struct{}{}
			}
			continue
		}
		kept = append(kept, batch)
	}
	rs.batches = kept
}

type deltaStreamState struct {
	mu                       sync.Mutex
	node                     string
	streamID                 int64
	streamSeq                int64
	value                    chan cachev3.DeltaResponse
	watches                  map[string]openDeltaWatch
	sentClusterVersions      map[string]string
	sentProvisionalEndpoints map[string]provisionalEndpointRecord
	typeRejections           map[string]*typeRejectionState
	cdsSeen                  bool
	deferredSend             bool
	closed                   bool
}

func (st *deltaStreamState) rejectionState(typeURL string) *typeRejectionState {
	rs := st.typeRejections[typeURL]
	if rs == nil {
		rs = newTypeRejectionState()
		st.typeRejections[typeURL] = rs
	}
	return rs
}

type deltaCachedResource struct {
	name     string
	version  string
	resource cachetypes.Resource
}

type orderedDeltaResponse struct {
	request           *discoveryv3.DeltaDiscoveryRequest
	systemVersionInfo string
	originFingerprint string
	onMarshal         func(*discoveryv3.DeltaDiscoveryResponse, string)
	resources         []deltaCachedResource
	removed           []string
	returnedResources map[string]string
	ctx               context.Context
	marshaled         atomic.Pointer[discoveryv3.DeltaDiscoveryResponse]
}

var _ cachev3.DeltaResponse = (*orderedDeltaResponse)(nil)

func (r *orderedDeltaResponse) GetDeltaDiscoveryResponse() (*discoveryv3.DeltaDiscoveryResponse, error) {
	if cached := r.marshaled.Load(); cached != nil {
		return cached, nil
	}
	typeURL := r.request.GetTypeUrl()
	items := make([]*discoveryv3.Resource, 0, len(r.resources))
	for _, item := range r.resources {
		raw, err := cachev3.MarshalResource(item.resource)
		if err != nil {
			return nil, fmt.Errorf("marshal %s: %w", item.name, err)
		}
		items = append(items, &discoveryv3.Resource{
			Name: item.name,
			Resource: &anypb.Any{
				TypeUrl: typeURL,
				Value:   raw,
			},
			Version: item.version,
		})
	}
	resp := &discoveryv3.DeltaDiscoveryResponse{
		Resources:         items,
		RemovedResources:  r.removed,
		TypeUrl:           typeURL,
		SystemVersionInfo: r.systemVersionInfo,
	}
	if r.onMarshal != nil {
		r.onMarshal(resp, r.originFingerprint)
	}
	r.marshaled.Store(resp)
	return resp, nil
}

func (r *orderedDeltaResponse) GetDeltaRequest() *discoveryv3.DeltaDiscoveryRequest {
	return r.request
}

func (r *orderedDeltaResponse) GetSystemVersion() (string, error) {
	return r.systemVersionInfo, nil
}

func (r *orderedDeltaResponse) GetResponseVersion() string {
	return r.systemVersionInfo
}

func (r *orderedDeltaResponse) GetNextVersionMap() map[string]string {
	return r.returnedResources
}

func (r *orderedDeltaResponse) GetReturnedResources() map[string]string {
	return r.returnedResources
}

func (r *orderedDeltaResponse) GetContext() context.Context {
	return r.ctx
}

// orderedDeltaCache implements go-control-plane's SnapshotCache for Delta ADS
// with sharded per-node and per-stream locking plus per-stream CDS-before-EDS
// ordering. Updating an existing Cluster's version never pushes its rebound EDS
// version ahead of that Cluster's CDS update, while new/warming Clusters from
// earlier CDS responses still receive their EDS assignments immediately so
// warming cannot deadlock.
//
// Lock ordering (strict DAG, never reversed):
//   - nodesMu -> node.mu (never held across streamsMu or st.mu)
//   - streamsMu (never held across nodesMu, node.mu, or st.mu)
//   - st.mu (leaf lock; never acquires nodesMu, streamsMu, or node.mu)
type orderedDeltaCache struct {
	hash          cachev3.NodeHash
	instanceNonce string

	nextWatchID   atomic.Int64
	nextStreamSeq atomic.Int64

	nodesMu sync.RWMutex
	nodes   map[string]*nodeDeltaCache

	streamsMu        sync.RWMutex
	streams          map[chan cachev3.DeltaResponse]*deltaStreamState
	streamByID       map[int64]*deltaStreamState
	pendingReqStream map[*discoveryv3.DeltaDiscoveryRequest]int64

	fpMu             sync.Mutex
	sentFingerprints map[*discoveryv3.DeltaDiscoveryResponse]string
}

type nodeDeltaCache struct {
	mu         sync.Mutex
	latestSnap atomic.Pointer[orderedSnapshot]
	streams    map[*deltaStreamState]struct{}
}

type deltaStatusInfo struct {
	node            string
	numDeltaWatches int
}

func (s deltaStatusInfo) GetNode() *corev3.Node             { return &corev3.Node{Cluster: s.node} }
func (s deltaStatusInfo) GetNumWatches() int                { return 0 }
func (s deltaStatusInfo) GetNumDeltaWatches() int           { return s.numDeltaWatches }
func (s deltaStatusInfo) GetLastWatchRequestTime() time.Time { return time.Time{} }
func (s deltaStatusInfo) GetLastDeltaWatchRequestTime() time.Time {
	return time.Time{}
}

var _ cachev3.SnapshotCache = (*orderedDeltaCache)(nil)

func newInstanceNonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return hex.EncodeToString(buf[:])
	}
	return strconv.FormatInt(time.Now().UnixNano(), 16)
}

func newOrderedDeltaCache(_ cachev3.SnapshotCache, hash cachev3.NodeHash) *orderedDeltaCache {
	return &orderedDeltaCache{
		hash:             hash,
		instanceNonce:    newInstanceNonce(),
		nodes:            make(map[string]*nodeDeltaCache),
		streams:          make(map[chan cachev3.DeltaResponse]*deltaStreamState),
		streamByID:       make(map[int64]*deltaStreamState),
		pendingReqStream: make(map[*discoveryv3.DeltaDiscoveryRequest]int64),
		sentFingerprints: make(map[*discoveryv3.DeltaDiscoveryResponse]string),
	}
}

func (c *orderedDeltaCache) getNode(nodeID string) *nodeDeltaCache {
	c.nodesMu.RLock()
	node := c.nodes[nodeID]
	c.nodesMu.RUnlock()
	return node
}

func (c *orderedDeltaCache) ensureNode(nodeID string) *nodeDeltaCache {
	c.nodesMu.RLock()
	node := c.nodes[nodeID]
	c.nodesMu.RUnlock()
	if node != nil {
		return node
	}
	c.nodesMu.Lock()
	defer c.nodesMu.Unlock()
	if node = c.nodes[nodeID]; node != nil {
		return node
	}
	node = &nodeDeltaCache{streams: make(map[*deltaStreamState]struct{})}
	c.nodes[nodeID] = node
	return node
}

func (c *orderedDeltaCache) getStreamByID(streamID int64) *deltaStreamState {
	c.streamsMu.RLock()
	st := c.streamByID[streamID]
	c.streamsMu.RUnlock()
	return st
}

func (c *orderedDeltaCache) recordSentFingerprint(resp *discoveryv3.DeltaDiscoveryResponse, fingerprint string) {
	if resp == nil {
		return
	}
	c.fpMu.Lock()
	c.sentFingerprints[resp] = fingerprint
	c.fpMu.Unlock()
}

// ConsumeResponseFingerprint returns and removes the originating type
// fingerprint captured when the cache materialized resp, avoiding loss even if
// many snapshots publish while the response is buffered before transmission.
func (c *orderedDeltaCache) ConsumeResponseFingerprint(resp *discoveryv3.DeltaDiscoveryResponse) (string, bool) {
	if resp == nil {
		return "", false
	}
	c.fpMu.Lock()
	fp, ok := c.sentFingerprints[resp]
	if ok {
		delete(c.sentFingerprints, resp)
	}
	c.fpMu.Unlock()
	return fp, ok
}

func (c *orderedDeltaCache) BindRequestStream(req *discoveryv3.DeltaDiscoveryRequest, streamID int64) {
	if req == nil || streamID == 0 {
		return
	}
	c.streamsMu.Lock()
	c.pendingReqStream[req] = streamID
	c.streamsMu.Unlock()
}

// OnResponse records delivered Delta resources and removals by nonce for any
// type so an eventual NACK isolates the rejected batch while keeping siblings
// eligible for replay once a batch correction or removal is ACKed.
func (c *orderedDeltaCache) OnResponse(streamID int64, _ *discoveryv3.DeltaDiscoveryRequest, resp *discoveryv3.DeltaDiscoveryResponse) {
	if streamID == 0 || resp == nil || resp.GetNonce() == "" || resp.GetTypeUrl() == "" {
		return
	}
	resources := resp.GetResources()
	removedList := resp.GetRemovedResources()
	st := c.getStreamByID(streamID)
	if st == nil {
		return
	}
	var sent map[string]string
	if len(resources) > 0 {
		sent = make(map[string]string, len(resources))
		for _, res := range resources {
			if res.GetName() != "" {
				sent[res.GetName()] = res.GetVersion()
			}
		}
	}
	var removed map[string]struct{}
	if len(removedList) > 0 {
		removed = make(map[string]struct{}, len(removedList))
		for _, name := range removedList {
			if name != "" {
				removed[name] = struct{}{}
			}
		}
	}

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	if len(sent) > 0 || len(removed) > 0 {
		st.rejectionState(resp.GetTypeUrl()).pending[resp.GetNonce()] = inFlightDeltaBatch{
			resources: sent,
			removed:   removed,
		}
	}
	shouldDrain := st.deferredSend && st.node != ""
	nodeID := st.node
	st.mu.Unlock()

	if shouldDrain {
		c.drainStreamDeferredWatches(st, nodeID)
	}
}

func (c *orderedDeltaCache) drainStreamDeferredWatches(st *deltaStreamState, nodeID string) {
	node := c.getNode(nodeID)
	if node == nil {
		return
	}
	snap := node.latestSnap.Load()
	if snap == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed {
		return
	}
	st.deferredSend = false
	c.evaluateStreamWatchesLocked(context.Background(), st, snap)
}

func (c *orderedDeltaCache) evaluateStreamWatchesLocked(ctx context.Context, st *deltaStreamState, snap *orderedSnapshot) {
	if st.closed || snap == nil || len(st.watches) == 0 {
		return
	}
	typeURLs := make([]string, 0, len(st.watches))
	for typeURL := range st.watches {
		typeURLs = append(typeURLs, typeURL)
	}
	sort.Slice(typeURLs, func(i, j int) bool {
		return cachev3.GetResponseType(typeURLs[i]) < cachev3.GetResponseType(typeURLs[j])
	})
	for _, typeURL := range typeURLs {
		watch, exists := st.watches[typeURL]
		if !exists {
			continue
		}
		if c.evaluateWatchLocked(ctx, st, snap, typeURL, watch) {
			delete(st.watches, typeURL)
		}
	}
}

// OnRequest reconciles per-type Delta batch rejection state on ACK, NACK, or
// explicit resource unsubscription.
func (c *orderedDeltaCache) OnRequest(streamID int64, req *discoveryv3.DeltaDiscoveryRequest) {
	if streamID == 0 || req == nil || req.GetTypeUrl() == "" {
		return
	}
	st := c.getStreamByID(streamID)
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed {
		return
	}
	rs := st.typeRejections[req.GetTypeUrl()]
	if rs == nil {
		return
	}
	if req.GetErrorDetail() == nil && len(req.GetResourceNamesUnsubscribe()) > 0 {
		rs.handleUnsubscribe(req.GetResourceNamesUnsubscribe())
	}
	nonce := req.GetResponseNonce()
	if nonce == "" {
		return
	}
	sent, ok := rs.pending[nonce]
	if !ok {
		return
	}
	delete(rs.pending, nonce)
	if req.GetErrorDetail() != nil {
		rs.recordNACK(sent.resources)
		return
	}
	rs.recordACK(sent)
}

func (c *orderedDeltaCache) OnStreamClosed(streamID int64) {
	if streamID == 0 {
		return
	}
	c.streamsMu.Lock()
	for req, id := range c.pendingReqStream {
		if id == streamID {
			delete(c.pendingReqStream, req)
		}
	}
	st, ok := c.streamByID[streamID]
	if ok {
		delete(c.streamByID, streamID)
		delete(c.streams, st.value)
	}
	c.streamsMu.Unlock()
	if !ok || st == nil {
		return
	}

	st.mu.Lock()
	st.closed = true
	clear(st.watches)
	nodeID := st.node
	st.mu.Unlock()

	if nodeID != "" {
		if node := c.getNode(nodeID); node != nil {
			node.mu.Lock()
			delete(node.streams, st)
			node.mu.Unlock()
		}
	}
}

func (c *orderedDeltaCache) CreateWatch(_ *cachev3.Request, _ cachev3.Subscription, _ chan cachev3.Response) (func(), error) {
	return func() {}, errors.New("SOTW watches are not supported by orderedDeltaCache")
}

func (c *orderedDeltaCache) Fetch(_ context.Context, _ *cachev3.Request) (cachev3.Response, error) {
	return nil, errors.New("SOTW fetch is not supported by orderedDeltaCache")
}

func (c *orderedDeltaCache) GetSnapshot(nodeID string) (cachev3.ResourceSnapshot, error) {
	node := c.getNode(nodeID)
	if node == nil {
		return nil, fmt.Errorf("no snapshot found for node %s", nodeID)
	}
	snap := node.latestSnap.Load()
	if snap == nil || snap.snapshot == nil {
		return nil, fmt.Errorf("no snapshot found for node %s", nodeID)
	}
	return snap.snapshot, nil
}

func (c *orderedDeltaCache) GetStatusInfo(nodeID string) cachev3.StatusInfo {
	node := c.getNode(nodeID)
	if node == nil {
		return nil
	}
	node.mu.Lock()
	streams := make([]*deltaStreamState, 0, len(node.streams))
	for st := range node.streams {
		streams = append(streams, st)
	}
	hasSnap := node.latestSnap.Load() != nil
	node.mu.Unlock()
	if !hasSnap && len(streams) == 0 {
		return nil
	}
	watches := 0
	for _, st := range streams {
		st.mu.Lock()
		watches += len(st.watches)
		st.mu.Unlock()
	}
	return deltaStatusInfo{node: nodeID, numDeltaWatches: watches}
}

func (c *orderedDeltaCache) GetStatusKeys() []string {
	c.nodesMu.RLock()
	candidates := make([]struct {
		id   string
		node *nodeDeltaCache
	}, 0, len(c.nodes))
	for id, node := range c.nodes {
		candidates = append(candidates, struct {
			id   string
			node *nodeDeltaCache
		}{id: id, node: node})
	}
	c.nodesMu.RUnlock()

	keys := make([]string, 0, len(candidates))
	for _, item := range candidates {
		item.node.mu.Lock()
		active := item.node.latestSnap.Load() != nil || len(item.node.streams) > 0
		item.node.mu.Unlock()
		if active {
			keys = append(keys, item.id)
		}
	}
	sort.Strings(keys)
	return keys
}

func (c *orderedDeltaCache) ClearSnapshot(nodeID string) {
	node := c.getNode(nodeID)
	if node == nil {
		return
	}
	node.mu.Lock()
	node.latestSnap.Store(nil)
	node.mu.Unlock()
}

func (c *orderedDeltaCache) SetSnapshot(ctx context.Context, nodeID string, snapshot cachev3.ResourceSnapshot) error {
	if snapshot == nil {
		return fmt.Errorf("nil snapshot for node %s", nodeID)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ensureSnapshotVersionMap(snapshot); err != nil {
		return fmt.Errorf("construct Delta version map: %w", err)
	}
	osnap, err := buildOrderedSnapshot(snapshot)
	if err != nil {
		return err
	}

	node := c.ensureNode(nodeID)
	node.mu.Lock()
	if err := ctx.Err(); err != nil {
		node.mu.Unlock()
		return err
	}
	node.latestSnap.Store(osnap)
	matching := make([]*deltaStreamState, 0, len(node.streams))
	for st := range node.streams {
		matching = append(matching, st)
	}
	node.mu.Unlock()

	sort.Slice(matching, func(i, j int) bool { return matching[i].streamID < matching[j].streamID })

	// Never drop fan-out on later streams because of one slow stream or ctx
	// timeout: evaluateWatchLocked sends non-blockingly under per-stream st.mu.
	for _, st := range matching {
		st.mu.Lock()
		c.evaluateStreamWatchesLocked(ctx, st, osnap)
		st.mu.Unlock()
	}
	return nil
}

func ensureSnapshotVersionMap(snapshot cachev3.ResourceSnapshot) error {
	for _, typeURL := range snapshotResourceTypes {
		if len(snapshot.GetResources(typeURL)) > 0 && len(snapshot.GetVersionMap(string(typeURL))) == 0 {
			return snapshot.ConstructVersionMap()
		}
	}
	return nil
}

func (c *orderedDeltaCache) CreateDeltaWatch(request *cachev3.DeltaRequest, sub cachev3.Subscription, value chan cachev3.DeltaResponse) (func(), error) {
	nodeID := c.hash.ID(request.GetNode())
	typeURL := request.GetTypeUrl()

	c.streamsMu.Lock()
	streamID := c.pendingReqStream[request]
	delete(c.pendingReqStream, request)

	st, exists := c.streams[value]
	if !exists {
		st = &deltaStreamState{
			node:                     nodeID,
			streamID:                 streamID,
			streamSeq:                c.nextStreamSeq.Add(1),
			value:                    value,
			watches:                  make(map[string]openDeltaWatch),
			sentClusterVersions:      make(map[string]string),
			sentProvisionalEndpoints: make(map[string]provisionalEndpointRecord),
			typeRejections:           make(map[string]*typeRejectionState),
		}
		c.streams[value] = st
	}
	if streamID != 0 {
		c.streamByID[streamID] = st
	}
	c.streamsMu.Unlock()

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return func() {}, errors.New("stream already closed")
	}
	if st.node == "" && nodeID != "" {
		st.node = nodeID
	}
	if st.streamID == 0 && streamID != 0 {
		st.streamID = streamID
	}
	effectiveNodeID := st.node
	seededClusterState := false
	if typeURL == resourcev3.ClusterType {
		st.cdsSeen = true
		if len(st.sentClusterVersions) == 0 && sub != nil && len(sub.ReturnedResources()) > 0 {
			maps.Copy(st.sentClusterVersions, sub.ReturnedResources())
			seededClusterState = true
		}
	}
	st.mu.Unlock()

	var node *nodeDeltaCache
	if effectiveNodeID != "" {
		node = c.ensureNode(effectiveNodeID)
		node.mu.Lock()
		node.streams[st] = struct{}{}
		node.mu.Unlock()
	}

	watchID := c.nextWatchID.Add(1)
	watch := openDeltaWatch{
		id:      watchID,
		request: request,
		sub:     sub,
	}

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		if node != nil {
			node.mu.Lock()
			delete(node.streams, st)
			node.mu.Unlock()
		}
		return func() {}, nil
	}
	st.watches[typeURL] = watch
	var snap *orderedSnapshot
	if node != nil {
		snap = node.latestSnap.Load()
	}
	responded := false
	if snap != nil {
		if st.deferredSend {
			st.deferredSend = false
			c.evaluateStreamWatchesLocked(context.Background(), st, snap)
			// Re-check whether the new watch itself was already dispatched.
			if _, stillOpen := st.watches[typeURL]; !stillOpen {
				responded = true
			}
		} else {
			responded = c.evaluateWatchLocked(context.Background(), st, snap, typeURL, watch)
			if responded {
				delete(st.watches, typeURL)
			}
		}
		if typeURL == resourcev3.ClusterType && (responded || seededClusterState) {
			if edsWatch, ok := st.watches[resourcev3.EndpointType]; ok {
				if c.evaluateWatchLocked(context.Background(), st, snap, resourcev3.EndpointType, edsWatch) {
					delete(st.watches, resourcev3.EndpointType)
				}
			}
		}
	}
	st.mu.Unlock()

	if responded {
		return func() {}, nil
	}
	return func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.closed {
			return
		}
		if w, ok := st.watches[typeURL]; ok && w.id == watchID {
			delete(st.watches, typeURL)
		}
	}, nil
}

// evaluateWatchLocked MUST be called with st.mu held and performs strictly
// non-blocking channel sends so one wedged client cannot stall any other client
// or self-deadlock processDelta on full watches.deltaMuxedResponses buffers.
func (c *orderedDeltaCache) evaluateWatchLocked(ctx context.Context, st *deltaStreamState, snap *orderedSnapshot, typeURL string, watch openDeltaWatch) bool {
	if typeURL == resourcev3.EndpointType {
		return c.evaluateEndpointWatchLocked(ctx, st, snap, watch)
	}
	resources := snap.snapshot.GetResources(typeURL)
	versionMap := snap.snapshot.GetVersionMap(typeURL)
	sub := watch.sub
	rs := st.rejectionState(typeURL)
	filtered, removed, nextVersionMap, removedSet := collectDeltaWatchChanges(resources, sub, rs, func(name string) (string, bool) {
		return versionMap[name], false
	})
	resp := &orderedDeltaResponse{
		request:           watch.request,
		systemVersionInfo: snap.snapshot.GetVersion(typeURL),
		originFingerprint: snap.typeFingerprints[typeURL],
		onMarshal:         c.recordSentFingerprint,
		resources:         filtered,
		removed:           removed,
		returnedResources: nextVersionMap,
		ctx:               ctx,
	}
	if !shouldSendDeltaResponse(resp, watch.request, sub) {
		rs.prune(resources, sub.IsWildcard(), sub.SubscribedResources(), removedSet)
		return false
	}
	select {
	case st.value <- resp:
		rs.prune(resources, sub.IsWildcard(), sub.SubscribedResources(), removedSet)
		for _, item := range filtered {
			delete(rs.replay, item.name)
		}
		if typeURL == resourcev3.ClusterType {
			updateSentClusterVersions(st.sentClusterVersions, sub, resp.returnedResources)
		}
		return true
	default:
		st.deferredSend = true
		return false
	}
}

func (c *orderedDeltaCache) evaluateEndpointWatchLocked(ctx context.Context, st *deltaStreamState, snap *orderedSnapshot, watch openDeltaWatch) bool {
	resources := snap.snapshot.GetResources(resourcev3.EndpointType)
	sub := watch.sub
	prevMap := sub.ReturnedResources()
	rs := st.rejectionState(resourcev3.EndpointType)
	filtered, removed, nextVersionMap, removedSet := collectDeltaWatchChanges(resources, sub, rs, func(name string) (string, bool) {
		return effectiveEndpointVersionForStream(c.instanceNonce, st, snap, name, prevMap)
	})

	if len(filtered) == 0 && len(removed) == 0 && (!sub.IsWildcard() || watch.request.GetResponseNonce() != "") {
		rs.prune(resources, sub.IsWildcard(), sub.SubscribedResources(), removedSet)
		return false
	}

	systemVersion := ""
	originFingerprint := ""
	if sameVersionMap(nextVersionMap, snap.targetEndpointVer) {
		systemVersion = snap.snapshot.GetVersion(resourcev3.EndpointType)
		originFingerprint = snap.typeFingerprints[resourcev3.EndpointType]
	}

	resp := &orderedDeltaResponse{
		request:           watch.request,
		systemVersionInfo: systemVersion,
		originFingerprint: originFingerprint,
		onMarshal:         c.recordSentFingerprint,
		resources:         filtered,
		removed:           removed,
		returnedResources: nextVersionMap,
		ctx:               ctx,
	}
	select {
	case st.value <- resp:
		rs.prune(resources, sub.IsWildcard(), sub.SubscribedResources(), removedSet)
		for _, item := range filtered {
			delete(rs.replay, item.name)
			if targetVer := snap.targetEndpointVer[item.name]; item.version != targetVer {
				st.sentProvisionalEndpoints[item.name] = provisionalEndpointRecord{version: item.version, target: targetVer}
			} else {
				delete(st.sentProvisionalEndpoints, item.name)
			}
		}
		for _, name := range removed {
			delete(st.sentProvisionalEndpoints, name)
		}
		return true
	default:
		st.deferredSend = true
		return false
	}
}

func collectDeltaWatchChanges(
	resources map[string]cachetypes.Resource,
	sub cachev3.Subscription,
	rs *typeRejectionState,
	resolveVersion func(name string) (string, bool),
) (filtered []deltaCachedResource, removed []string, nextVersionMap map[string]string, removedSet map[string]struct{}) {
	prevMap := sub.ReturnedResources()
	subscribed := sub.SubscribedResources()
	removedSet = make(map[string]struct{})
	var replays []deltaCachedResource

	consider := func(name string, res cachetypes.Resource) {
		effectiveVer, deferUpdate := resolveVersion(name)
		prevVer, found := prevMap[name]
		if deferUpdate {
			if found {
				nextVersionMap[name] = prevVer
			}
			return
		}
		nextVersionMap[name] = effectiveVer
		_, replayRequested := rs.replay[name]
		rejVer, wasRejected := rs.rejectedVersion(name)
		if wasRejected && effectiveVer == rejVer && !replayRequested {
			if found {
				nextVersionMap[name] = prevVer
			} else {
				delete(nextVersionMap, name)
			}
			return
		}
		item := deltaCachedResource{name: name, version: effectiveVer, resource: res}
		if !found || prevVer != effectiveVer {
			filtered = append(filtered, item)
		} else if replayRequested {
			replays = append(replays, item)
		}
	}

	if sub.IsWildcard() {
		nextVersionMap = make(map[string]string, len(resources))
		for name, res := range resources {
			consider(name, res)
		}
		for name := range prevMap {
			if _, ok := resources[name]; !ok {
				removed = append(removed, name)
				removedSet[name] = struct{}{}
			}
		}
	} else {
		nextVersionMap = make(map[string]string, len(subscribed))
		for name := range subscribed {
			if res, ok := resources[name]; ok {
				consider(name, res)
			} else if _, found := prevMap[name]; found {
				removed = append(removed, name)
				removedSet[name] = struct{}{}
			}
		}
	}

	// Ship fresh updates or removals before queued sibling replays so a still-invalid
	// replay cannot cause a NACK on an overlapping correction.
	if len(filtered) == 0 && len(removed) == 0 {
		filtered = replays
	}

	sort.Slice(filtered, func(i, j int) bool { return filtered[i].name < filtered[j].name })
	sort.Strings(removed)
	return filtered, removed, nextVersionMap, removedSet
}

func provisionalEndpointVersion(instanceNonce string, streamSeq int64, targetVer string) string {
	sum := sha256.Sum256([]byte("provisional\x00" + instanceNonce + "\x00" + strconv.FormatInt(streamSeq, 10) + "\x00" + targetVer))
	return hex.EncodeToString(sum[:])
}

func effectiveEndpointVersionForStream(instanceNonce string, st *deltaStreamState, snap *orderedSnapshot, clusterName string, prevMap map[string]string) (string, bool) {
	targetVer := snap.targetEndpointVer[clusterName]
	snapCDSVer, hasSnapCDS := snap.clusterVersions[clusterName]
	if !hasSnapCDS {
		return targetVer, false
	}

	sentCDSVer, hasSentCDS := st.sentClusterVersions[clusterName]
	prevVer, hasPrev := prevMap[clusterName]

	if hasSentCDS {
		if sentCDSVer == snapCDSVer {
			return targetVer, false
		}
		// CDS for this cluster has changed in the snapshot but the stream has not
		// yet received that CDS update. Keep already-active clusters at their
		// sent CDS binding until CDS ships, while still answering warming requests
		// (!hasPrev) or endpoint-IP changes against the previously sent CDS.
		if rawVer, ok := snap.rawEndpointVersions[clusterName]; ok && targetVer == translator.BindEndpointVersion(rawVer, snapCDSVer) {
			effective := translator.BindEndpointVersion(rawVer, sentCDSVer)
			if hasPrev && prevVer == effective {
				return prevVer, true
			}
			return effective, false
		}
		if hasPrev {
			return prevVer, true
		}
		return targetVer, false
	}

	// Stream has no recorded CDS state for this cluster yet. Serve a fresh
	// provisional assignment once per stream even when prevVer matches targetVer
	// (rollback) or a prior controller instance's provisional version (restart),
	// then suppress repeats on that stream and reserve targetVer for matching CDS.
	if rec, sentOnStream := st.sentProvisionalEndpoints[clusterName]; sentOnStream && rec.target == targetVer {
		if hasPrev && prevVer == rec.version {
			return rec.version, true
		}
		return rec.version, false
	}
	prov := provisionalEndpointVersion(instanceNonce, st.streamSeq, targetVer)
	if hasPrev && prevVer == prov {
		prov = provisionalEndpointVersion(instanceNonce, st.streamSeq, targetVer+"\x00"+prevVer)
	}
	return prov, false
}

func buildOrderedSnapshot(snapshot cachev3.ResourceSnapshot) (*orderedSnapshot, error) {
	endpointResources := snapshot.GetResources(resourcev3.EndpointType)
	rawEndpoints := make(map[string]string, len(endpointResources))
	for name, res := range endpointResources {
		raw, err := cachev3.MarshalResource(res)
		if err != nil {
			return nil, fmt.Errorf("marshal Endpoint %s: %w", name, err)
		}
		rawEndpoints[name] = cachev3.HashResource(raw)
	}
	var referencedSecrets map[string]struct{}
	if len(snapshot.GetResources(resourcev3.SecretType)) > 0 {
		referencedSecrets = snapshotReferencedSecrets(snapshot)
	}
	typeFingerprints := make(map[string]string, len(snapshotResourceTypes))
	for _, typeURL := range snapshotResourceTypes {
		if len(snapshot.GetResources(typeURL)) == 0 {
			continue
		}
		versionMap := snapshot.GetVersionMap(string(typeURL))
		if typeURL == resourcev3.SecretType {
			versionMap = filterVersionMapByNames(versionMap, referencedSecrets)
			if len(versionMap) == 0 {
				continue
			}
		}
		fp, err := fingerprintVersionMap(versionMap)
		if err != nil {
			return nil, fmt.Errorf("fingerprint %s: %w", typeURL, err)
		}
		typeFingerprints[string(typeURL)] = fp
	}
	return &orderedSnapshot{
		snapshot:            snapshot,
		clusterVersions:     maps.Clone(snapshot.GetVersionMap(resourcev3.ClusterType)),
		rawEndpointVersions: rawEndpoints,
		targetEndpointVer:   maps.Clone(snapshot.GetVersionMap(resourcev3.EndpointType)),
		typeFingerprints:    typeFingerprints,
	}, nil
}

func shouldSendDeltaResponse(resp *orderedDeltaResponse, req *discoveryv3.DeltaDiscoveryRequest, sub cachev3.Subscription) bool {
	return len(resp.resources) > 0 || len(resp.removed) > 0 || (sub.IsWildcard() && req.GetResponseNonce() == "")
}

func updateSentClusterVersions(sent map[string]string, sub cachev3.Subscription, returned map[string]string) {
	if sub.IsWildcard() {
		clear(sent)
		maps.Copy(sent, returned)
		return
	}
	for name := range sent {
		if _, ok := returned[name]; !ok {
			if _, subscribed := sub.SubscribedResources()[name]; subscribed {
				delete(sent, name)
			}
		}
	}
	maps.Copy(sent, returned)
}

func sameVersionMap(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for k, v := range left {
		if rv, ok := right[k]; !ok || rv != v {
			return false
		}
	}
	return true
}

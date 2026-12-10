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
	"crypto/x509"
	"net"
	"slices"
	"sort"
	"sync"

	"google.golang.org/grpc/credentials"
)

type trackedPeerConn struct {
	conn net.Conn
	leaf *x509.Certificate
}

type trackedPeerStream struct {
	cluster string
	nodeID  string
	leaf    *x509.Certificate
}

type peerCertTracker struct {
	mu      sync.Mutex
	nextID  uint64
	conns   map[uint64]trackedPeerConn
	streams map[uint64]trackedPeerStream
}

func newPeerCertTracker() *peerCertTracker {
	return &peerCertTracker{
		conns:   make(map[uint64]trackedPeerConn),
		streams: make(map[uint64]trackedPeerStream),
	}
}

func (t *peerCertTracker) registerConn(conn net.Conn, leaf *x509.Certificate) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.nextID++
	id := t.nextID
	t.conns[id] = trackedPeerConn{conn: conn, leaf: leaf}
	return id
}

func (t *peerCertTracker) unregisterConn(id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.conns, id)
}

func (t *peerCertTracker) registerStream(cluster, nodeID string, leaf *x509.Certificate) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.nextID++
	id := t.nextID
	t.streams[id] = trackedPeerStream{
		cluster: cluster,
		nodeID:  nodeID,
		leaf:    leaf,
	}
	return id
}

func (t *peerCertTracker) updateStreamNode(id uint64, nodeID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.streams[id]
	if !ok {
		return
	}
	st.nodeID = nodeID
	t.streams[id] = st
}

func (t *peerCertTracker) unregisterStream(id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.streams, id)
}

func (t *peerCertTracker) checkClientCAAdoption(activeCA *x509.Certificate, requiredNodeIDs map[string][]string) (adopted bool, laggingConns int, missingNodes []string) {
	if activeCA == nil {
		return false, 0, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	for _, entry := range t.conns {
		if entry.leaf == nil || entry.leaf.CheckSignatureFrom(activeCA) != nil {
			laggingConns++
		}
	}

	byNode := make(map[string]map[string][]*x509.Certificate, len(t.streams))
	for _, st := range t.streams {
		nodes, ok := byNode[st.cluster]
		if !ok {
			nodes = make(map[string][]*x509.Certificate)
			byNode[st.cluster] = nodes
		}
		nodes[st.nodeID] = append(nodes[st.nodeID], st.leaf)
	}

	clusters := make([]string, 0, len(requiredNodeIDs))
	for cluster := range requiredNodeIDs {
		clusters = append(clusters, cluster)
	}
	sort.Strings(clusters)

	for _, cluster := range clusters {
		nodeIDs := slices.Clone(requiredNodeIDs[cluster])
		sort.Strings(nodeIDs)
		nodes := byNode[cluster]
		for _, nodeID := range nodeIDs {
			leaves := nodes[nodeID]
			if len(leaves) == 0 {
				missingNodes = append(missingNodes, nodeID)
				continue
			}
			allAdopted := true
			for _, leaf := range leaves {
				if leaf == nil || leaf.CheckSignatureFrom(activeCA) != nil {
					allAdopted = false
					break
				}
			}
			if !allAdopted {
				missingNodes = append(missingNodes, nodeID)
			}
		}
	}

	return laggingConns == 0 && len(missingNodes) == 0, laggingConns, missingNodes
}

func (t *peerCertTracker) recycleLaggingConnections(activeCA *x509.Certificate) int {
	if activeCA == nil {
		return 0
	}
	t.mu.Lock()
	var toClose []net.Conn
	for _, entry := range t.conns {
		if entry.conn != nil && (entry.leaf == nil || entry.leaf.CheckSignatureFrom(activeCA) != nil) {
			toClose = append(toClose, entry.conn)
		}
	}
	t.mu.Unlock()

	for _, conn := range toClose {
		_ = conn.Close()
	}
	return len(toClose)
}

type trackingTLSCreds struct {
	credentials.TransportCredentials
	peers *peerCertTracker
}

func newTrackingTLSCreds(base credentials.TransportCredentials, peers *peerCertTracker) credentials.TransportCredentials {
	return &trackingTLSCreds{TransportCredentials: base, peers: peers}
}

func (c *trackingTLSCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, authInfo, err := c.TransportCredentials.ServerHandshake(rawConn)
	if err != nil {
		return conn, authInfo, err
	}
	var leaf *x509.Certificate
	if tlsInfo, ok := authInfo.(credentials.TLSInfo); ok {
		if len(tlsInfo.State.VerifiedChains) > 0 && len(tlsInfo.State.VerifiedChains[0]) > 0 {
			leaf = tlsInfo.State.VerifiedChains[0][0]
		}
	}
	id := c.peers.registerConn(conn, leaf)
	return &trackedConn{Conn: conn, id: id, peers: c.peers}, authInfo, nil
}

func (c *trackingTLSCreds) Clone() credentials.TransportCredentials {
	return &trackingTLSCreds{
		TransportCredentials: c.TransportCredentials.Clone(),
		peers:                c.peers,
	}
}

type trackedConn struct {
	net.Conn
	id        uint64
	peers     *peerCertTracker
	closeOnce sync.Once
}

func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() {
		if c.peers != nil {
			c.peers.unregisterConn(c.id)
		}
	})
	return c.Conn.Close()
}

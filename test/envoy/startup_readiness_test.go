//go:build envoy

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

package envoy_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/ir"
	"github.com/isac322/flareway/internal/xds/bootstrap"
	"github.com/isac322/flareway/internal/xds/pki"
	xdsserver "github.com/isac322/flareway/internal/xds/server"
)

func TestEnvoyZeroInitialFetchTimeoutBlocksUntilSnapshot(t *testing.T) {
	t.Parallel()
	requireDocker(t)

	gwKey := types.NamespacedName{Namespace: "apps", Name: "coldstart"}
	caSecret, _ := buildRenderedXDSDir(t, gwKey, bootstrap.Options{})
	serverTLS, err := pki.ServerTLSConfig(caSecret)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}

	xdsAddr := reserveLoopbackAddr(t)
	srv, err := xdsserver.New(xdsserver.Options{
		Address:   xdsAddr,
		TLSConfig: serverTLS,
	})
	if err != nil {
		t.Fatalf("xdsserver.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.Start(ctx) }()

	// Listen on all interfaces via proxy so Envoy inside Docker reaches host xDS.
	proxy := startBlackholeProxy(t, xdsAddr)
	_, proxyPort, err := net.SplitHostPort(proxy.addr)
	if err != nil {
		t.Fatal(err)
	}

	xdsDir := writeRenderedXDSMaterial(t, gwKey, caSecret, bootstrap.Options{
		NodeCluster: gwKey.String(),
		XDSAddress:  "flareway-xds.flareway-system.svc.cluster.local:" + proxyPort,
	})
	exposeEnvoyAdminInTestDir(t, xdsDir)

	backendLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backendLn.Close() })
	_, backendPortStr, err := net.SplitHostPort(backendLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	backendPort, err := strconv.Atoi(backendPortStr)
	if err != nil {
		t.Fatal(err)
	}
	backendSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "v1")
		}),
	}
	go func() { _ = backendSrv.Serve(backendLn) }()
	t.Cleanup(func() { _ = backendSrv.Close() })

	podID := dataplane.EnvoyNodeID(gwKey.Namespace, gwKey.Name, "pod-uid-cold")
	healthPort := int(dataplane.EnvoyHealthPort)
	containerName := startEnvoyContainerWithPublishedPorts(t, []int{envoyListenerPort, healthPort, envoyAdminPort}, func(portArgs []string) (string, string, error) {
		candidate := nextEnvoyContainerName("flareway-envoy-coldstart")
		startCtx, startCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer startCancel()
		args := []string{
			"run", "-d", "--name", candidate,
			"--dns", "127.0.0.1",
			"--add-host", "host.docker.internal:host-gateway",
			"--add-host", "flareway-xds.flareway-system.svc.cluster.local:host-gateway",
		}
		args = append(args, portArgs...)
		args = append(args,
			"-v", xdsDir+":/etc/flareway/xds:ro",
			envoyImage,
			"envoy",
			"-c", "/etc/flareway/xds/bootstrap.yaml",
			"--service-node", podID,
			"--service-cluster", gwKey.String(),
			"--concurrency", "1",
			"--disable-hot-restart",
		)
		out, runErr := exec.CommandContext(startCtx, "docker", args...).CombinedOutput()
		return candidate, string(out), runErr
	})

	listenerAddr := dockerPort(t, containerName, envoyListenerPort)
	healthAddr := dockerPort(t, containerName, healthPort)
	adminAddr := dockerPort(t, containerName, envoyAdminPort)

	// Wait past the former 15s CDS + 15s LDS default initial_fetch_timeout window
	// (with headroom for container startup) while no snapshot is published. Envoy
	// must NOT bind :19001/healthz or return 200, and /ready must report 503 PRE_INITIALIZING.
	sawPreInitializing := false
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		status, _, probeErr := probeHostGET(healthAddr, "localhost", "/healthz")
		if probeErr == nil && status == http.StatusOK {
			t.Fatalf("Envoy /healthz returned 200 before xDS delivered a snapshot\nlogs:\n%s", containerLogs(containerName))
		}
		rStatus, rBody, rErr := probeHostGET(adminAddr, "localhost", "/ready")
		if rErr == nil {
			if rStatus == http.StatusOK {
				t.Fatalf("Envoy /ready returned 200 (%q) before xDS delivered a snapshot", rBody)
			}
			if rStatus == http.StatusServiceUnavailable && strings.Contains(rBody, "PRE_INITIALIZING") {
				sawPreInitializing = true
			}
		}
		time.Sleep(time.Second)
	}
	if !sawPreInitializing {
		t.Fatalf("Envoy /ready never reported 503 PRE_INITIALIZING before snapshot publication\nlogs:\n%s", containerLogs(containerName))
	}

	// Publish the snapshot and verify Envoy opens /healthz, transitions /ready to 200 LIVE, and serves dynamic routes.
	v1Snap, v1Ver := buildDynamicRoutingSnapshot(t, gwKey, "/v1", backendPort)
	if err := srv.SetSnapshot(ctx, gwKey.String(), v1Snap); err != nil {
		t.Fatalf("SetSnapshot v1: %v", err)
	}

	waitCtx, waitCancel := context.WithTimeout(ctx, 15*time.Second)
	defer waitCancel()
	if err := waitForHTTP(waitCtx, 100*time.Millisecond, func() (int, string, error) {
		if !srv.IsACKedForNodes(gwKey.String(), v1Ver, []string{podID}) {
			return 0, "", fmt.Errorf("snapshot not ACKed yet: %s", srv.ACKDetailsForNodes(gwKey.String(), v1Ver, []string{podID}))
		}
		rStatus, rBody, rErr := probeHostGET(adminAddr, "localhost", "/ready")
		if rErr != nil || rStatus != http.StatusOK || !strings.Contains(rBody, "LIVE") {
			return 0, "", fmt.Errorf("ready status=%d body=%q err=%v", rStatus, strings.TrimSpace(rBody), rErr)
		}
		hStatus, _, hErr := probeHostGET(healthAddr, "localhost", "/healthz")
		if hErr != nil || hStatus != http.StatusOK {
			return 0, "", fmt.Errorf("healthz status=%d err=%v", hStatus, hErr)
		}
		return probeHostGET(listenerAddr, "example.com", "/v1")
	}, http.StatusOK); err != nil {
		t.Fatalf("Envoy failed to converge after snapshot publication: %v\nlogs:\n%s", err, containerLogs(containerName))
	}

	cancel()
	proxy.close()
	select {
	case err := <-srvErr:
		if err != nil {
			t.Fatalf("xds server exited with error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for xds server shutdown")
	}
}

func TestPrivateCoreDNSReadyEndpoint(t *testing.T) {
	t.Parallel()
	requireDocker(t)

	gw := &ir.Gateway{
		Key: types.NamespacedName{Namespace: "apps", Name: "private-dns"},
		Listeners: []ir.Listener{{
			Name:     "https",
			Hostname: "admin.internal.example",
			Port:     443,
			Protocol: "HTTPS",
			Exposure: ir.ExposurePrivate,
			Binding:  ir.ListenerBindingLoopback,
		}},
	}
	cm := dataplane.BuildPrivateDNSConfigMap(gw)
	if cm == nil {
		t.Fatal("BuildPrivateDNSConfigMap returned nil")
	}
	corefile := strings.ReplaceAll(cm.Data["Corefile"], "forward . /etc/resolv.conf", "forward . 127.0.0.1:5353")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Corefile"), []byte(corefile), 0o644); err != nil {
		t.Fatal(err)
	}

	const readyPort = 8181
	containerID := startEnvoyContainerWithPublishedPorts(t, []int{readyPort}, func(portArgs []string) (string, string, error) {
		candidate := nextEnvoyContainerName("flareway-coredns-ready")
		startCtx, startCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer startCancel()
		args := []string{"run", "-d", "--name", candidate}
		args = append(args, portArgs...)
		args = append(args,
			"-v", dir+":/etc/coredns:ro",
			v1alpha1.DefaultPrivateDNSImage,
			"-conf", "/etc/coredns/Corefile",
		)
		out, runErr := exec.CommandContext(startCtx, "docker", args...).CombinedOutput()
		return candidate, string(out), runErr
	})

	readyAddr := dockerPort(t, containerID, readyPort)
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer waitCancel()
	if err := waitForHTTP(waitCtx, 100*time.Millisecond, func() (int, string, error) {
		return probeHostGET(readyAddr, "localhost", "/ready")
	}, http.StatusOK); err != nil {
		t.Fatalf("CoreDNS /ready did not return 200 OK: %v\nlogs:\n%s", err, containerLogs(containerID))
	}
}

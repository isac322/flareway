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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

const (
	envoyImage            = "envoyproxy/envoy:v1.40.0"
	envoyListenerPort     = 10080
	envoyAdminPort        = 19000
	nonLinuxDockerPortMin = 32768
	nonLinuxDockerPortMax = 49151
)

type envoyImageFlight struct {
	platform string
	done     chan struct{}
	err      error
}

var (
	envoyContainerSeq   atomic.Uint64
	envoyHostPortMu     sync.Mutex
	envoyAllocatedPorts = make(map[int]struct{})
	envoyHostPortInit   sync.Once
	envoyHostPortCursor atomic.Uint32
	envoyImageState     struct {
		mu       sync.Mutex
		ready    map[string]bool
		inFlight *envoyImageFlight
	}
)

func nextEnvoyContainerName(prefix string) string {
	return fmt.Sprintf("%s-%d-%d-%s", prefix, os.Getpid(), envoyContainerSeq.Add(1), strconv.FormatInt(time.Now().UnixNano(), 36))
}

func requireDocker(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("Docker is required for -tags envoy: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	infoCmd := exec.CommandContext(ctx, "docker", "info", "--format", "{{.OSType}}/{{.Architecture}}")
	infoCmd.WaitDelay = 5 * time.Second
	infoCmd.Stdout = &stdout
	infoCmd.Stderr = &stderr
	if err := infoCmd.Run(); err != nil {
		t.Fatalf("Docker daemon is required for -tags envoy: %v\n%s%s", err, stdout.String(), stderr.String())
	}
	targetPlatform := normalizeDockerPlatform(os.Getenv("DOCKER_DEFAULT_PLATFORM"))
	if targetPlatform == "" {
		targetPlatform = normalizeDockerPlatform(stdout.String())
	}
	ensureEnvoyImage(t, targetPlatform)
}

func ensureEnvoyImage(t *testing.T, platform string) {
	t.Helper()
	for {
		envoyImageState.mu.Lock()
		if envoyImageState.ready[platform] {
			envoyImageState.mu.Unlock()
			return
		}
		if flight := envoyImageState.inFlight; flight != nil {
			envoyImageState.mu.Unlock()
			<-flight.done
			if flight.platform == platform {
				if flight.err != nil {
					t.Fatalf("pull Envoy image %s: %v", envoyImage, flight.err)
				}
				return
			}
			continue
		}
		flight := &envoyImageFlight{platform: platform, done: make(chan struct{})}
		envoyImageState.inFlight = flight
		envoyImageState.mu.Unlock()

		err := pullEnvoyImageIfMissing(platform)
		flight.err = err

		envoyImageState.mu.Lock()
		if err == nil {
			if envoyImageState.ready == nil {
				envoyImageState.ready = make(map[string]bool)
			}
			envoyImageState.ready[platform] = true
		}
		envoyImageState.inFlight = nil
		envoyImageState.mu.Unlock()
		close(flight.done)

		if err != nil {
			t.Fatalf("pull Envoy image %s: %v", envoyImage, err)
		}
		return
	}
}

// normalizeDockerPlatform canonicalizes equivalent OS/arch/variant spellings
// (such as x86_64 -> amd64 and aarch64/arm64/v8 -> arm64) matching containerd.
func normalizeDockerPlatform(raw string) string {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	if cleaned == "" || cleaned == "/" {
		return ""
	}
	parts := strings.Split(cleaned, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return cleaned
	}
	osName, arch, variant := parts[0], parts[1], ""
	if len(parts) >= 3 {
		variant = parts[2]
	}
	switch arch {
	case "x86_64", "amd64":
		arch = "amd64"
		variant = ""
	case "i386", "386":
		arch = "386"
		variant = ""
	case "aarch64", "arm64":
		arch = "arm64"
		if variant == "v8" {
			variant = ""
		}
	case "armhf":
		arch = "arm"
		variant = "v7"
	case "armel":
		arch = "arm"
		variant = "v6"
	}
	if variant != "" {
		return osName + "/" + arch + "/" + variant
	}
	return osName + "/" + arch
}

func envoyImageCachedForPlatform(platform string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	runDocker := func(args ...string) ([]byte, string, error) {
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, "docker", args...)
		cmd.WaitDelay = 5 * time.Second
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		return stdout.Bytes(), stderr.String(), err
	}

	var inspectOut []byte
	var inspectErr error
	if platform != "" {
		var stderr string
		inspectOut, stderr, inspectErr = runDocker("image", "inspect", "--platform", platform, envoyImage)
		if inspectErr != nil && (strings.Contains(stderr, "unknown flag") || strings.Contains(stderr, "requires API version")) {
			// Tier 2 (API 1.47-1.48 containerd multi-platform store): query the
			// Engine's read-only /images/json?manifests=1 endpoint so we observe
			// each variant's typed Available flag before falling back to Tier 3.
			if available, decided := queryDockerManifestsAvailable(ctx, platform); decided {
				return available
			}
			inspectOut, _, inspectErr = runDocker("image", "inspect", envoyImage)
		}
	} else {
		inspectOut, _, inspectErr = runDocker("image", "inspect", envoyImage)
	}
	if inspectErr != nil {
		return false
	}

	var inspected []struct {
		Os           string `json:"Os"`
		Architecture string `json:"Architecture"`
		Variant      string `json:"Variant"`
		Size         int64  `json:"Size"`
	}
	if err := json.Unmarshal(inspectOut, &inspected); err != nil || len(inspected) == 0 {
		return false
	}
	// On containerd snapshotters, an unpulled platform entry in an index
	// returns empty Os/Architecture and Size=0.
	if inspected[0].Os == "" || inspected[0].Architecture == "" || inspected[0].Size == 0 {
		return false
	}
	if platform == "" {
		return true
	}
	raw := inspected[0].Os + "/" + inspected[0].Architecture
	if inspected[0].Variant != "" {
		raw += "/" + inspected[0].Variant
	}
	return normalizeDockerPlatform(raw) == platform
}

func resolveActiveDockerHost(ctx context.Context) string {
	var stdout bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	cmd.WaitDelay = 5 * time.Second
	cmd.Stderr = io.Discard
	cmd.Stdout = &stdout
	if err := cmd.Run(); err == nil {
		if resolved := strings.TrimSpace(stdout.String()); resolved != "" {
			return resolved
		}
	}
	return strings.TrimSpace(os.Getenv("DOCKER_HOST"))
}

func queryDockerManifestsAvailable(ctx context.Context, platform string) (available, decided bool) {
	if platform == "" {
		return false, false
	}
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	activeHost := resolveActiveDockerHost(queryCtx)
	reqHost, reqPath, err := dockerManifestRequest(activeHost, os.Getenv("DOCKER_API_VERSION"), envoyImage)
	if err != nil {
		return false, false
	}
	return queryDockerManifestsWithCommand(queryCtx, platform, reqHost, reqPath, "docker", "system", "dial-stdio")
}

func queryDockerManifestsWithCommand(ctx context.Context, platform, reqHost, reqPath, cmdName string, cmdArgs ...string) (available, decided bool) {
	if platform == "" || reqPath == "" {
		return false, false
	}
	if reqHost == "" {
		reqHost = "api.moby.localhost"
	}

	var (
		connMu     sync.Mutex
		activeConn *dockerDialStdioConn
		aborted    bool
	)
	defer func() {
		connMu.Lock()
		aborted = true
		conn := activeConn
		connMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
	}()

	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			connMu.Lock()
			isAborted := aborted
			connMu.Unlock()
			if isAborted {
				return nil, net.ErrClosed
			}
			conn, err := dialDockerStdioCommand(dialCtx, cmdName, cmdArgs...)
			if err != nil {
				return nil, err
			}
			connMu.Lock()
			if aborted {
				connMu.Unlock()
				_ = conn.Close()
				return nil, net.ErrClosed
			}
			activeConn = conn
			connMu.Unlock()
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+reqHost+reqPath, nil)
	if err != nil {
		return false, false
	}
	req.Close = true
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return false, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return false, false
	}
	return parseDockerManifestsAvailable(body, platform)
}

func dockerManifestRequest(rawHost, apiVersion, imageRef string) (reqHost, reqPath string, err error) {
	filtersJSON, err := json.Marshal(map[string][]string{"reference": {imageRef}})
	if err != nil {
		return "", "", err
	}
	reqHost = "api.moby.localhost"
	basePath := ""
	host := strings.TrimSpace(rawHost)
	if host != "" {
		var u *url.URL
		if proto, _, hasProto := strings.Cut(host, "://"); hasProto {
			if proto == "tcp" || proto == "http" || proto == "https" {
				u, _ = url.Parse(host)
			}
		} else {
			u, _ = url.Parse("tcp://" + host)
		}
		if u != nil && u.Host != "" {
			if _, _, splitErr := net.SplitHostPort(u.Host); splitErr != nil {
				reqHost = net.JoinHostPort(strings.Trim(u.Host, "[]"), "2375")
			} else {
				reqHost = u.Host
			}
			basePath = strings.TrimRight(u.Path, "/")
			if basePath != "" && !strings.HasPrefix(basePath, "/") {
				basePath = "/" + basePath
			}
		}
	}
	if ver := strings.TrimPrefix(strings.TrimSpace(apiVersion), "v"); ver != "" {
		basePath += "/v" + ver
	}
	return reqHost, basePath + "/images/json?manifests=1&filters=" + url.QueryEscape(string(filtersJSON)), nil
}

type dockerDialStdioAddr string

func (a dockerDialStdioAddr) Network() string { return "stdio" }
func (a dockerDialStdioAddr) String() string  { return string(a) }

type dockerDialStdioConn struct {
	stdin     io.WriteCloser
	stdout    *io.PipeReader
	cancel    context.CancelFunc
	cmdDone   chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
}

func dialDockerStdioCommand(ctx context.Context, name string, args ...string) (*dockerDialStdioConn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	dialCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(dialCtx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Stderr = io.Discard

	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stdoutR, stdoutW := io.Pipe()
	cmd.Stdout = stdoutW

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdoutW.Close()
		_ = stdoutR.Close()
		cancel()
		return nil, err
	}

	cmdDone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		_ = stdoutW.Close()
		close(cmdDone)
	}()

	return &dockerDialStdioConn{
		stdin:   stdin,
		stdout:  stdoutR,
		cancel:  cancel,
		cmdDone: cmdDone,
	}, nil
}

func (c *dockerDialStdioConn) Read(b []byte) (int, error) {
	return c.stdout.Read(b)
}

func (c *dockerDialStdioConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	return c.stdin.Write(b)
}

func (c *dockerDialStdioConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		_ = c.stdin.Close()
		_ = c.stdout.Close()
		c.cancel()
		<-c.cmdDone
	})
	return nil
}

func (c *dockerDialStdioConn) LocalAddr() net.Addr  { return dockerDialStdioAddr("docker-stdio-local") }
func (c *dockerDialStdioConn) RemoteAddr() net.Addr { return dockerDialStdioAddr("docker-stdio-remote") }

func (c *dockerDialStdioConn) SetDeadline(t time.Time) error {
	if !t.IsZero() && time.Now().After(t) {
		_ = c.Close()
		return errors.New("deadline exceeded")
	}
	return nil
}

func (c *dockerDialStdioConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *dockerDialStdioConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

type dockerManifestPlatform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant"`
}

func parseDockerManifestsAvailable(body []byte, platform string) (available, decided bool) {
	if platform == "" {
		return false, false
	}
	var summaries []struct {
		Manifests []struct {
			Kind       string `json:"Kind"`
			Available  bool   `json:"Available"`
			Descriptor struct {
				Platform dockerManifestPlatform `json:"platform"`
			} `json:"Descriptor"`
			ImageData *struct {
				Platform dockerManifestPlatform `json:"Platform"`
			} `json:"ImageData"`
		} `json:"Manifests"`
	}
	if err := json.Unmarshal(body, &summaries); err != nil {
		return false, false
	}
	sawImageManifest := false
	matchedPlatform := false
	for _, summary := range summaries {
		for _, m := range summary.Manifests {
			if m.Kind != "" && m.Kind != "image" {
				continue
			}
			p := m.Descriptor.Platform
			if p.OS == "" && m.ImageData != nil {
				p = m.ImageData.Platform
			}
			if p.OS == "" || p.Architecture == "" {
				continue
			}
			sawImageManifest = true
			raw := p.OS + "/" + p.Architecture
			if p.Variant != "" {
				raw += "/" + p.Variant
			}
			if normalizeDockerPlatform(raw) == platform {
				matchedPlatform = true
				if m.Available {
					return true, true
				}
			}
		}
	}
	if matchedPlatform || sawImageManifest {
		return false, true
	}
	return false, false
}

func pullEnvoyImageIfMissing(platform string) error {
	if envoyImageCachedForPlatform(platform) {
		return nil
	}
	pullCtx, pullCancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer pullCancel()
	pullCmd := exec.CommandContext(pullCtx, "docker", "pull", envoyImage)
	// Bound pipe EOF waits if a configured Docker credential helper stalls on stderr after timeout.
	pullCmd.WaitDelay = 5 * time.Second
	if output, err := pullCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, output)
	}
	return nil
}

func staticBootstrap(snapshot *cachev3.Snapshot) (*bootstrapv3.Bootstrap, error) {
	routes := make(map[string]*routev3.RouteConfiguration)
	for name, resource := range snapshot.GetResources(resourcev3.RouteType) {
		routeConfig, ok := resource.(*routev3.RouteConfiguration)
		if !ok {
			return nil, fmt.Errorf("route resource %q has type %T", name, resource)
		}
		routes[name] = routeConfig
	}
	assignments := make(map[string]*endpointv3.ClusterLoadAssignment)
	for name, resource := range snapshot.GetResources(resourcev3.EndpointType) {
		assignment, ok := resource.(*endpointv3.ClusterLoadAssignment)
		if !ok {
			return nil, fmt.Errorf("endpoint resource %q has type %T", name, resource)
		}
		assignments[name] = assignment
	}
	secretResources := make(map[string]*tlsv3.Secret)
	for name, resource := range snapshot.GetResources(resourcev3.SecretType) {
		secret, ok := resource.(*tlsv3.Secret)
		if !ok {
			return nil, fmt.Errorf("secret resource %q has type %T", name, resource)
		}
		secretResources[name] = secret
	}

	listeners := make([]*listenerv3.Listener, 0, len(snapshot.GetResources(resourcev3.ListenerType)))
	for name, resource := range snapshot.GetResources(resourcev3.ListenerType) {
		listener, ok := resource.(*listenerv3.Listener)
		if !ok {
			return nil, fmt.Errorf("listener resource %q has type %T", name, resource)
		}
		cloned := proto.Clone(listener).(*listenerv3.Listener)
		for _, chain := range listenerChains(cloned) {
			if err := inlineDownstreamTLS(chain, secretResources); err != nil {
				return nil, fmt.Errorf("inline TLS on listener %q: %w", name, err)
			}
			for _, filter := range chain.Filters {
				if filter.Name != "envoy.filters.network.http_connection_manager" {
					continue
				}
				hcm := &hcmv3.HttpConnectionManager{}
				if err := filter.GetTypedConfig().UnmarshalTo(hcm); err != nil {
					return nil, fmt.Errorf("decode HCM on listener %q: %w", name, err)
				}
				rds := hcm.GetRds()
				if rds == nil {
					continue
				}
				routeConfig := routes[rds.RouteConfigName]
				if routeConfig == nil {
					return nil, fmt.Errorf("listener %q references missing route config %q", name, rds.RouteConfigName)
				}
				hcm.RouteSpecifier = &hcmv3.HttpConnectionManager_RouteConfig{
					RouteConfig: proto.Clone(routeConfig).(*routev3.RouteConfiguration),
				}
				typed, err := anypb.New(hcm)
				if err != nil {
					return nil, fmt.Errorf("encode static HCM on listener %q: %w", name, err)
				}
				filter.ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: typed}
			}
		}
		listeners = append(listeners, cloned)
	}

	clusters := make([]*clusterv3.Cluster, 0, len(snapshot.GetResources(resourcev3.ClusterType)))
	for name, resource := range snapshot.GetResources(resourcev3.ClusterType) {
		cluster, ok := resource.(*clusterv3.Cluster)
		if !ok {
			return nil, fmt.Errorf("cluster resource %q has type %T", name, resource)
		}
		cloned := proto.Clone(cluster).(*clusterv3.Cluster)
		if cloned.GetType() == clusterv3.Cluster_EDS {
			assignment := assignments[cloned.Name]
			if assignment == nil {
				return nil, fmt.Errorf("EDS cluster %q has no ClusterLoadAssignment", cloned.Name)
			}
			cloned.ClusterDiscoveryType = &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STATIC}
			cloned.EdsClusterConfig = nil
			cloned.LoadAssignment = proto.Clone(assignment).(*endpointv3.ClusterLoadAssignment)
		}
		clusters = append(clusters, cloned)
	}

	secrets := make([]*tlsv3.Secret, 0, len(secretResources))
	for _, secret := range secretResources {
		secrets = append(secrets, proto.Clone(secret).(*tlsv3.Secret))
	}

	return &bootstrapv3.Bootstrap{
		Node: &corev3.Node{Id: "flareway-envoy-component", Cluster: "flareway-envoy-component"},
		StaticResources: &bootstrapv3.Bootstrap_StaticResources{
			Listeners: listeners,
			Clusters:  clusters,
			Secrets:   secrets,
		},
		Admin: &bootstrapv3.Admin{Address: socketAddress("0.0.0.0", envoyAdminPort)},
	}, nil
}

func listenerChains(listener *listenerv3.Listener) []*listenerv3.FilterChain {
	chains := append([]*listenerv3.FilterChain(nil), listener.FilterChains...)
	if listener.DefaultFilterChain != nil {
		chains = append(chains, listener.DefaultFilterChain)
	}
	return chains
}

func inlineDownstreamTLS(chain *listenerv3.FilterChain, secrets map[string]*tlsv3.Secret) error {
	if chain.TransportSocket == nil {
		return nil
	}
	context := &tlsv3.DownstreamTlsContext{}
	if err := chain.TransportSocket.GetTypedConfig().UnmarshalTo(context); err != nil {
		return fmt.Errorf("decode downstream TLS context: %w", err)
	}
	if context.CommonTlsContext == nil || len(context.CommonTlsContext.TlsCertificateSdsSecretConfigs) == 0 {
		return nil
	}
	for _, reference := range context.CommonTlsContext.TlsCertificateSdsSecretConfigs {
		secret := secrets[reference.Name]
		if secret == nil || secret.GetTlsCertificate() == nil {
			return fmt.Errorf("TLS certificate secret %q not found", reference.Name)
		}
		context.CommonTlsContext.TlsCertificates = append(
			context.CommonTlsContext.TlsCertificates,
			proto.Clone(secret.GetTlsCertificate()).(*tlsv3.TlsCertificate),
		)
	}
	context.CommonTlsContext.TlsCertificateSdsSecretConfigs = nil
	typed, err := anypb.New(context)
	if err != nil {
		return fmt.Errorf("encode downstream TLS context: %w", err)
	}
	chain.TransportSocket.ConfigType = &corev3.TransportSocket_TypedConfig{TypedConfig: typed}
	return nil
}

func writeBootstrap(t *testing.T, bootstrap *bootstrapv3.Bootstrap) string {
	t.Helper()
	data, err := (protojson.MarshalOptions{UseProtoNames: true, Indent: "  "}).Marshal(bootstrap)
	if err != nil {
		t.Fatalf("marshal Envoy bootstrap: %v", err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("make Envoy bootstrap directory container-readable: %v", err)
	}
	path := filepath.Join(dir, "envoy.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write Envoy bootstrap: %v", err)
	}
	return path
}

func validateWithEnvoy(t *testing.T, configPath string) {
	t.Helper()
	requireDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	mount := configPath + ":/etc/envoy/envoy.json:ro"
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "-v", mount, envoyImage,
		"envoy", "--mode", "validate", "-c", "/etc/envoy/envoy.json")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Envoy rejected generated translator config: %v\n%s", err, output)
	}
}

type runningEnvoy struct {
	name         string
	listenerURL  string
	listenerURLs map[int]string
}

func isHostLoopbackPortAvailable(port int) bool {
	portStr := strconv.Itoa(port)
	if conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", portStr), 25*time.Millisecond); err == nil {
		_ = conn.Close()
		return false
	}
	lnLoopback, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", portStr))
	if err != nil {
		return false
	}
	_ = lnLoopback.Close()
	lnAny, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", portStr))
	if err != nil {
		return false
	}
	_ = lnAny.Close()
	return true
}

func reserveDockerPublishPorts(count int) ([]int, func(), error) {
	envoyHostPortInit.Do(func() {
		var seed [4]byte
		if _, err := rand.Read(seed[:]); err == nil {
			envoyHostPortCursor.Store(binary.BigEndian.Uint32(seed[:]))
		}
	})
	return reserveDockerPublishPortsWithCheck(count, &envoyHostPortMu, envoyAllocatedPorts, &envoyHostPortCursor, isHostLoopbackPortAvailable)
}

func reserveDockerPublishPortsWithCheck(
	count int,
	mu *sync.Mutex,
	allocated map[int]struct{},
	cursor *atomic.Uint32,
	isAvailable func(int) bool,
) ([]int, func(), error) {
	if count <= 0 {
		return nil, func() {}, nil
	}

	const span = nonLinuxDockerPortMax - nonLinuxDockerPortMin + 1
	mu.Lock()
	defer mu.Unlock()

	start := int(cursor.Load() % uint32(span))
	reserved := make([]int, 0, count)
	for offset := range span {
		port := nonLinuxDockerPortMin + ((start + offset) % span)
		if _, busy := allocated[port]; busy {
			continue
		}
		if !isAvailable(port) {
			continue
		}
		allocated[port] = struct{}{}
		reserved = append(reserved, port)
		if len(reserved) == count {
			cursor.Store(uint32((start + offset + 1) % span))
			var releaseOnce sync.Once
			release := func() {
				releaseOnce.Do(func() {
					mu.Lock()
					for _, p := range reserved {
						delete(allocated, p)
					}
					mu.Unlock()
				})
			}
			return reserved, release, nil
		}
	}
	for _, p := range reserved {
		delete(allocated, p)
	}
	return nil, func() {}, fmt.Errorf("no %d available host ports in [%d, %d]", count, nonLinuxDockerPortMin, nonLinuxDockerPortMax)
}

func dockerPublishPortArgs(containerPorts []int) ([]string, func(), error) {
	if runtime.GOOS == "linux" {
		args := make([]string, 0, len(containerPorts)*2)
		for _, port := range containerPorts {
			args = append(args, "-p", "127.0.0.1::"+strconv.Itoa(port))
		}
		return args, func() {}, nil
	}
	hostPorts, release, err := reserveDockerPublishPorts(len(containerPorts))
	if err != nil {
		return nil, func() {}, err
	}
	args := make([]string, 0, len(containerPorts)*2)
	for i, port := range containerPorts {
		args = append(args, "-p", "127.0.0.1:"+strconv.Itoa(hostPorts[i])+":"+strconv.Itoa(port))
	}
	return args, release, nil
}

func isDockerPortBindConflict(output string) bool {
	lower := strings.ToLower(output)
	for _, marker := range []string{
		"port is already allocated",
		"address already in use",
		"bind for 127.0.0.1:",
		"ports are not available",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isDockerMissingContainerOutput(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "no such container") || strings.Contains(lower, "no such object")
}

func runDockerCommandWithTimeout(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return string(out), err
}

func removeDockerContainerConfirmedWith(
	target string,
	runDockerFn func(timeout time.Duration, args ...string) (string, error),
) error {
	if target == "" {
		return nil
	}
	rmOut, rmErr := runDockerFn(20*time.Second, "rm", "-f", target)
	if rmErr == nil || isDockerMissingContainerOutput(rmOut) {
		return nil
	}
	inspectOut, inspectErr := runDockerFn(10*time.Second, "container", "inspect", "--format", "{{.Id}}", target)
	if inspectErr == nil {
		// Never embed inspect output when the container still exists in case daemon
		// output includes environment or command metadata.
		return fmt.Errorf("docker rm -f %s: %w (%s); container still exists",
			target, rmErr, strings.TrimSpace(rmOut))
	}
	if isDockerMissingContainerOutput(inspectOut) {
		return nil
	}
	return fmt.Errorf("docker rm -f %s: %w (%s); inspect: %v (%s)",
		target, rmErr, strings.TrimSpace(rmOut), inspectErr, strings.TrimSpace(inspectOut))
}

func removeDockerContainerConfirmed(target string) error {
	return removeDockerContainerConfirmedWith(target, runDockerCommandWithTimeout)
}

func tryStartEnvoyContainerWithPublishedPorts(
	registerCleanup func(func()),
	ports []int,
	publishArgsFn func([]int) ([]string, func(), error),
	allowRetry bool,
	startFn func(portArgs []string) (cleanupTarget string, output string, err error),
	removeFn func(target string) error,
	onCleanupErr func(target string, err error),
) (string, error) {
	registerPortAwareCleanup := func(target string, releasePorts func()) {
		registerCleanup(func() {
			if err := removeFn(target); err != nil {
				if onCleanupErr != nil {
					onCleanupErr(target, err)
				}
				return
			}
			releasePorts()
		})
	}

	const maxAttempts = 5
	for attempt := range maxAttempts {
		portArgs, releasePorts, err := publishArgsFn(ports)
		if err != nil {
			return "", fmt.Errorf("reserve Docker publish ports: %w", err)
		}
		cleanupTarget, output, startErr := startFn(portArgs)
		if startErr == nil {
			registerPortAwareCleanup(cleanupTarget, releasePorts)
			return cleanupTarget, nil
		}
		if rmErr := removeFn(cleanupTarget); rmErr != nil {
			if cleanupTarget != "" {
				registerPortAwareCleanup(cleanupTarget, releasePorts)
			} else {
				releasePorts()
			}
			return "", fmt.Errorf("start Envoy container: %w\n%s\nfailed container cleanup (%s): %v", startErr, output, cleanupTarget, rmErr)
		}
		releasePorts()
		if allowRetry && attempt+1 < maxAttempts && isDockerPortBindConflict(output) {
			continue
		}
		return "", fmt.Errorf("start Envoy container: %w\n%s", startErr, output)
	}
	return "", errors.New("exhausted Docker port publish attempts")
}

func startEnvoyContainerWithPublishedPorts(
	t *testing.T,
	ports []int,
	startFn func(portArgs []string) (cleanupTarget string, output string, err error),
) string {
	t.Helper()
	target, err := tryStartEnvoyContainerWithPublishedPorts(
		t.Cleanup,
		ports,
		dockerPublishPortArgs,
		runtime.GOOS != "linux",
		startFn,
		removeDockerContainerConfirmed,
		func(target string, err error) {
			t.Errorf("remove Envoy container %q during cleanup: %v", target, err)
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

// startEnvoy runs Envoy with listenerPort and any extraPorts published on
// loopback. listenerURL addresses listenerPort; listenerURLs maps every
// published listener port to its host address.
func startEnvoy(t *testing.T, configPath string, listenerPort int, extraPorts ...int) runningEnvoy {
	t.Helper()
	requireDocker(t)
	ports := append([]int{listenerPort}, extraPorts...)
	for _, port := range ports {
		if port <= 0 || port > 65535 {
			t.Fatalf("invalid Envoy listener port %d", port)
		}
	}
	publishPorts := append(append([]int(nil), ports...), envoyAdminPort)
	mount := configPath + ":/etc/envoy/envoy.json:ro"
	name := startEnvoyContainerWithPublishedPorts(t, publishPorts, func(portArgs []string) (string, string, error) {
		candidate := nextEnvoyContainerName("flareway-envoy")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		args := []string{"run", "-d", "--name", candidate, "--add-host", "host.docker.internal:host-gateway"}
		args = append(args, portArgs...)
		args = append(args,
			"-v", mount,
			envoyImage, "envoy", "-c", "/etc/envoy/envoy.json", "--concurrency", "1", "--disable-hot-restart",
		)
		output, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		return candidate, string(output), err
	})

	running := runningEnvoy{name: name, listenerURLs: make(map[int]string, len(ports))}
	for _, port := range ports {
		running.listenerURLs[port] = "http://" + dockerPort(t, name, port)
	}
	running.listenerURL = running.listenerURLs[listenerPort]
	return running
}

func listenerPort(bootstrap *bootstrapv3.Bootstrap) (int, error) {
	if bootstrap == nil || bootstrap.StaticResources == nil || len(bootstrap.StaticResources.Listeners) != 1 {
		return 0, fmt.Errorf("expected exactly one static listener")
	}
	socket := bootstrap.StaticResources.Listeners[0].GetAddress().GetSocketAddress()
	if socket == nil || socket.GetPortValue() == 0 {
		return 0, fmt.Errorf("static listener has no socket port")
	}
	return int(socket.GetPortValue()), nil
}

func dockerPort(t *testing.T, container string, port int) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "docker", "port", container, strconv.Itoa(port)+"/tcp").CombinedOutput()
	if err != nil {
		t.Fatalf("read Docker port for %s: %v\n%s", container, err, output)
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(lines) == 0 || lines[len(lines)-1] == "" {
		t.Fatalf("Docker returned no mapping for %s/%d", container, port)
	}
	address := strings.TrimSpace(lines[len(lines)-1])
	host, mappedPort, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatalf("parse Docker port %q: %v", address, err)
	}
	if host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, mappedPort)
}

func containerLogs(container string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "docker", "logs", container).CombinedOutput()
	if err != nil && len(output) == 0 {
		return err.Error()
	}
	return string(output)
}

func setClusterEndpoint(cluster *clusterv3.Cluster, host string, port int) {
	cluster.ClusterDiscoveryType = &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STRICT_DNS}
	cluster.EdsClusterConfig = nil
	cluster.LoadAssignment = &endpointv3.ClusterLoadAssignment{
		ClusterName: cluster.Name,
		Endpoints: []*endpointv3.LocalityLbEndpoints{{
			LbEndpoints: []*endpointv3.LbEndpoint{{
				HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{
					Hostname: host,
					Address:  socketAddress(host, port),
				}},
			}},
		}},
	}
}

func socketAddress(host string, port int) *corev3.Address {
	return &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
		Address:       host,
		PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: uint32(port)},
	}}}
}

func findCluster(bootstrap *bootstrapv3.Bootstrap, name string) (*clusterv3.Cluster, error) {
	for _, cluster := range bootstrap.StaticResources.Clusters {
		if cluster.Name == name {
			return cluster, nil
		}
	}
	return nil, fmt.Errorf("cluster %q not found", name)
}

func findClusterPrefix(bootstrap *bootstrapv3.Bootstrap, prefix string) (*clusterv3.Cluster, error) {
	var found *clusterv3.Cluster
	for _, cluster := range bootstrap.StaticResources.Clusters {
		if !strings.HasPrefix(cluster.Name, prefix) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("multiple clusters have prefix %q", prefix)
		}
		found = cluster
	}
	if found == nil {
		return nil, fmt.Errorf("cluster prefix %q not found", prefix)
	}
	return found, nil
}

func waitForHTTP(ctx context.Context, interval time.Duration, request func() (int, string, error), wantStatus int) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var lastStatus int
	var lastBody string
	var lastErr error
	for {
		lastStatus, lastBody, lastErr = request()
		if lastErr == nil && lastStatus == wantStatus {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for HTTP status %d: last status=%d body=%q error=%v: %w", wantStatus, lastStatus, lastBody, lastErr, ctx.Err())
		case <-ticker.C:
		}
	}
}

func TestNormalizeDockerPlatform(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		want string
	}{
		{raw: "", want: ""},
		{raw: "/", want: ""},
		{raw: "linux/amd64", want: "linux/amd64"},
		{raw: "linux/x86_64", want: "linux/amd64"},
		{raw: "LINUX/X86_64", want: "linux/amd64"},
		{raw: "linux/aarch64", want: "linux/arm64"},
		{raw: "linux/arm64/v8", want: "linux/arm64"},
		{raw: "linux/i386", want: "linux/386"},
		{raw: "linux/armhf", want: "linux/arm/v7"},
		{raw: "linux/armel", want: "linux/arm/v6"},
	}
	for _, tc := range cases {
		if got := normalizeDockerPlatform(tc.raw); got != tc.want {
			t.Errorf("normalizeDockerPlatform(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestParseDockerManifestsAvailable(t *testing.T) {
	t.Parallel()
	const multiArchJSON = `[
		{
			"Manifests": [
				{
					"Kind": "image",
					"Available": false,
					"Descriptor": {"platform": {"os": "linux", "architecture": "amd64"}}
				},
				{
					"Kind": "image",
					"Available": true,
					"Descriptor": {"platform": {"os": "linux", "architecture": "arm64"}}
				},
				{
					"Kind": "attestation",
					"Available": false,
					"Descriptor": {"platform": {"os": "unknown", "architecture": "unknown"}}
				}
			]
		}
	]`
	const classicEngineJSON = `[{"Id": "sha256:abc", "RepoTags": ["envoyproxy/envoy:v1.40.0"]}]`
	cases := []struct {
		name        string
		body        string
		platform    string
		wantAvail   bool
		wantDecided bool
	}{
		{name: "available variant", body: multiArchJSON, platform: "linux/arm64", wantAvail: true, wantDecided: true},
		{name: "unavailable or downloading variant", body: multiArchJSON, platform: "linux/amd64", wantAvail: false, wantDecided: true},
		{name: "alias resolves to unavailable variant", body: multiArchJSON, platform: "linux/x86_64", wantAvail: false, wantDecided: true},
		{name: "missing variant in populated manifests", body: multiArchJSON, platform: "linux/s390x", wantAvail: false, wantDecided: true},
		{name: "classic engine omitting Manifests is undecided", body: classicEngineJSON, platform: "linux/amd64", wantAvail: false, wantDecided: false},
		{name: "empty platform is undecided", body: multiArchJSON, platform: "", wantAvail: false, wantDecided: false},
	}
	for _, tc := range cases {
		gotAvail, gotDecided := parseDockerManifestsAvailable([]byte(tc.body), tc.platform)
		if gotAvail != tc.wantAvail || gotDecided != tc.wantDecided {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tc.name, gotAvail, gotDecided, tc.wantAvail, tc.wantDecided)
		}
	}
}

func TestDockerManifestRequest(t *testing.T) {
	t.Parallel()
	const wantSuffix = "/images/json?manifests=1&filters=%7B%22reference%22%3A%5B%22envoyproxy%2Fenvoy%3Av1.40.0%22%5D%7D"
	cases := []struct {
		name       string
		rawHost    string
		apiVersion string
		wantHost   string
		wantPath   string
	}{
		{
			name:     "default empty host and version",
			wantHost: "api.moby.localhost",
			wantPath: wantSuffix,
		},
		{
			name:       "bare tcp host without port defaults to 2375",
			rawHost:    "tcp://builder.example",
			apiVersion: "1.48",
			wantHost:   "builder.example:2375",
			wantPath:   "/v1.48" + wantSuffix,
		},
		{
			name:       "ipv6 tcp host without port defaults to 2375",
			rawHost:    "tcp://[::1]",
			apiVersion: "",
			wantHost:   "[::1]:2375",
			wantPath:   wantSuffix,
		},
		{
			name:       "v-prefixed api version and unix socket use dummy host without leaking socket path",
			rawHost:    "unix:///var/run/docker.sock",
			apiVersion: "v1.47",
			wantHost:   "api.moby.localhost",
			wantPath:   "/v1.47" + wantSuffix,
		},
		{
			name:       "named context tcp proxy base path and authority preserved with version",
			rawHost:    "tcp://proxy.example:2376/docker/",
			apiVersion: "1.48",
			wantHost:   "proxy.example:2376",
			wantPath:   "/docker/v1.48" + wantSuffix,
		},
		{
			name:       "schemeless tcp host with path preserves authority and path",
			rawHost:    "builder.example:2376/engine",
			apiVersion: "",
			wantHost:   "builder.example:2376",
			wantPath:   "/engine" + wantSuffix,
		},
	}
	for _, tc := range cases {
		gotHost, gotPath, err := dockerManifestRequest(tc.rawHost, tc.apiVersion, envoyImage)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if gotHost != tc.wantHost || gotPath != tc.wantPath {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", tc.name, gotHost, gotPath, tc.wantHost, tc.wantPath)
		}
	}
}

func TestQueryDockerManifestsViaStdio(t *testing.T) {
	t.Run("chunked 200 JSON decodes available and unavailable platforms", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		const testHost = "proxy.example:2376"
		const testPath = "/docker/v1.48/images/json?manifests=1&filters=%7B%22reference%22%3A%5B%22envoyproxy%2Fenvoy%3Av1.40.0%22%5D%7D"
		script := `
req_line=""
seen_host=0
seen_close=0
cr=$(printf '\r')
while IFS= read -r line; do
  line=${line%$cr}
  [ -z "$line" ] && break
  if [ -z "$req_line" ]; then
    req_line=$line
  elif [ "$line" = "Host: proxy.example:2376" ]; then
    seen_host=1
  elif [ "$line" = "Connection: close" ]; then
    seen_close=1
  fi
done
expected_req="GET /docker/v1.48/images/json?manifests=1&filters=%7B%22reference%22%3A%5B%22envoyproxy%2Fenvoy%3Av1.40.0%22%5D%7D HTTP/1.1"
if [ "$req_line" != "$expected_req" ] || [ "$seen_host" -ne 1 ] || [ "$seen_close" -ne 1 ]; then
  printf 'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
  exit 0
fi
body='[{"Manifests":[{"Kind":"image","Available":true,"Descriptor":{"platform":{"os":"linux","architecture":"arm64"}}},{"Kind":"image","Available":false,"Descriptor":{"platform":{"os":"linux","architecture":"amd64"}}}]}]'
hex=$(printf '%x' ${#body})
printf 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%s\r\n%s\r\n0\r\n\r\n' "$hex" "$body"
`
		avail, decided := queryDockerManifestsWithCommand(ctx, "linux/arm64", testHost, testPath, "sh", "-c", script)
		if !avail || !decided {
			t.Fatalf("linux/arm64: got (%v, %v), want (true, true)", avail, decided)
		}
		avail, decided = queryDockerManifestsWithCommand(ctx, "linux/amd64", testHost, testPath, "sh", "-c", script)
		if avail || !decided {
			t.Fatalf("linux/amd64: got (%v, %v), want (false, true)", avail, decided)
		}
	})

	t.Run("non-200 status falls back as undecided", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		script := `
while IFS= read -r line; do
  line=${line%$(printf '\r')}
  [ -z "$line" ] && break
done
printf 'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
`
		avail, decided := queryDockerManifestsWithCommand(ctx, "linux/amd64", "api.moby.localhost", "/images/json?manifests=1", "sh", "-c", script)
		if avail || decided {
			t.Fatalf("404 response: got (%v, %v), want (false, false)", avail, decided)
		}
	})

	t.Run("immediate process exit falls back promptly without blocking", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		start := time.Now()
		avail, decided := queryDockerManifestsWithCommand(ctx, "linux/amd64", "api.moby.localhost", "/images/json?manifests=1", "sh", "-c", "exit 1")
		if avail || decided {
			t.Fatalf("exit 1: got (%v, %v), want (false, false)", avail, decided)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("exit 1 took %v, expected prompt fallback", elapsed)
		}
	})
}

func TestIsHostLoopbackPortAvailable(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral loopback port: %v", err)
	}
	defer func() { _ = ln.Close() }()

	port := ln.Addr().(*net.TCPAddr).Port
	if isHostLoopbackPortAvailable(port) {
		t.Fatalf("expected busy port %d to be reported unavailable", port)
	}
}

func TestReserveDockerPublishPortsSkipsBusyAndAvoidsDuplicates(t *testing.T) {
	t.Parallel()
	const workers = 6
	const perWorker = 3

	busyPort := nonLinuxDockerPortMin
	var (
		mu        sync.Mutex
		allocated = make(map[int]struct{})
		cursor    atomic.Uint32
	)
	check := func(port int) bool {
		return port != busyPort
	}

	type result struct {
		ports   []int
		release func()
		err     error
	}
	results := make(chan result, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ports, release, rErr := reserveDockerPublishPortsWithCheck(perWorker, &mu, allocated, &cursor, check)
			results <- result{ports: ports, release: release, err: rErr}
		}()
	}
	wg.Wait()
	close(results)

	seen := make(map[int]struct{}, workers*perWorker)
	var releases []func()
	for res := range results {
		if res.err != nil {
			t.Fatalf("reserveDockerPublishPortsWithCheck: %v", res.err)
		}
		releases = append(releases, res.release)
		for _, p := range res.ports {
			if p < nonLinuxDockerPortMin || p > nonLinuxDockerPortMax {
				t.Fatalf("port %d outside [%d, %d]", p, nonLinuxDockerPortMin, nonLinuxDockerPortMax)
			}
			if p == busyPort {
				t.Fatalf("reserved busy port %d", p)
			}
			if _, dup := seen[p]; dup {
				t.Fatalf("duplicate reserved port %d", p)
			}
			seen[p] = struct{}{}
		}
	}
	for _, release := range releases {
		release()
		release()
	}

	portsAgain, releaseAgain, err := reserveDockerPublishPortsWithCheck(2, &mu, allocated, &cursor, check)
	if err != nil {
		t.Fatalf("reserve after release: %v", err)
	}
	releaseAgain()
	if len(portsAgain) != 2 || portsAgain[0] == portsAgain[1] {
		t.Fatalf("unexpected second reservation: %v", portsAgain)
	}
}

func TestRemoveDockerContainerConfirmedAndRetryGuards(t *testing.T) {
	t.Parallel()
	if err := removeDockerContainerConfirmedWith("cid-missing", func(_ time.Duration, args ...string) (string, error) {
		if args[0] == "rm" {
			return "Error response from daemon: No such container: cid-missing", errors.New("exit 1")
		}
		return "should not inspect", errors.New("unexpected")
	}); err != nil {
		t.Fatalf("expected no-such-container rm to succeed: %v", err)
	}

	assertInspectArgs := func(target string, args []string) {
		want := []string{"container", "inspect", "--format", "{{.Id}}", target}
		if len(args) != len(want) {
			t.Fatalf("unexpected inspect args %v, want %v", args, want)
		}
		for i := range want {
			if args[i] != want[i] {
				t.Fatalf("unexpected inspect arg[%d] = %q, want %q (%v)", i, args[i], want[i], args)
			}
		}
	}

	if err := removeDockerContainerConfirmedWith("cid-raced", func(_ time.Duration, args ...string) (string, error) {
		if args[0] == "rm" {
			return "timed out", errors.New("exit 1")
		}
		assertInspectArgs("cid-raced", args)
		return "Error: No such object: cid-raced", errors.New("exit 1")
	}); err != nil {
		t.Fatalf("expected inspect no-such-object to confirm absence: %v", err)
	}

	stuckErr := removeDockerContainerConfirmedWith("cid-stuck", func(_ time.Duration, args ...string) (string, error) {
		if args[0] == "rm" {
			return "daemon busy", errors.New("exit 1")
		}
		assertInspectArgs("cid-stuck", args)
		return "SECRET_PROXY_URL", nil
	})
	if stuckErr == nil {
		t.Fatal("expected error when container still exists after failed rm")
	}
	if !strings.Contains(stuckErr.Error(), "container still exists") {
		t.Fatalf("expected container-still-exists message, got %v", stuckErr)
	}
	if strings.Contains(stuckErr.Error(), "SECRET_PROXY_URL") {
		t.Fatalf("inspect output leaked into error: %v", stuckErr)
	}

	var cleanups []func()
	var cleanupErrs []string
	attempts := 0
	released := false
	rmFail := true
	_, startErr := tryStartEnvoyContainerWithPublishedPorts(
		func(fn func()) { cleanups = append(cleanups, fn) },
		[]int{envoyListenerPort},
		func([]int) ([]string, func(), error) {
			return []string{"-p", "127.0.0.1:34567:10080"}, func() { released = true }, nil
		},
		true,
		func(_ []string) (string, string, error) {
			attempts++
			return fmt.Sprintf("stuck-%d", attempts), "Bind for 127.0.0.1:34567 failed: port is already allocated.", errors.New("exit 125")
		},
		func(target string) error {
			if rmFail {
				return fmt.Errorf("rm failed for %s", target)
			}
			return nil
		},
		func(target string, err error) {
			cleanupErrs = append(cleanupErrs, fmt.Sprintf("%s: %v", target, err))
		},
	)
	if startErr == nil || !strings.Contains(startErr.Error(), "failed container cleanup (stuck-1)") {
		t.Fatalf("expected cleanup error without retry, got %v", startErr)
	}
	if attempts != 1 {
		t.Fatalf("expected retries to stop when removal fails, got %d attempts", attempts)
	}
	if released {
		t.Fatal("port reservation released before failed container removal was confirmed")
	}
	if len(cleanups) != 1 {
		t.Fatalf("expected 1 retained final cleanup hook, got %d", len(cleanups))
	}
	// If final cleanup still fails, reservation must remain held and the error surfaced.
	cleanups[0]()
	if released {
		t.Fatal("port reservation released despite failing final cleanup")
	}
	if len(cleanupErrs) != 1 || !strings.Contains(cleanupErrs[0], "stuck-1") {
		t.Fatalf("expected surfaced final cleanup error for stuck-1, got %v", cleanupErrs)
	}
	// Once removal confirms absence, reservation is released without new cleanup errors.
	rmFail = false
	cleanups[0]()
	if !released {
		t.Fatal("port reservation was not released after confirmed container removal")
	}
	if len(cleanupErrs) != 1 {
		t.Fatalf("expected no additional cleanup errors after successful removal, got %v", cleanupErrs)
	}
}

func TestIsDockerPortBindConflict(t *testing.T) {
	t.Parallel()
	cases := []struct {
		output string
		want   bool
	}{
		{output: "docker: Error response from daemon: driver failed programming external connectivity: Bind for 127.0.0.1:34567 failed: port is already allocated.", want: true},
		{output: "Error response from daemon: Ports are not available: exposing port TCP 127.0.0.1:34567 -> 0.0.0.0:10080: listen tcp 127.0.0.1:34567: bind: address already in use", want: true},
		{output: "docker: Error response from daemon: pull access denied", want: false},
	}
	for _, tc := range cases {
		if got := isDockerPortBindConflict(tc.output); got != tc.want {
			t.Errorf("isDockerPortBindConflict(%q) = %v, want %v", tc.output, got, tc.want)
		}
	}
}

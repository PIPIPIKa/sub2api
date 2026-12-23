package mihomo

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/proxyutil"
	"github.com/stretchr/testify/require"
)

// Only the child process trusts this throwaway certificate. No host trust
// settings are changed, and every client must verify the relay's DNS name.
func localTLSRelay(t *testing.T, dir string) (string, map[string]any) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	require.NoError(t, err)
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certPath := filepath.Join(dir, "relay.crt")
	keyPath := filepath.Join(dir, "relay.key")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), 0600))
	bin, err := exec.LookPath("mihomo")
	require.NoError(t, err)
	require.NoError(t, os.Symlink(bin, filepath.Join(dir, "core")))
	wrapper := filepath.Join(dir, "mihomo-test")
	const script = "#!/bin/sh\ndir=\"${0%/*}\"\nexport SSL_CERT_FILE=\"$dir/relay.crt\"\nexec \"$dir/core\" \"$@\"\n"
	require.NoError(t, os.WriteFile(wrapper, []byte(script), 0700))
	return wrapper, map[string]any{"enabled": true, "certificate_path": certPath, "key_path": keyPath}
}

// MIHOMO_TEST_RUNTIME=1 on Linux with mihomo and sing-box on PATH. Every
// inbound rewrites the same destination to a unique loopback HTTP server.
// A direct connection or the wrong relay cannot produce the expected reply.
func TestMihomoProtocolRuntime(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("MIHOMO_TEST_RUNTIME") != "1" {
		t.Skip("requires local mihomo and sing-box on Linux")
	}
	dir := t.TempDir()
	bin, tls := localTLSRelay(t, dir)
	const password = "test-only"
	cases := []struct {
		protocol, auth, options string
		user                    map[string]string
	}{
		{"vmess", nodeTestUUID, "security=tls", map[string]string{"uuid": nodeTestUUID}},
		{"vless", nodeTestUUID, "security=tls", map[string]string{"uuid": nodeTestUUID}},
		{"trojan", password, "security=tls", map[string]string{"password": password}},
		{"hysteria2", password, "alpn=h3", map[string]string{"password": password}},
		{"tuic", nodeTestUUID + ":" + password, "alpn=h3", map[string]string{"uuid": nodeTestUUID, "password": password}},
	}
	direct := httptest.NewServer(http.NotFoundHandler())
	defer direct.Close()
	var nodes []Entry
	var inbounds, rules []map[string]any
	for _, tc := range cases {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, tc.protocol)
		}))
		defer target.Close()
		dest, ok := target.Listener.Addr().(*net.TCPAddr)
		require.True(t, ok)
		port := ephemeralPort(t)
		relayTLS := maps.Clone(tls)
		if tc.protocol == "tuic" || tc.protocol == "hysteria2" {
			relayTLS["alpn"] = []string{"h3"}
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			addr, ok := conn.LocalAddr().(*net.UDPAddr)
			require.NoError(t, conn.Close())
			require.True(t, ok)
			port = addr.Port
		}
		inbounds = append(inbounds, map[string]any{
			"type": tc.protocol, "tag": tc.protocol, "listen": "127.0.0.1", "listen_port": port,
			"users": []map[string]string{tc.user}, "tls": relayTLS,
		})
		rules = append(rules, map[string]any{"inbound": tc.protocol, "action": "route", "outbound": "local", "override_address": "127.0.0.1", "override_port": dest.Port})
		uri := fmt.Sprintf("%s://%s@127.0.0.1:%d?%s&sni=relay.test", tc.protocol, tc.auth, port, tc.options)
		nodes = append(nodes, Entry{ID: int64(len(nodes) + 1), Protocol: tc.protocol, Host: "127.0.0.1", Port: port, Raw: uri})
	}
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"}, "inbounds": inbounds,
		"route": map[string]any{"rules": rules}, "outbounds": []map[string]any{{"type": "direct", "tag": "local"}},
	})
	require.NoError(t, err)
	file := filepath.Join(dir, "relays.json")
	require.NoError(t, os.WriteFile(file, raw, 0600))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay := exec.CommandContext(ctx, "sing-box", "run", "-D", dir, "-c", file)
	relay.Env = []string{"HOME=" + dir}
	var log bytes.Buffer
	relay.Stderr = &log
	require.NoError(t, relay.Start())
	defer func() {
		cancel()
		_ = relay.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", nodes[0].Port), time.Second)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 3*time.Second, 30*time.Millisecond)

	// A second TLS connection to the same relay with a different server
	// name must fail, even though we trust its certificate.
	badSNI := nodes[0]
	badSNI.ID = int64(len(nodes) + 1)
	badSNI.Raw = strings.Replace(badSNI.Raw, "relay.test", "other.test", 1)
	nodes = append(nodes, badSNI)
	stop, err := Start(bin, ephemeralPort(t)-1, func(context.Context) ([]Entry, error) {
		return append([]Entry(nil), nodes...), nil
	})
	require.NoError(t, err)
	defer stop()
	require.Equal(t, len(nodes), Status().Nodes, Status().Error)
	for _, n := range nodes {
		name := n.Protocol
		if n == badSNI {
			name = "reject-wrong-server-name"
		}
		t.Run(name, func(t *testing.T) {
			local, err := url.Parse(LocalURL(n))
			require.NoError(t, err)
			tr := &http.Transport{DisableKeepAlives: true}
			require.NoError(t, proxyutil.ConfigureTransportProxy(tr, local))
			client := http.Client{Transport: tr, Timeout: 4 * time.Second}
			resp, err := client.Get(direct.URL)
			if n == badSNI {
				if resp != nil {
					_ = resp.Body.Close()
				}
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, n.Protocol, string(body))
		})
	}
}

package mihomo

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const nodeTestUUID = "2ccbac1f-3ffe-4493-952a-e629ef23bcfa"
const nodeTestPublicKey = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU"

func vmessTestLink(payload string) string {
	return "vmess://" + base64.StdEncoding.EncodeToString([]byte(payload))
}

type nodeCase struct {
	name, raw, protocol string
	want                map[string]any
}

func shareLinkCases() []nodeCase {
	return []nodeCase{
		{
			"ss-sip002",
			"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:example:password")) + "@relay.invalid:443/#%E6%B5%8B%E8%AF%95",
			"ss", map[string]any{"password": "example:password", "cipher": "aes-128-gcm"},
		},
		{
			"ss-legacy",
			"ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:p@ssword@relay.invalid:443")),
			"ss", map[string]any{"password": "p@ssword", "cipher": "chacha20-ietf-poly1305"},
		},
		{
			"ss-plain",
			"ss://aes-256-gcm:p%40ss%2F%23%3A@relay.invalid:443",
			"ss", map[string]any{"password": "p@ss/#:", "cipher": "aes-256-gcm"},
		},
		{
			"ss-aes192",
			"ss://aes-192-gcm:example@relay.invalid:443",
			"ss", map[string]any{"cipher": "aes-192-gcm"},
		},
		{
			"ss-xchacha20",
			"ss://xchacha20-ietf-poly1305:example@relay.invalid:443",
			"ss", map[string]any{"cipher": "xchacha20-ietf-poly1305"},
		},
		{
			"ss-2022",
			"ss://2022-blake3-aes-128-gcm:MTIzNDU2Nzg5MDEyMzQ1Ng%3D%3D@relay.invalid:443",
			"ss", map[string]any{"password": "MTIzNDU2Nzg5MDEyMzQ1Ng==", "cipher": "2022-blake3-aes-128-gcm"},
		},
		{
			"vmess-ws",
			vmessTestLink(`{"v":"2","ps":"vm-test","id":"` + nodeTestUUID + `","add":"relay.invalid","port":"443","aid":0,"net":"ws","type":"none","tls":"tls","host":"cdn.invalid","path":"/ws","sni":"sni.invalid","fp":"chrome"}`),
			"vmess", map[string]any{"uuid": nodeTestUUID, "alterId": 0, "network": "ws", "tls": true, "servername": "sni.invalid", "client-fingerprint": "chrome", "cipher": "auto", "ws-opts": map[string]any{"path": "/ws", "headers": map[string]string{"Host": "cdn.invalid"}}},
		},
		{
			"vmess-grpc",
			vmessTestLink(`{"v":2,"id":"` + nodeTestUUID + `","add":"relay.invalid","port":443,"aid":"0","scy":"aes-128-gcm","net":"grpc","path":"service","tls":"tls","alpn":"h2"}`),
			"vmess", map[string]any{"cipher": "aes-128-gcm", "network": "grpc", "alpn": []string{"h2"}, "grpc-opts": map[string]string{"grpc-service-name": "service"}},
		},
		{
			"vmess-url",
			"vmess://" + nodeTestUUID + "@relay.invalid:443?type=tcp&security=tls&encryption=auto",
			"vmess", map[string]any{"uuid": nodeTestUUID, "tls": true, "network": "tcp", "cipher": "auto"},
		},
		{
			"vless-ws",
			"vless://" + nodeTestUUID + "@relay.invalid:443?security=tls&type=ws&path=%2Fws%3Fed%3D1024&host=cdn.invalid&encryption=none&alpn=h2,http%2F1.1",
			"vless", map[string]any{"uuid": nodeTestUUID, "network": "ws", "tls": true, "alpn": []string{"h2", "http/1.1"}},
		},
		{
			"vless-reality",
			"vless://" + nodeTestUUID + "@relay.invalid:443?encryption=none&type=tcp&security=reality&flow=xtls-rprx-vision&sni=sni.invalid&pbk=" + nodeTestPublicKey + "&sid=001122ff",
			"vless", map[string]any{"flow": "xtls-rprx-vision", "tls": true, "client-fingerprint": "chrome", "reality-opts": map[string]string{"public-key": nodeTestPublicKey, "short-id": "001122ff"}},
		},
		{
			"vless-grpc",
			"vless://" + nodeTestUUID + "@relay.invalid:443?type=grpc&security=tls&serviceName=fixture",
			"vless", map[string]any{"network": "grpc", "grpc-opts": map[string]string{"grpc-service-name": "fixture"}},
		},
		{
			"trojan",
			"trojan://pass%40word@relay.invalid:443?sni=example.invalid&alpn=h2,http%2F1.1",
			"trojan", map[string]any{"password": "pass@word", "sni": "example.invalid", "network": "tcp"},
		},
		{
			"trojan-ws",
			"trojan://password@relay.invalid:443?security=tls&type=ws&host=example.invalid&path=%2Fws",
			"trojan", map[string]any{"password": "password", "network": "ws"},
		},
		{
			"trojan-grpc",
			"trojan://password@relay.invalid:443?security=tls&type=grpc&serviceName=svc",
			"trojan", map[string]any{"network": "grpc", "grpc-opts": map[string]string{"grpc-service-name": "svc"}},
		},
		{
			"hy2-alias",
			"hy2://pass@relay.invalid:443/?sni=example.invalid&obfs=salamander&obfs-password=testing&insecure=0",
			"hysteria2", map[string]any{"password": "pass", "sni": "example.invalid", "obfs": "salamander", "obfs-password": "testing"},
		},
		{
			"hysteria2",
			"hysteria2://user:pass@relay.invalid:443",
			"hysteria2", map[string]any{"password": "user:pass"},
		},
		{
			"tuic-v4",
			"tuic://token-only@relay.invalid:443?alpn=h3&disable_sni=1",
			"tuic", map[string]any{"token": "token-only", "disable-sni": true},
		},
		{
			"tuic-v5",
			"tuic://" + nodeTestUUID + ":p%40ss@relay.invalid:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=test.invalid",
			"tuic", map[string]any{"uuid": nodeTestUUID, "password": "p@ss", "congestion-controller": "bbr", "udp-relay-mode": "native", "sni": "test.invalid"},
		},
	}
}

func TestParseShareLinks(t *testing.T) {
	for _, tc := range shareLinkCases() {
		t.Run(tc.name, func(t *testing.T) {
			n, err := Parse(tc.raw)
			require.NoError(t, err)
			require.Equal(t, tc.raw, n.Raw)
			require.Equal(t, tc.protocol, n.Protocol)
			require.Equal(t, "relay.invalid", n.Host)
			require.Equal(t, 443, n.Port)
			require.Equal(t, tc.protocol, n.Config["type"])
			require.Equal(t, n.Host, n.Config["server"])
			require.Equal(t, n.Port, n.Config["port"])
			for k, v := range tc.want {
				require.Equal(t, v, n.Config[k], k)
			}
			if tc.name == "ss-sip002" {
				require.Equal(t, "测试", n.Name)
			}
			if tc.name == "vmess-ws" {
				require.Equal(t, "vm-test", n.Name)
			}
			data, err := json.Marshal(n)
			require.NoError(t, err)
			for _, key := range []string{"Raw", "Config", "password", nodeTestUUID} {
				require.NotContains(t, string(data), key)
			}
		})
	}
	n, err := Parse("  TROJAN://example@[2001:db8::42]:8443#Test%20Node  ")
	require.NoError(t, err)
	require.Equal(t, "2001:db8::42", n.Host)
	require.Equal(t, "Test Node", n.Name)
	require.Equal(t, "TROJAN://example@[2001:db8::42]:8443#Test%20Node", n.Raw)
	require.True(t, IsProtocol("hy2"))
	require.False(t, IsProtocol("http"))
}

func TestVMessJSONBooleanTLS(t *testing.T) {
	raw := vmessTestLink(`{"v":"2","add":"relay.invalid","port":443,"id":"` + nodeTestUUID + `","tls":true}`)
	n, err := Parse(raw)
	require.NoError(t, err)
	require.Equal(t, true, n.Config["tls"])
}

func TestInvalidShareLinks(t *testing.T) {
	v := "vless://" + nodeTestUUID + "@relay.invalid:443?"
	const tr = "trojan://secret@relay.invalid:443"
	for i, raw := range []string{
		"", "http://example.invalid", "unsupported://secret@relay.invalid:443",
		"trojan://secret@777.0.0.1:443", tr + "?fp=unknown",
		tr + strings.Repeat("a", maxNodeBytes), tr + "#bad%xx", tr + "#bad%00", tr + "#" + strings.Repeat("x", 101),
		tr + "?sni=one&sni=two", tr + "?sni=one&SNI=two", tr + "?sni=one&serverName=two",
		tr + "?private-key=/etc/secret", tr + "?type=ws&host=x%0D%0Aorigin:evil", tr + "?type=ws&path=https://relay.invalid",
		tr + "?dialer-proxy=DIRECT", tr + "?security=none", tr + "?type=unknown", tr + "?allowInsecure=1",
		"trojan://pass@a:0", "trojan://pass@a:65536", "trojan://pass@a:xx", "trojan://pass@a", "trojan://pass@-a:443",
		"trojan://@relay.invalid:443", "trojan://pass%00@a:443", "trojan://secret@bad host:443", "trojan://secret@a:443/invalid",
		"vless://bad@relay.invalid:443", "tuic://bad:pass@relay.invalid:443", "tuic://" + nodeTestUUID + "@relay.invalid:443",
		v + "security=reality&sni=x", v + "security=reality&pbk=" + nodeTestPublicKey + "&sni=x&sid=bad", v + "type=grpc&mode=multi", v + "flow=xtls-rprx-vision", v + "type=ws&flow=xtls-rprx-vision&security=tls",
		v + "type=tcp&headerType=http", v + "encryption=unsupported", v + "security=none&sni=foo",
		"ss://invalid:secret@a:123", "ss://aes-128-gcm:pass@a:123/?plugin=secret", "ss://aes-128-gcm:@a:123", "ss://2022-blake3-aes-128-gcm:bad@a:123",
		"hy2://secret@a:123?obfs=salamander", "hy2://secret@a:123?obfs-password=secret", "hy2://secret@a:123?insecure=true",
		"vmess://%%%", vmessTestLink(`{"v":2,"v":"2"}`), vmessTestLink(`{"id":"` + nodeTestUUID + `","port":443,"add":"relay.invalid","external-controller":"secret"}`), vmessTestLink(`{"add":"a","id":"` + nodeTestUUID + `","port":1,"net":"kcp"}`),
	} {
		n, err := Parse(raw)
		require.Error(t, err, "case %d", i)
		require.Empty(t, n.Raw)
		require.Empty(t, n.Config)
		require.NotContains(t, err.Error(), "secret")
		require.NotContains(t, err.Error(), nodeTestUUID)
	}
}

// Set MIHOMO_TEST_CONFIG=1 with a local mihomo on PATH to validate without listeners,
// DNS queries or a proxy server. All credentials below are synthetic fixtures.
func TestMihomoShareLinkConfig(t *testing.T) {
	if os.Getenv("MIHOMO_TEST_CONFIG") != "1" {
		t.Skip("MIHOMO_TEST_CONFIG is not set")
	}
	d := t.TempDir()
	var proxies []map[string]any
	for i, tc := range shareLinkCases() {
		n, err := Parse(tc.raw)
		require.NoError(t, err)
		n.Config["name"] = fmt.Sprintf("node-%d", i)
		proxies = append(proxies, n.Config)
	}
	cfg, err := json.Marshal(map[string]any{"proxies": proxies, "rules": []string{"MATCH,REJECT"}, "geo-auto-update": false})
	require.NoError(t, err)
	file := filepath.Join(d, "config.json")
	require.NoError(t, os.WriteFile(file, cfg, 0600))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "mihomo", "-t", "-d", d, "-f", file).CombinedOutput()
	require.NoError(t, err, "%s", out)
}

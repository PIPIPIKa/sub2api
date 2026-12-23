package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/adminaccess"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

const sampleShare = "ss://YWVzLTEyOC1nY206dGVzdA@example.org:8080#Sample"

func previewHTTP(t *testing.T, path, body string, scoped bool) *httptest.ResponseRecorder {
	t.Helper()
	h := NewProxyHandler(nil)
	router := gin.New()
	router.GET("/mihomo/status", h.MihomoStatus)
	router.POST("/mihomo/preview", h.MihomoPreview)
	method := http.MethodPost
	if path == "/mihomo/status" {
		method = http.MethodGet
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if scoped {
		req = req.WithContext(adminaccess.WithPrincipal(req.Context(), &adminaccess.Principal{Policy: adminaccess.Policy{GlobalPermissions: []string{"proxies.read"}}}))
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	return w
}

func TestMihomoPreviewLinks(t *testing.T) {
	input := sampleShare + "\r\n\t" + sampleShare + "\n" + strings.ReplaceAll(sampleShare, "Sample", "Other label") + "\ninvalid secret link\n"
	for _, text := range []string{input, base64.StdEncoding.EncodeToString([]byte(input)), base64.RawURLEncoding.EncodeToString([]byte(input))} {
		raw, err := json.Marshal(gin.H{"password": text})
		require.NoError(t, err)
		w := previewHTTP(t, "/mihomo/preview", string(raw), false)
		require.Equal(t, http.StatusOK, w.Code)
		require.NotContains(t, w.Body.String(), "invalid secret link")
		var reply struct {
			Data mihomoPreviewResult `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &reply))
		require.Len(t, reply.Data.Proxies, 1)
		p := reply.Data.Proxies[0]
		require.Equal(t, "ss", p.Protocol)
		require.Equal(t, "example.org", p.Host)
		require.Equal(t, 8080, p.Port)
		require.Equal(t, "Sample", p.Name)
		require.Equal(t, "", p.Username)
		require.Equal(t, sampleShare, p.Password)
		require.Equal(t, 2, reply.Data.Duplicate)
		require.Equal(t, 1, reply.Data.Invalid)
		require.NotContains(t, service.RedactAuditBody(raw, "application/json"), text)
	}
}

func TestMihomoPreviewBoundaries(t *testing.T) {
	for _, path := range []string{"/mihomo/status", "/mihomo/preview"} {
		require.Equal(t, http.StatusForbidden, previewHTTP(t, path, "{}", true).Code)
	}
	require.Equal(t, http.StatusOK, previewHTTP(t, "/mihomo/status", "", false).Code)
	for _, s := range []string{"", "   ", "http://localhost/private-secret", "https://u:private-secret@example.com/file", "https://[::1]/private-secret", "https://127.0.0.1/private-secret", strings.Repeat(sampleShare+"\n", 257), strings.Repeat("x", 1<<20)} {
		b, err := json.Marshal(gin.H{"password": s})
		require.NoError(t, err)
		w := previewHTTP(t, "/mihomo/preview", string(b), false)
		require.Equal(t, http.StatusBadRequest, w.Code)
		require.NotContains(t, w.Body.String(), "private-secret")
		require.NotContains(t, w.Body.String(), sampleShare)
	}
	w := previewHTTP(t, "/mihomo/preview", `{"password":"private-secret"} {"password":"x"}`, false)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.NotContains(t, w.Body.String(), "private-secret")
	w = previewHTTP(t, "/mihomo/preview", `{"password":"vless://private-secret@invalid.invalid:1234"}`, false)
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "private-secret")
}

func TestMihomoSubscriptionIPs(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "0.0.0.0", "0.1.2.3", "169.254.169.254", "10.10.10.10", "192.168.1.1", "172.30.40.5", "100.100.100.200", "168.63.129.16", "198.18.0.1", "192.0.2.1", "192.88.99.1", "224.0.0.1", "240.1.2.3", "::", "::1", "::ffff:127.0.0.1", "ff02::1", "fc00::1", "fe80::2%eth0", "64:ff9b::7f00:1", "2001:db8::1", "2002:7f00:1::"} {
		require.False(t, publicSubscriptionAddr(netip.MustParseAddr(s)), s)
	}
	for _, s := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		require.True(t, publicSubscriptionAddr(netip.MustParseAddr(s)), s)
	}
	resolve := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		require.Equal(t, "feeds.example", host)
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	_, err := subscriptionAddresses(context.Background(), "feeds.example:443", resolve)
	require.Error(t, err)
	addresses, err := subscriptionAddresses(context.Background(), "feeds.example:9443", func(_ context.Context, network, host string) ([]netip.Addr, error) {
		require.Equal(t, "ip", network)
		require.Equal(t, "feeds.example", host)
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2606:4700:4700::1111")}, nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"8.8.8.8:9443", "[2606:4700:4700::1111]:9443"}, addresses)
}

type subscriptionTransport func(*http.Request) (*http.Response, error)

func TestMihomoRemoteNodesExcludePrivateRelays(t *testing.T) {
	links := []string{
		sampleShare, "trojan://test@example.org:443",
		"trojan://test@127.0.0.1:443", "trojan://test@localhost:443",
		"trojan://test@mixed.example:443", "trojan://test@internal.example:443",
	}
	result, err := parseMihomoSubscription(strings.Join(links, "\n"))
	require.NoError(t, err)
	require.Len(t, result.Proxies, 6)
	result.filterRemoteNodes(t.Context(), func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "example.org":
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		case "mixed.example":
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("::1")}, nil
		default:
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
	})
	require.Equal(t, 4, result.Invalid)
	require.Len(t, result.Proxies, 2)
	require.Equal(t, sampleShare, result.Proxies[0].Password)
	require.Equal(t, links[1], result.Proxies[1].Password)
}

func (f subscriptionTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestMihomoSubscriptionFetch(t *testing.T) {
	for _, tc := range []struct {
		code    int
		body    string
		success bool
	}{
		{200, sampleShare, true}, {302, "", false}, {200, strings.Repeat("x", 1<<20+1), false}, {403, "private-secret", false},
	} {
		calls := 0
		transport := subscriptionTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			require.Empty(t, r.Header.Get("Authorization"))
			require.Empty(t, r.Header.Get("Cookie"))
			require.Equal(t, "https://feeds.example/list/?token=private-secret", r.URL.String())
			return &http.Response{StatusCode: tc.code, Header: http.Header{"Location": []string{"https://elsewhere.example"}}, Body: io.NopCloser(bytes.NewBufferString(tc.body)), Request: r}, nil
		})
		result, err := fetchMihomoSubscription(context.Background(), "https://feeds.example/list/?token=private-secret", transport)
		require.Equal(t, 1, calls)
		if tc.success {
			require.NoError(t, err)
			require.Equal(t, sampleShare, result)
		} else {
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private-secret")
		}
	}
}

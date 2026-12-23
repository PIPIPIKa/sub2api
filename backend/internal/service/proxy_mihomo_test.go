//go:build unit

package service

import (
	"context"
	"os"
	"testing"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/mihomo"
	"github.com/stretchr/testify/require"
)

const testMihomoLink = "trojan://test-share-credential@node.example:443#test"

func TestMihomoCreateRejectedBeforePersistence(t *testing.T) {
	t.Setenv("SUB2API_MIHOMO_BIN", "")
	stop, err := StartMihomo(nil)
	require.NoError(t, err)
	t.Cleanup(stop)
	require.False(t, mihomo.Status().Enabled)

	// The stub panics on an unexpected write.
	repo := &proxyRepoStub{}
	admin := &adminServiceImpl{proxyRepo: repo}
	svc := NewProxyService(repo)
	for _, tc := range []struct {
		name, protocol, host, username, link, reason string
		port                                         int
	}{
		{"disabled", "trojan", "node.example", "", testMihomoLink, "MIHOMO_DISABLED", 443},
		{"malformed", "trojan", "node.example", "", "test-share-credential", "INVALID_MIHOMO_NODE", 443},
		{"wrong protocol", "vmess", "node.example", "", testMihomoLink, "INVALID_MIHOMO_NODE", 443},
		{"wrong host", "trojan", "other.example", "", testMihomoLink, "INVALID_MIHOMO_NODE", 443},
		{"wrong port", "trojan", "node.example", "", testMihomoLink, "INVALID_MIHOMO_NODE", 8443},
		{"native username", "trojan", "node.example", "user", testMihomoLink, "INVALID_MIHOMO_NODE", 443},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, adminErr := admin.CreateProxy(t.Context(), &CreateProxyInput{
				Protocol: tc.protocol, Host: tc.host, Port: tc.port, Username: tc.username, Password: tc.link,
			})
			_, err := svc.Create(t.Context(), CreateProxyRequest{
				Protocol: tc.protocol, Host: tc.host, Port: tc.port, Username: tc.username, Password: tc.link,
			})
			for _, got := range []error{adminErr, err} {
				require.Error(t, got)
				require.Equal(t, tc.reason, infraerrors.Reason(got))
				require.NotContains(t, got.Error(), "test-share-credential")
			}
		})
	}
}

// Keep the supervisor enabled with an empty snapshot so no executable is launched.
type mihomoWriteRepo struct {
	*updatingProxyRepoStub
}

func (r *mihomoWriteRepo) ListActive(context.Context) ([]Proxy, error) { return nil, nil }

func (r *mihomoWriteRepo) Create(_ context.Context, p *Proxy) error {
	p.ID = 7
	copy := *p
	r.proxy = &copy
	return nil
}

func TestMihomoCreateAndEditPreserveManagedCredentials(t *testing.T) {
	repo := &mihomoWriteRepo{&updatingProxyRepoStub{proxyRepoStub: &proxyRepoStub{}}}
	bin, err := os.Executable()
	require.NoError(t, err)
	t.Setenv("SUB2API_MIHOMO_BIN", bin)
	t.Setenv("SUB2API_MIHOMO_PORT_BASE", "24000")
	stop, err := StartMihomo(repo)
	require.NoError(t, err)
	t.Cleanup(stop)
	admin := &adminServiceImpl{proxyRepo: repo}
	ctx := t.Context()
	created, err := admin.CreateProxy(ctx, &CreateProxyInput{
		Protocol: "trojan", Host: "node.example", Port: 443, Password: " " + testMihomoLink + " ",
	})
	require.NoError(t, err)
	require.Equal(t, testMihomoLink, repo.proxy.Password)
	require.Equal(t, mihomo.UnavailableURL, created.URL())

	_, err = admin.UpdateProxy(ctx, created.ID, &UpdateProxyInput{Name: "renamed"})
	require.NoError(t, err)
	require.Equal(t, testMihomoLink, repo.proxy.Password)
	require.Equal(t, "renamed", repo.proxy.Name)

	_, err = admin.UpdateProxy(ctx, created.ID, &UpdateProxyInput{Host: "other.example"})
	require.Equal(t, "INVALID_MIHOMO_NODE", infraerrors.Reason(err))
	_, err = admin.UpdateProxy(ctx, created.ID, &UpdateProxyInput{Protocol: "http"})
	require.Equal(t, "PROXY_TYPE_CHANGE", infraerrors.Reason(err))
	require.Equal(t, 1, repo.updateCalls)
	require.Equal(t, "node.example", repo.proxy.Host)

	next := "hy2://replacement@other.example:8443"
	_, err = admin.UpdateProxy(ctx, created.ID, &UpdateProxyInput{
		Protocol: "hysteria2", Host: "other.example", Port: 8443, Password: &next,
	})
	require.NoError(t, err)
	require.Equal(t, next, repo.proxy.Password)
	require.Equal(t, 2, repo.updateCalls)
}

type mihomoProbeCache map[int64]*ProxyLatencyInfo

func (cache mihomoProbeCache) GetProxyLatencies(context.Context, []int64) (map[int64]*ProxyLatencyInfo, error) {
	return cache, nil
}

func (cache mihomoProbeCache) SetProxyLatency(_ context.Context, id int64, info *ProxyLatencyInfo) error {
	cache[id] = info
	return nil
}

func TestMihomoDisabledFailsClosedOnRequestsAndProbes(t *testing.T) {
	repo := &updatingProxyRepoStub{proxyRepoStub: &proxyRepoStub{}, proxy: &Proxy{
		ID: 7, Protocol: "trojan", Host: "node.example", Port: 443, Password: testMihomoLink, Status: StatusActive,
	}}
	ctx := t.Context()
	cache := mihomoProbeCache{7: {Success: true, IPAddress: "192.0.2.7"}}
	admin := &adminServiceImpl{proxyRepo: repo, proxyLatencyCache: cache}
	addr, err := NewProxyService(repo).GetURL(ctx, 7)
	require.NoError(t, err)
	require.Equal(t, mihomo.UnavailableURL, addr)
	require.NotEmpty(t, addr, "empty proxy URL means direct access")
	result, err := admin.TestProxy(ctx, 7)
	require.NoError(t, err)
	require.False(t, result.Success)
	require.NotContains(t, result.Message, "test-share-credential")
	require.False(t, cache[7].Success, "the failed probe must replace a stale success")
	require.Empty(t, cache[7].IPAddress)
	quality, err := admin.CheckProxyQuality(ctx, 7)
	require.NoError(t, err)
	require.Equal(t, 1, quality.FailedCount)
	require.Zero(t, quality.PassedCount)
	require.Equal(t, "failed", cache[7].QualityStatus)

	_, err = admin.UpdateProxy(ctx, 7, &UpdateProxyInput{Status: "inactive"})
	require.NoError(t, err)
	_, err = admin.UpdateProxy(ctx, 7, &UpdateProxyInput{Status: StatusActive})
	require.Equal(t, "MIHOMO_DISABLED", infraerrors.Reason(err))
	require.Equal(t, "inactive", repo.proxy.Status)
}

func TestMihomoDisabledLeavesNativeProxyUsable(t *testing.T) {
	repo := &mihomoWriteRepo{&updatingProxyRepoStub{proxyRepoStub: &proxyRepoStub{}}}
	svc := NewProxyService(repo)
	native, err := svc.Create(t.Context(), CreateProxyRequest{
		Protocol: "socks5h", Host: "node.example", Port: 443, Username: "user", Password: "pass",
	})
	require.NoError(t, err)
	addr, err := native.probeURL(t.Context())
	require.NoError(t, err)
	require.Equal(t, "socks5h://user:pass@node.example:443", addr)

	protocol, link := "trojan", testMihomoLink
	_, err = svc.Update(t.Context(), native.ID, UpdateProxyRequest{Protocol: &protocol, Password: &link})
	require.Equal(t, "PROXY_TYPE_CHANGE", infraerrors.Reason(err))
	require.Zero(t, repo.updateCalls)
	require.Equal(t, "pass", repo.proxy.Password)
}

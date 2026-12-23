package mihomo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/proxyutil"
	"github.com/stretchr/testify/require"
)

func testEntry(id int64, port int, secret string) Entry {
	return Entry{ID: id, Protocol: "ss", Host: "127.0.0.1", Port: port, Raw: fmt.Sprintf("ss://aes-128-gcm:%s@127.0.0.1:%d#test", secret, port)}
}

func TestMihomoBindings(t *testing.T) {
	a, b := testEntry(1, 1, "first"), testEntry(2, 2, "second")
	routes, raw, err := buildConfig([]Entry{a, b}, nil, 24000)
	require.NoError(t, err)
	require.Equal(t, 24001, routes[a.ID].port)
	require.NotEqual(t, routes[a.ID].password, routes[b.ID].password)
	require.NotContains(t, string(raw), "0.0.0.0")
	require.NotContains(t, string(raw), "external-controller")
	require.Contains(t, string(raw), "MATCH,REJECT")
	require.Equal(t, UnavailableURL, LocalURL(a))
	require.False(t, Status().Enabled)
	_, _, err = buildConfig([]Entry{a, a}, nil, 24000)
	require.Error(t, err)
	_, _, err = buildConfig([]Entry{testEntry(50000, 2, "secret")}, nil, 24000)
	require.Error(t, err)
	b.Raw = testEntry(2, 2, "updated").Raw
	newer, _, err := buildConfig([]Entry{a, b}, routes, 24000)
	require.NoError(t, err)
	require.Equal(t, routes[1], newer[1])
	require.NotEqual(t, routes[2].password, newer[2].password)
	b.Host = "wrong.invalid"
	_, _, err = buildConfig([]Entry{b}, routes, 24000)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "updated")
}

func ephemeralPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	a, ok := l.Addr().(*net.TCPAddr)
	require.True(t, ok)
	require.NoError(t, l.Close())
	return a.Port
}

// Set MIHOMO_TEST_RUNTIME=1 with mihomo and sing-box on PATH. No internet
// connection is required. Two isolated ports must not share the same egress.
func TestMihomoLocalRuntime(t *testing.T) {
	if os.Getenv("MIHOMO_TEST_RUNTIME") != "1" {
		t.Skip("requires local mihomo and sing-box")
	}
	bin, err := exec.LookPath("mihomo")
	require.NoError(t, err)
	dir := t.TempDir()
	if runtime.GOOS == "linux" {
		// Record only the PID of this fixture's own child. A marker lets us
		// exercise a failed config check without installing invalid software.
		require.NoError(t, os.Symlink(bin, filepath.Join(dir, "core")))
		bin = filepath.Join(dir, "test-core")
		const wrapper = `#!/bin/sh
dir="${0%/*}"
if [ "$5" = "-t" ]; then
  [ ! -f "$dir/reject" ] || exit 1
else
  printf %s "$$" > "$dir/pid"
fi
exec "$dir/core" "$@"
`
		require.NoError(t, os.WriteFile(bin, []byte(wrapper), 0700))
	}
	remote := ephemeralPort(t)
	backend := map[string]any{"log": map[string]any{"level": "error"}, "inbounds": []map[string]any{{"type": "shadowsocks", "network": "tcp", "listen": "127.0.0.1", "listen_port": remote, "method": "aes-128-gcm", "password": "test-only"}}}
	raw, err := json.Marshal(backend)
	require.NoError(t, err)
	file := filepath.Join(dir, "server.json")
	require.NoError(t, os.WriteFile(file, raw, 0600))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := exec.CommandContext(ctx, "sing-box", "run", "-D", dir, "-c", file)
	require.NoError(t, server.Start())
	defer func() { cancel(); _ = server.Wait() }()
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", remote), time.Second)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}, 3*time.Second, 30*time.Millisecond)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "through-ss") }))
	defer target.Close()
	a := testEntry(1, remote, "test-only")
	b := testEntry(2, ephemeralPort(t), "bad-node")
	var mu sync.Mutex
	nodes := []Entry{a, b}
	set := func(entries ...Entry) { mu.Lock(); nodes = entries; mu.Unlock(); Changed() }
	listenBase := ephemeralPort(t) - 1
	stop, err := Start(bin, listenBase, func(context.Context) ([]Entry, error) {
		mu.Lock()
		defer mu.Unlock()
		return append([]Entry{}, nodes...), nil
	})
	require.NoError(t, err)
	defer stop()
	require.Equal(t, 2, Status().Nodes, Status().Error)
	probe := func(link string) bool {
		u, e := url.Parse(link)
		if e != nil {
			return false
		}
		tr := &http.Transport{DisableKeepAlives: true}
		if proxyutil.ConfigureTransportProxy(tr, u) != nil {
			return false
		}
		c := http.Client{Transport: tr, Timeout: 2 * time.Second}
		resp, e := c.Get(target.URL)
		if e != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		text, e := io.ReadAll(resp.Body)
		return e == nil && string(text) == "through-ss"
	}
	require.True(t, probe(LocalURL(a)))
	require.False(t, probe(LocalURL(b)))
	require.False(t, probe(fmt.Sprintf("socks5h://127.0.0.1:%d", listenBase+1)))
	oldURL := LocalURL(a)
	// A failed addition must not interrupt an existing account's egress.
	busy, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", listenBase+3))
	require.NoError(t, err)
	defer func() { _ = busy.Close() }()
	c := testEntry(3, remote, "test-only")
	set(a, b, c)
	require.Eventually(t, func() bool { return Status().Error != "" }, 6*time.Second, 50*time.Millisecond)
	require.Equal(t, 2, Status().Nodes, Status().Error)
	require.Equal(t, UnavailableURL, LocalURL(c))
	require.True(t, probe(oldURL))
	require.NoError(t, busy.Close())
	set(a, b, c)
	require.Eventually(t, func() bool { return Status().Nodes == 3 }, 6*time.Second, 50*time.Millisecond)
	oldC := LocalURL(c)
	require.True(t, probe(oldC))
	invalid := testEntry(4, remote, "test-only")
	invalid.Raw = "broken"
	set(a, b, invalid)
	require.Eventually(t, func() bool { return Status().Nodes == 2 && Status().Error != "" }, 6*time.Second, 50*time.Millisecond)
	require.Eventually(t, func() bool { return !probe(oldC) }, 3*time.Second, 50*time.Millisecond)
	require.True(t, probe(oldURL))
	set(testEntry(1, b.Port, "bad-node"), testEntry(2, remote, "test-only"))
	newB := testEntry(2, remote, "test-only")
	require.Eventually(t, func() bool { return LocalURL(newB) != UnavailableURL }, 7*time.Second, 80*time.Millisecond)
	require.Equal(t, UnavailableURL, LocalURL(a))
	require.False(t, probe(oldURL))
	require.True(t, probe(LocalURL(newB)))
	if runtime.GOOS == "linux" {
		prev := LocalURL(newB)
		pidText, err := os.ReadFile(filepath.Join(dir, "pid"))
		require.NoError(t, err)
		pid, err := strconv.Atoi(string(pidText))
		require.NoError(t, err)
		child, err := os.FindProcess(pid)
		require.NoError(t, err)
		require.NoError(t, child.Kill())
		require.Eventually(t, func() bool { return LocalURL(newB) == UnavailableURL }, time.Second, 20*time.Millisecond)
		require.Eventually(t, func() bool { return LocalURL(newB) != UnavailableURL }, 6*time.Second, 50*time.Millisecond)
		require.False(t, probe(prev))
		require.True(t, probe(LocalURL(newB)))
		marker := filepath.Join(dir, "reject")
		require.NoError(t, os.WriteFile(marker, nil, 0600))
		replacement := testEntry(2, remote, "test-only")
		replacement.Raw += "-renamed"
		set(replacement)
		require.Eventually(t, func() bool { return Status().Error == "Mihomo rejected the configuration" }, 3*time.Second, 50*time.Millisecond)
		require.Equal(t, UnavailableURL, LocalURL(newB))
		require.NoError(t, os.Remove(marker))
		set(replacement)
		require.Eventually(t, func() bool { return LocalURL(replacement) != UnavailableURL }, 3*time.Second, 50*time.Millisecond)
		require.True(t, probe(LocalURL(replacement)))
	}
	set()
	require.Eventually(t, func() bool { return !Status().Running }, 3*time.Second, 50*time.Millisecond)
	require.False(t, probe(LocalURL(newB)))
}

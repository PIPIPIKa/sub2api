package mihomo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

// Entry identifies the upstream, never the bridge socket. All workers use the
// same source of truth; cached account snapshots cannot resurrect old routes.
type Entry struct {
	ID             int64
	Protocol, Host string
	Port           int
	Raw            string `json:"-"`
}

func (e Entry) Validate() (Node, error) {
	node, err := Parse(e.Raw)
	if err != nil {
		return Node{}, err
	}
	if node.Protocol != e.Protocol || node.Host != e.Host || node.Port != e.Port {
		return Node{}, errors.New("proxy fields do not match the share link")
	}
	return node, nil
}

type RuntimeStatus struct {
	Enabled bool   `json:"enabled"`
	Running bool   `json:"running"`
	Nodes   int    `json:"nodes"`
	Error   string `json:"error,omitempty"`
}
type binding struct {
	entry    Entry
	port     int
	password string
}

func (b binding) addr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(b.port)) }

type state struct {
	RuntimeStatus
	routes map[int64]binding
}

type Loader func(context.Context) ([]Entry, error)
type manager struct {
	bin   string
	dir   string
	base  int
	load  Loader
	state atomic.Pointer[state]
	wake  chan struct{}
	done  chan struct{}
	// Only the supervisor goroutine may access the child.
	child  *exec.Cmd
	exited chan struct{}
	// On configuration errors a withdrawn route may still own its port.
	// Keep actual listener ownership separate from the published subset.
	installed map[int64]binding
}

var running atomic.Pointer[manager]

func Status() RuntimeStatus {
	if m := running.Load(); m != nil {
		return m.state.Load().RuntimeStatus
	}
	return RuntimeStatus{}
}

// Return a nonempty, non-routable URL on every failure. Empty means DIRECT
// in the gateway, which would expose an account's traffic on the wrong IP.
const UnavailableURL = "socks5h://127.0.0.1:0"

func LocalURL(e Entry) string {
	if m := running.Load(); m != nil {
		if route, ok := m.state.Load().routes[e.ID]; ok && route.entry == e {
			return (&url.URL{Scheme: "socks5h", Host: route.addr(), User: url.UserPassword("sub2api", route.password)}).String()
		}
	}
	return UnavailableURL
}

func Changed() {
	if m := running.Load(); m != nil {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
}

func Start(bin string, base int, load Loader) (func(), error) {
	if !filepath.IsAbs(bin) || base < 1024 || base >= 65535 || load == nil {
		return nil, errors.New("invalid Mihomo binary path, port base or proxy loader")
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return nil, errors.New("configured Mihomo executable unavailable")
	}
	dir, err := os.MkdirTemp("", "sub2api-mihomo-")
	if err != nil {
		return nil, errors.New("cannot create private Mihomo directory")
	}
	m := &manager{bin: path, dir: dir, base: base, load: load, wake: make(chan struct{}, 1), done: make(chan struct{})}
	m.state.Store(&state{RuntimeStatus: RuntimeStatus{Enabled: true}})
	if !running.CompareAndSwap(nil, m) {
		_ = os.RemoveAll(dir)
		return nil, errors.New("another Mihomo supervisor is running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.sync(ctx)
	go m.loop(ctx)
	return func() {
		running.CompareAndSwap(m, nil)
		cancel()
		<-m.done
	}, nil
}

func (m *manager) loop(ctx context.Context) {
	defer close(m.done)
	defer func() { m.stop(); _ = os.RemoveAll(m.dir) }()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.exited:
			m.exited = nil
			m.child = nil
			m.installed = nil
			m.publish(nil, "Mihomo exited; retrying")
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		case <-m.wake:
			// Batch imports cause a burst of notifications.
			select {
			case <-ctx.Done():
				return
			case <-time.After(150 * time.Millisecond):
			}
			select {
			case <-m.wake:
			default:
			}
		case <-ticker.C:
		}
		m.sync(ctx)
	}
}

func (m *manager) publish(routes map[int64]binding, msg string) {
	m.state.Store(&state{RuntimeStatus: RuntimeStatus{Enabled: true, Running: m.child != nil, Nodes: len(routes), Error: msg}, routes: routes})
}

func (m *manager) stop() {
	m.installed = nil
	if m.child == nil {
		return
	}
	_ = m.child.Process.Kill()
	<-m.exited
	m.child = nil
	m.exited = nil
}

// Exclude only the affected node. In particular, never send SOCKS credentials
// to a port already held by another process when adding a new listener.
func (m *manager) available(list []Entry, old map[int64]binding) ([]Entry, string) {
	ready := make([]Entry, 0, len(list))
	var issue string
	for _, e := range list {
		prev, exists := old[e.ID]
		if exists && prev.entry == e {
			ready = append(ready, e)
			continue
		}
		if _, err := e.Validate(); err != nil {
			issue = fmt.Sprintf("Invalid Mihomo proxy #%d", e.ID)
			continue
		}
		if e.ID <= 0 || e.ID > int64(65535-m.base) {
			issue = fmt.Sprintf("Proxy #%d exceeds Mihomo port range", e.ID)
			continue
		}
		if !exists {
			b := binding{port: m.base + int(e.ID)}
			probe, err := net.Listen("tcp4", b.addr())
			if err != nil {
				issue = fmt.Sprintf("Local port %d unavailable for proxy #%d", b.port, e.ID)
				continue
			}
			_ = probe.Close()
		}
		ready = append(ready, e)
	}
	return ready, issue
}

func (m *manager) sync(ctx context.Context) {
	timeout, cancel := context.WithTimeout(ctx, 5*time.Second)
	list, err := m.load(timeout)
	cancel()
	if err != nil {
		m.publish(m.state.Load().routes, "Cannot load proxy configuration")
		return
	}
	old := m.installed
	if sameEntries(old, list) && m.child != nil {
		m.publish(old, "")
		return
	}
	list, issue := m.available(list, old)
	active := filepath.Join(m.dir, "config.json")
	if len(list) == 0 {
		m.stop()
		_ = os.Remove(active)
		m.publish(nil, issue)
		return
	}
	if sameEntries(old, list) && m.child != nil {
		m.publish(old, issue)
		return
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	// During replacement or a failed validation, old snapshots must not
	// continue routing through a removed or replaced node.
	retained := make(map[int64]binding, len(old))
	for _, e := range list {
		if b, ok := old[e.ID]; ok && b.entry == e {
			retained[e.ID] = b
		}
	}
	m.publish(retained, issue)
	routes, config, err := buildConfig(list, old, m.base)
	if err != nil {
		m.publish(retained, err.Error())
		return
	}
	staged := filepath.Join(m.dir, "next.json")
	defer func() { _ = os.Remove(staged) }()
	if err = os.WriteFile(staged, config, 0600); err != nil {
		m.publish(retained, "Cannot write private Mihomo configuration")
		return
	}
	// Reject an invalid candidate before touching any running listeners.
	testCtx, cancelTest := context.WithTimeout(ctx, 8*time.Second)
	check := m.command(testCtx, staged, true)
	err = check.Run()
	cancelTest()
	if err != nil {
		m.publish(retained, "Mihomo rejected the configuration")
		return
	}
	if os.Rename(staged, active) != nil {
		m.publish(retained, "Cannot install Mihomo configuration")
		return
	}
	if m.child != nil && runtime.GOOS != "windows" {
		if m.child.Process.Signal(syscall.Signal(1)) != nil {
			m.stop()
		}
	} else {
		m.stop()
	}
	reloading := m.child != nil
	if !reloading {
		cmd := m.command(ctx, active, false)
		if cmd.Start() != nil {
			m.publish(nil, "Cannot start Mihomo")
			return
		}
		m.child = cmd
		exited := make(chan struct{})
		m.exited = exited
		go func() { _ = cmd.Wait(); close(exited) }()
	}
	// Only publish routes whose local listener accepts the expected credentials.
	// An occupied port must not silently become someone else's proxy.
	deadline := time.Now().Add(4 * time.Second)
	for id, b := range routes {
		if prev, ok := old[id]; ok && prev == b && reloading {
			continue
		}
		for !authenticated(b) {
			if time.Now().After(deadline) {
				delete(routes, id)
				issue = fmt.Sprintf("Mihomo listener unavailable for proxy #%d", id)
				break
			}
			select {
			case <-m.exited:
				m.stop()
				m.publish(nil, "Mihomo failed to start")
				return
			case <-ctx.Done():
				return
			case <-time.After(60 * time.Millisecond):
			}
		}
	}
	if len(routes) == 0 {
		m.stop()
	} else {
		m.installed = routes
	}
	m.publish(routes, issue)
}

func sameEntries(old map[int64]binding, list []Entry) bool {
	if len(old) != len(list) {
		return false
	}
	for _, e := range list {
		if b, ok := old[e.ID]; !ok || b.entry != e {
			return false
		}
	}
	return true
}

func (m *manager) command(ctx context.Context, file string, check bool) *exec.Cmd {
	args := []string{"-d", m.dir, "-f", file}
	if check {
		args = append(args, "-t")
	}
	// Only the operator-supplied absolute executable path is used. Never inherit
	// application credentials or print the core's potentially sensitive output.
	cmd := exec.CommandContext(ctx, m.bin, args...)
	cmd.Dir = m.dir
	cmd.Env = []string{"HOME=" + m.dir, "XDG_CONFIG_HOME=" + m.dir, "GOMAXPROCS=" + strconv.Itoa(runtime.GOMAXPROCS(0))}
	if runtime.GOOS == "windows" {
		cmd.Env = append(cmd.Env, "SystemRoot="+os.Getenv("SystemRoot"))
	}
	return cmd
}

func authenticated(b binding) bool {
	conn, err := net.DialTimeout("tcp", b.addr(), 160*time.Millisecond)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if conn.SetDeadline(time.Now().Add(250*time.Millisecond)) != nil {
		return false
	}
	var resp [2]byte
	if _, err = conn.Write([]byte{5, 1, 2}); err != nil {
		return false
	}
	if _, err = io.ReadFull(conn, resp[:]); err != nil || resp != [2]byte{5, 2} {
		return false
	}
	const user = "sub2api"
	auth := append([]byte{1, byte(len(user))}, user...)
	auth = append(auth, byte(len(b.password)))
	auth = append(auth, b.password...)
	if _, err = conn.Write(auth); err != nil {
		return false
	}
	_, err = io.ReadFull(conn, resp[:])
	return err == nil && resp == [2]byte{1, 0}
}

func buildConfig(list []Entry, old map[int64]binding, base int) (map[int64]binding, []byte, error) {
	routes := make(map[int64]binding, len(list))
	proxies := make([]map[string]any, 0, len(list))
	listeners := make([]map[string]any, 0, len(list))
	for _, e := range list {
		node, err := e.Validate()
		if err != nil {
			return nil, nil, fmt.Errorf("invalid Mihomo proxy #%d", e.ID)
		}
		if e.ID <= 0 || e.ID > int64(65535-base) {
			return nil, nil, fmt.Errorf("proxy #%d exceeds Mihomo port range", e.ID)
		}
		if _, ok := routes[e.ID]; ok {
			return nil, nil, errors.New("duplicate Mihomo proxy ID")
		}
		b := old[e.ID]
		if b.entry != e {
			var random [20]byte
			if _, err := rand.Read(random[:]); err != nil {
				return nil, nil, errors.New("cannot create local proxy credentials")
			}
			b = binding{entry: e, port: base + int(e.ID), password: hex.EncodeToString(random[:])}
		}
		tag := "node-" + strconv.FormatInt(e.ID, 10)
		node.Config["name"] = tag
		routes[e.ID] = b
		proxies = append(proxies, node.Config)
		listeners = append(listeners, map[string]any{"type": "socks", "name": "in-" + tag, "listen": "127.0.0.1", "port": b.port, "udp": false, "proxy": tag, "users": []map[string]string{{"username": "sub2api", "password": b.password}}})
	}
	data, err := json.Marshal(map[string]any{"mode": "rule", "log-level": "silent", "allow-lan": false, "ipv6": false, "geo-auto-update": false, "dns": map[string]bool{"enable": false}, "profile": map[string]bool{"store-selected": false}, "listeners": listeners, "proxies": proxies, "rules": []string{"MATCH,REJECT"}})
	return routes, data, err
}

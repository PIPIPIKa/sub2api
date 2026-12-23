package service

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/mihomo"
)

// Keep provider credentials in the existing secret column. The normal admin
// DTO omits them; direct proxies retain their historical field semantics.
func (p *Proxy) mihomoEntry() mihomo.Entry {
	return mihomo.Entry{ID: p.ID, Protocol: p.Protocol, Host: p.Host, Port: p.Port, Raw: p.Password}
}

func validateManagedProxy(p *Proxy) error {
	if !mihomo.IsProtocol(p.Protocol) {
		return nil
	}
	node, err := p.mihomoEntry().Validate()
	if err != nil || p.Username != "" {
		return infraerrors.BadRequest("INVALID_MIHOMO_NODE", "Invalid or inconsistent Mihomo share link")
	}
	if !mihomo.Status().Enabled && p.Status == StatusActive {
		return infraerrors.BadRequest("MIHOMO_DISABLED", "Configure SUB2API_MIHOMO_BIN before enabling a managed proxy")
	}
	p.Password = node.Raw
	return nil
}

// A managed link must never become a cleartext native-proxy password by
// changing the protocol alone.
func validateProxyTransition(previous string, p *Proxy) error {
	if mihomo.IsProtocol(previous) != mihomo.IsProtocol(p.Protocol) {
		return infraerrors.BadRequest("PROXY_TYPE_CHANGE", "Create a separate proxy when switching between native and managed protocols")
	}
	return validateManagedProxy(p)
}

func StartMihomo(repo ProxyRepository) (func(), error) {
	path := strings.TrimSpace(os.Getenv("SUB2API_MIHOMO_BIN"))
	if path == "" {
		return func() {}, nil
	}
	base := 24000
	if v := os.Getenv("SUB2API_MIHOMO_PORT_BASE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1024 || n >= 65535 {
			return nil, errors.New("invalid SUB2API_MIHOMO_PORT_BASE")
		}
		base = n
	}
	return mihomo.Start(path, base, func(ctx context.Context) ([]mihomo.Entry, error) {
		proxies, err := repo.ListActive(ctx)
		if err != nil {
			return nil, err
		}
		var entries []mihomo.Entry
		now := time.Now()
		for i := range proxies {
			p := &proxies[i]
			if mihomo.IsProtocol(p.Protocol) && p.IsActive() && !p.IsExpired(now) {
				entries = append(entries, p.mihomoEntry())
			}
		}
		return entries, nil
	})
}

func (p *Proxy) probeURL(ctx context.Context) (string, error) {
	if !mihomo.IsProtocol(p.Protocol) {
		return p.URL(), nil
	}
	if addr := p.URL(); addr != mihomo.UnavailableURL {
		return addr, nil
	}
	if !mihomo.Status().Enabled || !p.IsActive() || p.IsExpired(time.Now()) {
		return "", errors.New("the selected node or Mihomo is disabled")
	}
	// Wait only on admin probes. Never stall gateway requests for a core reload.
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(70 * time.Millisecond)
	defer ticker.Stop()
	mihomo.Changed()
	for {
		select {
		case <-wait.Done():
			return "", errors.New("the Mihomo listener is not ready")
		case <-ticker.C:
			if addr := p.URL(); addr != mihomo.UnavailableURL {
				return addr, nil
			}
		}
	}
}

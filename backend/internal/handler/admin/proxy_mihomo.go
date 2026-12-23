package admin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/adminaccess"
	"github.com/Wei-Shaw/sub2api/internal/pkg/mihomo"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/util/urlvalidator"
	"github.com/gin-gonic/gin"
)

const (
	maxSubscriptionSize  = 1 << 20
	maxSubscriptionNodes = 256
)

type mihomoPreviewItem struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type mihomoPreviewResult struct {
	Proxies   []mihomoPreviewItem `json:"proxies"`
	Invalid   int                 `json:"invalid"`
	Duplicate int                 `json:"duplicate"`
}

// The restricted proxies.read permission only covers redacted proxy options.
func allowMihomoAdmin(c *gin.Context) bool {
	c.Header("Cache-Control", "no-store")
	if adminaccess.RestrictedFromContext(c.Request.Context()) != nil {
		response.Forbidden(c, "Full administrator access required")
		return false
	}
	return true
}

func (h *ProxyHandler) MihomoStatus(c *gin.Context) {
	if allowMihomoAdmin(c) {
		response.Success(c, mihomo.Status())
	}
}

func (h *ProxyHandler) MihomoPreview(c *gin.Context) {
	if !allowMihomoAdmin(c) {
		return
	}
	// Keep sensitive links in a password field so the audit log redacts them.
	var input struct {
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, maxSubscriptionSize))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || strings.TrimSpace(input.Password) == "" {
		response.BadRequest(c, "Expected subscription content or a share link (1 MiB maximum)")
		return
	}
	raw := strings.TrimSpace(input.Password)
	remote := !strings.ContainsAny(raw, "\r\n") && (strings.HasPrefix(strings.ToLower(raw), "https://") || strings.HasPrefix(strings.ToLower(raw), "http://"))
	if remote {
		transport := &http.Transport{
			DialContext:            dialSubscription,
			DisableKeepAlives:      true,
			TLSHandshakeTimeout:    5 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
		}
		content, err := fetchMihomoSubscription(c.Request.Context(), raw, transport)
		if err != nil {
			response.BadRequest(c, "Cannot load subscription. Use a public HTTPS URL without redirects, or paste the links.")
			return
		}
		raw = content
	}
	result, err := parseMihomoSubscription(raw)
	if err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	if remote {
		result.filterRemoteNodes(c.Request.Context(), net.DefaultResolver.LookupNetIP)
	}
	response.Success(c, result)
}

// Do not offer internal endpoints supplied by a remote feed for automatic
// probing on import. Explicitly entered private relays remain supported.
// This check is point-in-time; the operator still needs to trust the feed.
func (result *mihomoPreviewResult) filterRemoteNodes(ctx context.Context, resolve func(context.Context, string, string) ([]netip.Addr, error)) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	limit := make(chan struct{}, 12)
	allowed := make(map[string]*bool)
	for _, node := range result.Proxies {
		if _, seen := allowed[node.Host]; seen {
			continue
		}
		ok := new(bool)
		allowed[node.Host] = ok
		limit <- struct{}{}
		wg.Go(func() {
			defer func() { <-limit }()
			address := net.JoinHostPort(node.Host, strconv.Itoa(node.Port))
			_, err := subscriptionAddresses(ctx, address, resolve)
			*ok = err == nil
		})
	}
	wg.Wait()
	public := result.Proxies[:0]
	for _, node := range result.Proxies {
		if *allowed[node.Host] {
			public = append(public, node)
		} else {
			result.Invalid++
		}
	}
	result.Proxies = public
}

func parseMihomoSubscription(raw string) (mihomoPreviewResult, error) {
	result := mihomoPreviewResult{Proxies: []mihomoPreviewItem{}}
	if !strings.Contains(raw, "://") {
		// Accept common standard and URL-safe subscription encodings. Never
		// dereference URLs discovered in a downloaded or decoded list.
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			b, err := encoding.DecodeString(strings.TrimSpace(raw))
			if err == nil && utf8.Valid(b) {
				raw = string(b)
				break
			}
		}
	}
	seen := make(map[string]struct{})
	for line := range strings.SplitSeq(strings.TrimPrefix(raw, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(result.Proxies)+result.Invalid+result.Duplicate >= maxSubscriptionNodes {
			return mihomoPreviewResult{}, errors.New("preview accepts at most 256 nodes")
		}
		node, err := mihomo.Parse(line)
		if err != nil {
			result.Invalid++
			continue
		}
		// Deduplicate by outbound configuration, independent of display label.
		key, err := json.Marshal(node.Config)
		if err != nil {
			return mihomoPreviewResult{}, errors.New("invalid proxy configuration")
		}
		if _, ok := seen[string(key)]; ok {
			result.Duplicate++
			continue
		}
		seen[string(key)] = struct{}{}
		result.Proxies = append(result.Proxies, mihomoPreviewItem{
			Name: node.Name, Protocol: node.Protocol, Host: node.Host, Port: node.Port, Password: node.Raw,
		})
	}
	return result, nil
}

// Never expose transport or URL errors: they can contain the subscription token.
var errSubscription = errors.New("subscription unavailable")

func fetchMihomoSubscription(ctx context.Context, raw string, transport http.RoundTripper) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || strings.Contains(u.Hostname(), "%") || strings.HasSuffix(u.Host, ":") {
		return "", errSubscription
	}
	if _, err = urlvalidator.ValidateHTTPSURL(raw, urlvalidator.ValidationOptions{}); err != nil {
		return "", errSubscription
	}
	// Keep the provider's exact path/escaping, including a trailing slash.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return "", errSubscription
	}
	client := http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errSubscription
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxSubscriptionSize {
		return "", errSubscription
	}
	content, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionSize+1))
	if err != nil || len(content) > maxSubscriptionSize || !utf8.Valid(content) || len(content) == 0 {
		return "", errSubscription
	}
	return string(content), nil
}

// IsGlobalUnicast alone also accepts private, CGNAT and special-use addresses.
var nonPublicSubscriptionRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), // Azure platform virtual IP
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

func publicSubscriptionAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, prefix := range nonPublicSubscriptionRanges {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func subscriptionAddresses(ctx context.Context, address string, resolve func(context.Context, string, string) ([]netip.Addr, error)) ([]string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || urlvalidator.IsBlockedHost(strings.TrimSuffix(host, ".")) {
		return nil, errSubscription
	}
	ips, err := resolve(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errSubscription
	}
	addresses := make([]string, 0, len(ips))
	for _, ip := range ips {
		if !publicSubscriptionAddr(ip) {
			return nil, errSubscription
		}
		addresses = append(addresses, net.JoinHostPort(ip.Unmap().String(), port))
	}
	return addresses, nil
}

func dialSubscription(ctx context.Context, network, address string) (net.Conn, error) {
	// Resolve exactly once; validate the entire answer before dialing a literal.
	addresses, err := subscriptionAddresses(ctx, address, net.DefaultResolver.LookupNetIP)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	for _, target := range addresses {
		conn, err := d.DialContext(ctx, network, target)
		if err == nil {
			return conn, nil
		}
	}
	return nil, errSubscription
}

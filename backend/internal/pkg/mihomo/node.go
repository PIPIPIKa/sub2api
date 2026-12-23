// Package mihomo converts supported share links into outbound configurations.
package mihomo

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const maxNodeBytes = 16 << 10

// Config contains secrets. Only the generated local core configuration needs it.
type Node struct {
	Name, Protocol, Host string
	Raw                  string `json:"-"`
	Port                 int
	Config               map[string]any `json:"-"`
}

func IsProtocol(protocol string) bool { return Supported(protocol) }

func Supported(protocol string) bool {
	switch strings.ToLower(protocol) {
	case "ss", "vmess", "vless", "trojan", "hysteria2", "hy2", "tuic":
		return true
	}
	return false
}

var (
	errNode      = errors.New("invalid Mihomo share link")
	errAuth      = errors.New("invalid node credentials or cipher")
	errOptions   = errors.New("invalid or unsupported node options")
	errTransport = errors.New("unsupported node transport or security mode")
)

func validText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// Parse accepts a single share URI, not arbitrary core config. Never propagate
// net/url errors: they embed the user's link, including its password.
func Parse(raw string) (Node, error) {
	if len(raw) > maxNodeBytes || !validText(raw) {
		return Node{}, errNode
	}
	raw = strings.TrimSpace(raw)
	node, err := parseNode(raw)
	if err != nil {
		return Node{}, err
	}
	node.Raw = raw
	return node, nil
}

func parseNode(raw string) (Node, error) {
	scheme, body, ok := strings.Cut(raw, "://")
	if !ok || !Supported(scheme) {
		return Node{}, errNode
	}
	scheme = strings.ToLower(scheme)
	if scheme == "hy2" {
		scheme = "hysteria2"
	}
	body, label, _ := strings.Cut(body, "#")
	name, err := url.PathUnescape(label)
	if err != nil || !validText(name) {
		return Node{}, errNode
	}
	name = strings.TrimSpace(name)
	if scheme == "vmess" && !strings.Contains(body, "@") {
		return parseVMess(body, name)
	}
	if scheme == "ss" {
		return parseSS(body, name)
	}

	u, err := url.Parse(scheme + "://" + body)
	if err != nil || u.User == nil || (u.Path != "" && u.Path != "/") {
		return Node{}, errNode
	}
	node, err := makeNode(scheme, name, u.Hostname(), u.Port())
	if err != nil {
		return Node{}, err
	}
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	if user == "" || !validText(user) || !validText(pass) {
		return Node{}, errAuth
	}
	q, err := readOptions(u.RawQuery)
	if err != nil {
		return Node{}, err
	}
	switch scheme {
	case "vmess", "vless":
		if hasPass || !validUUID(user) {
			return Node{}, errAuth
		}
		node.Config["uuid"] = user
		if scheme == "vmess" {
			if err := vmessCipher(node.Config, q.take("cipher", "scy", "encryption"), q.take("alterid", "aid")); err != nil {
				return Node{}, err
			}
		}
	case "trojan", "hysteria2":
		if hasPass {
			user += ":" + pass
		}
		node.Config["password"] = user
	case "tuic":
		if !hasPass {
			// A v4 share URI carries only a token; an incomplete v5 UUID
			// should not be silently interpreted as a token.
			if validUUID(user) {
				return Node{}, errAuth
			}
			node.Config["token"] = user
			break
		}
		if pass == "" || !validUUID(user) {
			return Node{}, errAuth
		}
		node.Config["uuid"], node.Config["password"] = user, pass
	}
	return completeNode(node, q)
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	_, err := uuid.Parse(s)
	return err == nil
}

func makeNode(scheme, name, host, port string) (Node, error) {
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || !validHost(host) || utf8.RuneCountInString(name) > 100 || !validText(name) {
		return Node{}, errNode
	}
	host = strings.ToLower(host)
	if name == "" {
		name = net.JoinHostPort(host, port)
	}
	if utf8.RuneCountInString(name) > 100 {
		return Node{}, errNode
	}
	return Node{Name: name, Protocol: scheme, Host: host, Port: int(n), Config: map[string]any{"type": scheme, "server": host, "port": int(n)}}, nil
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	if strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if strings.Trim(label, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return false
		}
	}
	return true
}

func decode64(s string) (string, error) {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil && utf8.Valid(b) {
			return string(b), nil
		}
	}
	return "", errNode
}

// Consume the allowed keys. Unknown options, repeated keys and conflicting
// aliases are rejected instead of silently changing a connection's semantics.
type options map[string]string

func readOptions(query string) (options, error) {
	vals, err := url.ParseQuery(query)
	if err != nil {
		return nil, errOptions
	}
	q := make(options)
	for k, v := range vals {
		k = strings.ToLower(k)
		_, exists := q[k]
		if k == "" || exists || len(v) != 1 || !validText(v[0]) {
			return nil, errOptions
		}
		q[k] = v[0]
	}
	return q, nil
}

func (q options) take(keys ...string) string {
	for _, k := range keys {
		if value, ok := q[k]; ok {
			delete(q, k)
			return value
		}
	}
	return ""
}

func completeNode(n Node, q options) (Node, error) {
	if n.Protocol == "hysteria2" || n.Protocol == "tuic" {
		if err := quicOptions(n, q); err != nil {
			return Node{}, err
		}
	} else {
		if err := transportOptions(n, q); err != nil {
			return Node{}, err
		}
	}
	if len(q) > 0 {
		return Node{}, errOptions
	}
	return n, nil
}

func transportOptions(n Node, q options) error {
	c := n.Config
	network := strings.ToLower(q.take("type", "network"))
	if network == "" || network == "raw" {
		network = "tcp"
	}
	c["network"] = network
	if h := q.take("headertype"); h != "" && h != "none" {
		return errTransport
	}
	switch network {
	case "tcp":
	case "ws":
		ws := map[string]any{}
		if path := q.take("path"); path != "" {
			if !strings.HasPrefix(path, "/") {
				return errTransport
			}
			ws["path"] = path
		}
		if h := q.take("host"); h != "" {
			if !validHost(h) {
				return errTransport
			}
			ws["headers"] = map[string]string{"Host": h}
		}
		c["ws-opts"] = ws
	case "grpc":
		if mode := q.take("mode"); mode != "" && mode != "gun" {
			return errTransport
		}
		c["grpc-opts"] = map[string]string{"grpc-service-name": q.take("servicename", "service-name")}
	default:
		return errTransport
	}
	security := strings.ToLower(q.take("security", "tls"))
	if n.Protocol == "trojan" && security == "" {
		security = "tls"
	}
	switch security {
	case "", "none":
		if n.Protocol == "trojan" {
			return errTransport
		}
	case "tls", "reality":
		if n.Protocol != "trojan" {
			c["tls"] = true
		}
		if err := tlsOptions(n, q); err != nil {
			return err
		}
		if fp := q.take("fp", "client-fingerprint"); fp != "" {
			switch fp {
			case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized", "chrome120", "firefox120", "safari16":
			default:
				return errTransport
			}
			c["client-fingerprint"] = fp
		}
		if security == "reality" {
			if n.Protocol != "vless" || network == "ws" || c["servername"] == nil {
				return errTransport
			}
			key := q.take("pbk", "public-key")
			pub, err := base64.RawURLEncoding.DecodeString(key)
			if err != nil || len(pub) != 32 || base64.RawURLEncoding.EncodeToString(pub) != key {
				return errOptions
			}
			sid := q.take("sid", "short-id")
			if _, err := hex.DecodeString(sid); err != nil || len(sid) > 16 {
				return errOptions
			}
			c["reality-opts"] = map[string]string{"public-key": key, "short-id": sid}
			if c["client-fingerprint"] == nil {
				c["client-fingerprint"] = "chrome"
			}
			// Xray exporters commonly emit the default spider path. Mihomo
			// has no configurable spider path, so do not accept custom ones.
			if spx := q.take("spx"); spx != "" && spx != "/" {
				return errOptions
			}
		}
	default:
		return errTransport
	}
	if n.Protocol == "vless" {
		if enc := q.take("encryption"); enc != "" && enc != "none" {
			return errTransport
		}
		if flow := q.take("flow"); flow != "" {
			if flow != "xtls-rprx-vision" || network != "tcp" || c["tls"] != true {
				return errTransport
			}
			c["flow"] = flow
		}
	}
	return nil
}

func tlsOptions(n Node, q options) error {
	if sni := q.take("sni", "servername"); sni != "" {
		if !validHost(sni) {
			return errOptions
		}
		key := "sni"
		if n.Protocol == "vmess" || n.Protocol == "vless" {
			key = "servername"
		}
		n.Config[key] = sni
	}
	if a := q.take("alpn"); a != "" {
		alpn := strings.Split(a, ",")
		for _, part := range alpn {
			if part == "" || len(part) > 255 || strings.Contains(part, " ") {
				return errOptions
			}
		}
		n.Config["alpn"] = alpn
	}
	switch q.take("insecure", "allowinsecure", "skip-cert-verify", "allow_insecure") {
	case "", "0", "false":
	default:
		return errTransport
	}
	return nil
}

func quicOptions(n Node, q options) error {
	if err := tlsOptions(n, q); err != nil {
		return err
	}
	if n.Protocol == "hysteria2" {
		if obfs := q.take("obfs"); obfs != "" {
			pass := q.take("obfs-password")
			if obfs != "salamander" || pass == "" {
				return errOptions
			}
			n.Config["obfs"], n.Config["obfs-password"] = obfs, pass
		}
		return nil
	}
	switch q.take("disable_sni", "disable-sni") {
	case "", "0", "false":
	case "1", "true":
		if n.Config["sni"] != nil {
			return errOptions
		}
		n.Config["disable-sni"] = true
	default:
		return errOptions
	}
	switch cc := q.take("congestion_control", "congestion-controller", "congestion_controller"); cc {
	case "bbr", "cubic", "new_reno":
		n.Config["congestion-controller"] = cc
	case "":
	default:
		return errOptions
	}
	switch mode := q.take("udp_relay_mode", "udp-relay-mode"); mode {
	case "native", "quic":
		n.Config["udp-relay-mode"] = mode
	case "":
	default:
		return errOptions
	}
	return nil
}

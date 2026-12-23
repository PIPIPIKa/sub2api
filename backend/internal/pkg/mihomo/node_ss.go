package mihomo

import (
	"encoding/base64"
	"net/url"
	"strings"
)

// parseSS accepts SIP002 base64url and plain userinfo, and legacy
// base64(method:password@host:port) with ports outside the password.
func parseSS(body, name string) (Node, error) {
	authority, query, _ := strings.Cut(body, "?")
	if query != "" {
		return Node{}, errOptions
	} // No plugin or other unparsed settings.
	if !strings.Contains(authority, "@") {
		decoded, err := decode64(authority)
		if err != nil || !validText(decoded) {
			return Node{}, errNode
		}
		pos := strings.LastIndexByte(decoded, '@')
		if pos < 1 {
			return Node{}, errNode
		}
		authority = base64.RawURLEncoding.EncodeToString([]byte(decoded[:pos])) + decoded[pos:]
	}
	u, err := url.Parse("ss://" + authority)
	if err != nil || u.User == nil || (u.Path != "" && u.Path != "/") {
		return Node{}, errNode
	}
	node, err := makeNode("ss", name, u.Hostname(), u.Port())
	if err != nil {
		return Node{}, err
	}
	method := u.User.Username()
	pass, hasPass := u.User.Password()
	if !hasPass {
		raw, err := decode64(method)
		if err != nil {
			return Node{}, errAuth
		}
		method, pass, _ = strings.Cut(raw, ":")
	}
	method = strings.ToLower(method)
	if pass == "" || !validText(pass) {
		return Node{}, errAuth
	}
	switch method {
	case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305":
	case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		size := 32
		if method == "2022-blake3-aes-128-gcm" {
			size = 16
		}
		for _, item := range strings.Split(pass, ":") {
			b, e := base64.StdEncoding.DecodeString(item)
			if e != nil || len(b) != size {
				return Node{}, errAuth
			}
		}
	default:
		return Node{}, errAuth
	}
	node.Config["cipher"], node.Config["password"] = method, pass
	return node, nil
}

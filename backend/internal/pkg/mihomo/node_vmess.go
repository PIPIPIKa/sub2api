package mihomo

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

// v2rayN links encode a flat JSON object. Port and alterId occur as both
// decimal numbers and strings. Nested options and duplicate keys are invalid.
func parseVMess(encoded, name string) (Node, error) {
	raw, err := decode64(encoded)
	if err != nil {
		return Node{}, errNode
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return Node{}, errNode
	}
	data := make(options)
	for dec.More() {
		key, err := dec.Token()
		k, ok := key.(string)
		if err != nil || !ok || k == "" {
			return Node{}, errNode
		}
		k = strings.ToLower(k)
		if _, duplicate := data[k]; duplicate {
			return Node{}, errOptions
		}
		value, err := dec.Token()
		if err != nil {
			return Node{}, errNode
		}
		switch v := value.(type) {
		case json.Number:
			data[k] = v.String()
		case string:
			if !validText(v) {
				return Node{}, errNode
			}
			data[k] = v
		case bool:
			data[k] = strconv.FormatBool(v)
		default:
			return Node{}, errNode
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return Node{}, errNode
	}
	if _, err := dec.Token(); err != io.EOF {
		return Node{}, errNode
	}
	if v := data.take("v"); v != "" && v != "2" {
		return Node{}, errOptions
	}
	if ps := strings.TrimSpace(data.take("ps")); name == "" {
		name = ps
	}
	node, err := makeNode("vmess", name, data.take("add"), data.take("port"))
	if err != nil {
		return Node{}, err
	}
	id := data.take("id")
	if !validUUID(id) {
		return Node{}, errAuth
	}
	node.Config["uuid"] = id
	if err := vmessCipher(node.Config, data.take("scy", "cipher", "encryption"), data.take("aid", "alterid")); err != nil {
		return Node{}, err
	}
	network := strings.ToLower(data.take("net", "network"))
	header := data.take("type")
	if network == "grpc" && header == "gun" {
		header = ""
	}
	if header != "" && header != "none" {
		return Node{}, errTransport
	}
	switch data["tls"] {
	case "true", "1":
		data["tls"] = "tls"
	case "false", "0":
		data["tls"] = "none"
	}
	data["type"] = network
	if network == "grpc" {
		if path := data.take("path"); path != "" {
			if _, ok := data["servicename"]; ok {
				return Node{}, errOptions
			}
			data["servicename"] = path
		}
	}
	for k, v := range data {
		if v == "" {
			delete(data, k)
		}
	}
	return completeNode(node, data)
}

func vmessCipher(config map[string]any, cipher, aid string) error {
	if aid == "" {
		aid = "0"
	}
	n, err := strconv.ParseUint(aid, 10, 16)
	if err != nil {
		return errAuth
	}
	switch cipher {
	case "":
		cipher = "auto"
	case "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305":
	default:
		return errAuth
	}
	config["cipher"], config["alterId"] = cipher, int(n)
	return nil
}

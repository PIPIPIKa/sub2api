package dto

import (
	"encoding/json"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestMihomoProxyCredentialsOmittedFromDTOs(t *testing.T) {
	for _, protocol := range []string{"ss", "vmess", "vless", "trojan", "hysteria2", "tuic"} {
		t.Run(protocol, func(t *testing.T) {
			proxy := service.Proxy{ID: 7, Protocol: protocol, Host: "node.example", Port: 443,
				Password: protocol + "://test-share-credential@node.example:443"}
			listed := service.ProxyWithAccountCount{Proxy: proxy, AccountCount: 3}
			for _, value := range []any{
				ProxyFromService(&proxy),
				ProxyFromServiceAdmin(&proxy),
				ProxyWithAccountCountFromService(&listed),
				ProxyWithAccountCountFromServiceAdmin(&listed),
				AccountFromService(&service.Account{Proxy: &proxy}),
			} {
				raw, err := json.Marshal(value)
				require.NoError(t, err)
				require.Contains(t, string(raw), `"protocol":"`+protocol+`"`)
				require.NotContains(t, string(raw), "test-share-credential")
				require.NotContains(t, string(raw), `"password"`)
			}
		})
	}
}

func TestNativeProxyCredentialsStillAvailableToAdmin(t *testing.T) {
	for _, protocol := range []string{"http", "https", "socks5", "socks5h"} {
		proxy := service.Proxy{Protocol: protocol, Username: "user", Password: "native-pass"}
		listed := service.ProxyWithAccountCount{Proxy: proxy}
		require.Equal(t, proxy.Password, ProxyFromServiceAdmin(&proxy).Password)
		require.Equal(t, proxy.Password, ProxyWithAccountCountFromServiceAdmin(&listed).Password)
		raw, err := json.Marshal(ProxyFromService(&proxy))
		require.NoError(t, err)
		require.NotContains(t, string(raw), proxy.Password)
	}
}

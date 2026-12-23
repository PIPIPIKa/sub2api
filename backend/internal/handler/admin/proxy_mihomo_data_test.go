package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

const managedBackupLink = "trojan://test-share-credential@node.example:443#test"

func TestMihomoProxyKeyStableAndDistinct(t *testing.T) {
	key := buildProxyKey("trojan", "node.example", 443, "", managedBackupLink)
	require.NotContains(t, key, "test-share-credential")
	require.NotEmpty(t, key)
	require.Equal(t, key, buildProxyKey("trojan", "node.example", 443, "", " "+managedBackupLink+" "))
	require.NotEqual(t, key, buildProxyKey("trojan", "node.example", 443, "", "trojan://replacement@node.example:443#test"))
	require.Equal(t, "http|node.example|80|user|pass", buildProxyKey("http", "node.example", 80, "user", "pass"))
	managed := DataProxy{ProxyKey: "http|node.example|80|user|pass", Protocol: "trojan", Host: "node.example", Port: 443, Password: managedBackupLink}
	require.Equal(t, key, managed.importKey())
	native := DataProxy{ProxyKey: key, Protocol: "http", Host: "node.example", Port: 80}
	require.NotEqual(t, key, native.importKey())
}

func importMihomoBackup(t *testing.T, router http.Handler, path string, data DataPayload) DataImportResult {
	t.Helper()
	body, err := json.Marshal(DataImportRequest{Data: data})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotContains(t, rec.Body.String(), "test-share-credential")
	var resp proxyImportResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Zero(t, resp.Code)
	return resp.Data
}

func TestMihomoAccountBackupRestoresProxyBinding(t *testing.T) {
	const path = "/api/v1/admin/accounts/data"
	source, src := setupAccountDataRouter()
	id := int64(8)
	src.proxies = []service.Proxy{{
		ID: id, Name: "managed", Protocol: "trojan", Host: "node.example",
		Port: 443, Password: managedBackupLink, Status: service.StatusActive,
	}}
	src.accounts = []service.Account{{
		ID: 20, Name: "bound", Platform: service.PlatformOpenAI, Type: service.AccountTypeAPIKey,
		Credentials: map[string]any{"api_key": "test-only"}, ProxyID: &id,
	}}
	rec := httptest.NewRecorder()
	source.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var backup proxyDataResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &backup))
	require.Len(t, backup.Data.Proxies, 1)
	require.Len(t, backup.Data.Accounts, 1)
	p := backup.Data.Proxies[0]
	require.Equal(t, managedBackupLink, p.Password)
	require.NotContains(t, p.ProxyKey, "test-share-credential")
	require.NotEmpty(t, p.ProxyKey)
	require.Equal(t, &p.ProxyKey, backup.Data.Accounts[0].ProxyKey)

	target, dst := setupAccountDataRouter()
	created := importMihomoBackup(t, target, path, backup.Data)
	require.Empty(t, created.Errors)
	require.Equal(t, 1, created.ProxyCreated)
	require.Equal(t, 1, created.AccountCreated)
	require.Len(t, dst.createdProxies, 1)
	require.Equal(t, managedBackupLink, dst.createdProxies[0].Password)
	require.Len(t, dst.createdAccounts, 1)
	require.NotNil(t, dst.createdAccounts[0].ProxyID)
	require.Equal(t, int64(400), *dst.createdAccounts[0].ProxyID) // ID returned by stubAdminService.CreateProxy.

	reused := importMihomoBackup(t, source, path, backup.Data)
	require.Equal(t, 1, reused.ProxyReused)
	require.Empty(t, src.createdProxies)
	require.Len(t, src.createdAccounts, 1)
	require.Equal(t, &id, src.createdAccounts[0].ProxyID)
}

func TestMihomoProxyImportRejectsMetadataMismatch(t *testing.T) {
	router, svc := setupProxyDataRouter()
	valid := DataProxy{Name: "managed", Protocol: "trojan", Host: "node.example", Port: 443, Password: managedBackupLink}
	badHost, badUser := valid, valid
	badHost.Host = "other.example"
	badUser.Username = "user"
	result := importMihomoBackup(t, router, "/api/v1/admin/proxies/data", DataPayload{
		Proxies: []DataProxy{valid, badHost, badUser}, Accounts: []DataAccount{},
	})
	require.Equal(t, 1, result.ProxyCreated)
	require.Equal(t, 2, result.ProxyFailed)
	require.Len(t, result.Errors, 2)
	require.Len(t, svc.createdProxies, 1)
	require.Equal(t, managedBackupLink, svc.createdProxies[0].Password)
}

func TestMihomoImportErrorsNeverEchoRawProxyKey(t *testing.T) {
	bad := DataProxy{
		ProxyKey: managedBackupLink, Name: "invalid", Protocol: "trojan",
		Host: "other.example", Port: 443, Password: managedBackupLink,
	}
	data := DataPayload{Proxies: []DataProxy{bad}, Accounts: []DataAccount{}}
	t.Run("proxies", func(t *testing.T) {
		router, svc := setupProxyDataRouter()
		result := importMihomoBackup(t, router, "/api/v1/admin/proxies/data", data)
		require.Equal(t, 1, result.ProxyFailed)
		require.Empty(t, svc.createdProxies)
	})
	t.Run("accounts", func(t *testing.T) {
		router, svc := setupAccountDataRouter()
		data.Accounts = []DataAccount{{
			Name: "unresolved", Platform: service.PlatformOpenAI, Type: service.AccountTypeAPIKey,
			Credentials: map[string]any{"api_key": "test-only"}, ProxyKey: &bad.ProxyKey,
		}}
		result := importMihomoBackup(t, router, "/api/v1/admin/accounts/data", data)
		require.Equal(t, 1, result.ProxyFailed)
		require.Equal(t, 1, result.AccountFailed)
		require.Empty(t, svc.createdProxies)
		require.Empty(t, svc.createdAccounts)
	})
}

func TestMihomoBatchValidationPrecedesWrites(t *testing.T) {
	const path = "/api/v1/admin/proxies/batch"
	native := BatchCreateProxyItem{Name: "native", Protocol: "http", Host: "native.example", Port: 8080}
	valid := BatchCreateProxyItem{Protocol: "trojan", Host: "node.example", Port: 443, Password: managedBackupLink}
	mismatch := valid
	mismatch.Port = 8443
	for _, tc := range []struct {
		name    string
		items   []BatchCreateProxyItem
		status  int
		message string
	}{
		{"disabled", []BatchCreateProxyItem{native, valid}, http.StatusBadRequest, "SUB2API_MIHOMO_BIN"},
		{"invalid metadata", []BatchCreateProxyItem{native, mismatch}, http.StatusBadRequest, "Invalid or inconsistent"},
		{"native only", []BatchCreateProxyItem{native}, http.StatusOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router, svc := setupProxyDataRouter()
			router.POST(path, NewProxyHandler(svc).BatchCreate)
			body, err := json.Marshal(BatchCreateRequest{Proxies: tc.items})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			require.Equal(t, tc.status, rec.Code)
			require.NotContains(t, rec.Body.String(), "test-share-credential")
			if tc.status == http.StatusOK {
				require.Len(t, svc.createdProxies, 1)
				require.Equal(t, native.Name, svc.createdProxies[0].Name)
				return
			}
			require.Contains(t, rec.Body.String(), tc.message)
			require.Empty(t, svc.createdProxies)
		})
	}
}

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	audit "github.com/Wei-Shaw/sub2api/internal/securityaudit"
	"github.com/stretchr/testify/require"
)

func TestDeploymentConfigRequiresExplicitCredentials(t *testing.T) {
	for name, value := range map[string]string{
		"DATABASE_PORT": "5432", "DATABASE_HOST": "db.invalid", "DATABASE_USER": "fixture",
		"DATABASE_PASSWORD": "synthetic", "DATABASE_DBNAME": "fixture", "DATABASE_SSLMODE": "disable",
		"REDIS_HOST": "cache.invalid", "REDIS_PORT": "6379", "REDIS_DB": "2", "REDIS_PASSWORD": "synthetic",
		"REDIS_USERNAME": "fixture", "REDIS_ENABLE_TLS": "true", "TOTP_ENCRYPTION_KEY": "", "TZ": "UTC",
	} {
		t.Setenv(name, value)
	}
	_, err := serviceConfig()
	require.Error(t, err)
	t.Setenv("TOTP_ENCRYPTION_KEY", "0000000000000000000000000000000000000000000000000000000000000000")
	cfg, err := serviceConfig()
	require.NoError(t, err)
	require.Equal(t, "db.invalid", cfg.Database.Host)
	require.True(t, cfg.Redis.EnableTLS)
	require.Equal(t, 2, cfg.Redis.DB)
	require.True(t, cfg.Totp.EncryptionKeyConfigured)
	t.Setenv("DATABASE_PASSWORD", "")
	_, err = serviceConfig()
	require.Error(t, err)
}

func TestBackupHasNoEndpointSecret(t *testing.T) {
	before := audit.PublicFromStorage(audit.DefaultStorageConfig(), true, nil)
	data, err := prepare(before, true, audit.QueueStats{}, 9)
	require.NoError(t, err)
	_ = data.enable("sensitive-test-secret")
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "sensitive-test-secret")
	var restored checkpoint
	require.NoError(t, json.Unmarshal(raw, &restored))
	require.Equal(t, data, restored)

	path := filepath.Join(t.TempDir(), "test-backup")
	if os.Geteuid() != 0 {
		require.Error(t, saveBackup(path, data))
		return
	}
	require.NoError(t, saveBackup(path, data))
	require.Error(t, saveBackup(path, data))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	contents, err := privateFile(path)
	require.NoError(t, err)
	require.JSONEq(t, string(raw), string(contents))
	require.NoError(t, os.Chmod(path, 0644))
	_, err = privateFile(path)
	require.Error(t, err)
}

func TestPrepareRejectsUnsafeStart(t *testing.T) {
	base := audit.PublicFromStorage(audit.DefaultStorageConfig(), true, nil)
	for _, tc := range []struct {
		name          string
		risk          bool
		active, group int64
	}{
		{"global gate off", false, 0, 9},
		{"invalid group", true, 0, -1},
		{"pending jobs", true, 1, 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := prepare(base, tc.risk, audit.QueueStats{Active: tc.active}, tc.group)
			require.Error(t, err)
		})
	}
	for name, mutate := range map[string]func(*audit.PublicConfig){
		"enabled":              func(c *audit.PublicConfig) { c.Enabled = true },
		"blocking":             func(c *audit.PublicConfig) { c.BlockingEnabled = true },
		"empty existing scope": func(c *audit.PublicConfig) { c.AllGroups = false },
		"reserved endpoint ID": func(c *audit.PublicConfig) {
			c.Endpoints = []audit.PublicEndpoint{
				{ID: "existing", BaseURL: "http://first.invalid"},
				{ID: "colab-worker", BaseURL: "http://second.invalid", Enabled: false},
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			before := base
			mutate(&before)
			_, err := prepare(before, true, audit.QueueStats{}, 9)
			require.Error(t, err)
		})
	}
}

func published(req audit.UpdateConfigRequest, previous ...audit.PublicEndpoint) audit.PublicConfig {
	stored := audit.DefaultStorageConfig()
	stored.ConfigVersion = req.ExpectedConfigVersion + 1
	stored.UpdatedBy = 0
	stored.Enabled, stored.BlockingEnabled = req.Enabled, req.BlockingEnabled
	stored.BlockingLatestTurnOnly = req.BlockingLatestTurnOnly
	stored.AsyncAgentMode = req.AsyncAgentMode
	stored.StorePassEvents = req.StorePassEvents
	stored.Strategy, stored.Scanners = req.Strategy, req.Scanners
	stored.AllGroups, stored.GroupIDs = req.AllGroups, req.GroupIDs
	stored.WorkerCount, stored.QueueCapacity = req.WorkerCount, req.QueueCapacity
	for _, ep := range req.Endpoints {
		// Save retains a previous ciphertext by endpoint ID unless explicitly cleared.
		ciphertext := ""
		if !ep.ClearToken {
			if ep.Token != "" {
				ciphertext = "synthetic"
			} else {
				for _, old := range previous {
					if old.ID == ep.ID && old.HasToken {
						ciphertext = "retained"
					}
				}
			}
		}
		stored.Endpoints = append(stored.Endpoints, audit.StorageEndpoint{
			ID: ep.ID, Name: ep.Name, Protocol: ep.Protocol, BaseURL: ep.BaseURL,
			Model: ep.Model, TimeoutMS: ep.TimeoutMS, InputLimit: ep.InputLimit,
			Enabled: ep.Enabled, TokenCiphertext: ciphertext,
		})
	}
	return audit.PublicFromStorage(stored, true, nil)
}

func TestPreserveScopeAndExistingEndpoints(t *testing.T) {
	for _, tc := range []struct {
		name string
		all  bool
		ids  []int64
	}{
		{"all groups", true, []int64{}},
		{"selected groups", false, []int64{6, 9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := audit.DefaultStorageConfig()
			store.AllGroups, store.GroupIDs = tc.all, tc.ids
			store.Endpoints = []audit.StorageEndpoint{
				{ID: "first", Name: "First", Protocol: "openai_compatible", Model: "model-one",
					BaseURL: "http://first.invalid", TimeoutMS: 3100, InputLimit: 4000, Enabled: true, TokenCiphertext: "saved"},
				{ID: "second", Name: "Second", Protocol: "openai_compatible", Model: "model-two",
					BaseURL: "http://second.invalid", TimeoutMS: 4500, InputLimit: 2000, Enabled: false},
			}
			before := audit.PublicFromStorage(store, true, nil)
			s, err := prepare(before, true, audit.QueueStats{}, 0)
			require.NoError(t, err)
			req := s.enable("synthetic-token")
			require.Equal(t, tc.all, req.AllGroups)
			require.Equal(t, tc.ids, req.GroupIDs)
			require.Len(t, req.Endpoints, 3)
			require.Equal(t, "colab-worker", req.Endpoints[0].ID)
			require.True(t, req.Endpoints[0].Enabled)
			for _, old := range req.Endpoints[1:] {
				require.False(t, old.Enabled)
				require.Empty(t, old.Token)
				require.False(t, old.ClearToken)
			}
			current := published(req, before.Endpoints...)
			want := audit.PublicFromStorage(store, true, nil)
			disabled := slices.Clone(want.Endpoints)
			disabled[0].Enabled = false
			require.Equal(t, disabled, current.Endpoints[1:])
			require.True(t, s.owns(current))
			restore, err := s.restore(current)
			require.NoError(t, err)
			require.Equal(t, current.ConfigVersion, restore.ExpectedConfigVersion)
			for _, old := range restore.Endpoints {
				require.Empty(t, old.Token)
				require.False(t, old.ClearToken)
			}
			want.ConfigVersion += 2
			require.Equal(t, want, published(restore, current.Endpoints...))

			for _, mutate := range []func(*audit.PublicConfig){
				func(c *audit.PublicConfig) { c.Endpoints[1].Enabled = true },
				func(c *audit.PublicConfig) { c.Endpoints[2].BaseURL = "http://changed.invalid" },
				func(c *audit.PublicConfig) { c.Endpoints[1], c.Endpoints[2] = c.Endpoints[2], c.Endpoints[1] },
			} {
				changed := published(req, before.Endpoints...)
				mutate(&changed)
				require.False(t, s.owns(changed))
				_, err := s.restore(changed)
				require.Error(t, err)
			}
		})
	}
}

func TestRegistrationPreservesAuditSettings(t *testing.T) {
	stored := audit.DefaultStorageConfig()
	stored.ConfigVersion, stored.QueueCapacity, stored.WorkerCount = 23, 8, 4
	stored.StorePassEvents, stored.BlockingLatestTurnOnly = true, true
	stored.Endpoints = []audit.StorageEndpoint{{ID: "ali", Name: "old", Protocol: "openai_compatible", BaseURL: "http://old.invalid", Model: "older", TokenCiphertext: "saved", TimeoutMS: 15000, InputLimit: 4200}}
	before := audit.PublicFromStorage(stored, true, nil)
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	req, err := registration(before, token)
	require.NoError(t, err)
	require.Empty(t, req.Endpoints[1].Token)
	require.False(t, req.Endpoints[1].ClearToken)
	out := published(req, before.Endpoints...)
	require.True(t, matchesRegistration(before, out))
	require.False(t, out.Enabled)
	require.False(t, out.Endpoints[0].Enabled)
	require.Equal(t, before.Endpoints[0], out.Endpoints[1])
	_, err = registration(out, token)
	require.Error(t, err)
	out.QueueCapacity++
	require.False(t, matchesRegistration(before, out))
	before.Enabled = true
	_, err = registration(before, token)
	require.Error(t, err)
}

func TestSavedColabNodeSurvivesStartAndRestore(t *testing.T) {
	stored := audit.DefaultStorageConfig()
	stored.ConfigVersion, stored.QueueCapacity = 24, 8
	stored.Endpoints = []audit.StorageEndpoint{
		{ID: nodeID, Name: "Qwen3Guard Colab", Protocol: "openai_compatible", Model: modelID, BaseURL: baseURL, TokenCiphertext: "saved", TimeoutMS: 20000, InputLimit: 4000},
		{ID: "old", Name: "old", Protocol: "openai_compatible", BaseURL: "http://old.invalid", Model: "older", TokenCiphertext: "saved", TimeoutMS: 15000, InputLimit: 4200},
	}
	before := audit.PublicFromStorage(stored, true, nil)
	cp, err := prepare(before, true, audit.QueueStats{}, 0)
	require.NoError(t, err)
	cp.AgentMode, cp.Batch = true, true
	req := cp.enable("saved")
	require.Len(t, req.Endpoints, 2)
	require.True(t, req.Endpoints[0].Enabled)
	require.False(t, req.Endpoints[1].Enabled)
	require.Empty(t, req.Endpoints[0].Token)
	on := published(req, before.Endpoints...)
	require.True(t, cp.owns(on))
	off, err := cp.restore(on)
	require.NoError(t, err)
	before.ConfigVersion += 2
	require.Equal(t, before, published(off, on.Endpoints...))
}

func TestAgentOverrideIsSessionScoped(t *testing.T) {
	before := audit.PublicFromStorage(audit.DefaultStorageConfig(), true, nil)
	require.False(t, before.AsyncAgentMode)
	data, err := prepare(before, true, audit.QueueStats{}, 0)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(`{"AgentMode":true,"Batch":true}`), &data))
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	var checkpointOnDisk checkpoint
	require.NoError(t, json.Unmarshal(raw, &checkpointOnDisk))
	on := checkpointOnDisk.enable("test")
	require.True(t, on.AsyncAgentMode)
	require.Equal(t, 4, on.WorkerCount)
	require.Equal(t, 64, on.QueueCapacity)
	require.False(t, on.BlockingEnabled)
	active := published(on)
	require.True(t, checkpointOnDisk.owns(active))
	off, err := checkpointOnDisk.restore(active)
	require.NoError(t, err)
	require.False(t, off.AsyncAgentMode)
	require.Equal(t, before.QueueCapacity, off.QueueCapacity)
	require.Equal(t, before.WorkerCount, off.WorkerCount)
	active.AsyncAgentMode = false
	require.False(t, checkpointOnDisk.owns(active))
}

func TestResumeApprovedAgentConfiguration(t *testing.T) {
	old := audit.PublicFromStorage(audit.DefaultStorageConfig(), true, nil)
	data, err := prepare(old, true, audit.QueueStats{}, 0)
	require.NoError(t, err)
	cur := published(data.enable("test"))
	cur.ConfigVersion, cur.WorkerCount, cur.UpdatedBy = 21, 4, 5
	cur.StorePassEvents = true
	cur.Endpoints[0].InputLimit = 3000
	active := audit.ActiveConfig{RiskControlEnabled: true, Endpoints: []audit.ActiveEndpoint{{Enabled: true, Token: "test"}}}
	_, err = resumeCheckpoint(cur, active, 20, "test")
	require.Error(t, err)
	_, err = resumeCheckpoint(cur, active, 21, "wrong")
	require.Error(t, err)
	cp, err := resumeCheckpoint(cur, active, 21, "test")
	require.NoError(t, err)
	update := cp.enable("test")
	require.Empty(t, update.Endpoints[0].Token)
	got := published(update, cur.Endpoints...)
	require.True(t, cp.owns(got))
	require.True(t, got.StorePassEvents)
	require.True(t, got.AsyncAgentMode)
	require.Equal(t, 3000, got.Endpoints[0].InputLimit)
	require.Equal(t, 64, got.QueueCapacity)
	off, err := cp.restore(got)
	require.NoError(t, err)
	require.False(t, off.Enabled)
	require.True(t, off.StorePassEvents)
	require.Empty(t, off.Endpoints)
	got.ConfigVersion++
	require.False(t, cp.owns(got))
}

func TestAsyncSessionRestoresPreviousSettings(t *testing.T) {
	before := audit.PublicFromStorage(audit.DefaultStorageConfig(), true, nil)
	before.ConfigVersion = 17
	before.AllGroups, before.GroupIDs = false, []int64{4, 8}
	before.WorkerCount, before.QueueCapacity = 3, 55
	before.StorePassEvents, before.BlockingLatestTurnOnly = true, true
	before.AsyncAgentMode = true
	s, err := prepare(before, true, audit.QueueStats{Done: 21}, 6)
	require.NoError(t, err)
	require.Equal(t, before, s.Before)
	require.Equal(t, int64(6), s.Group)
	req := s.enable("synthetic-token")
	require.Equal(t, before.ConfigVersion, req.ExpectedConfigVersion)
	require.True(t, req.Enabled)
	require.True(t, req.AsyncAgentMode)
	require.False(t, req.BlockingEnabled)
	require.False(t, req.StorePassEvents)
	require.False(t, req.AllGroups)
	require.Equal(t, []int64{6}, req.GroupIDs)
	require.Equal(t, 2, req.WorkerCount)
	require.Equal(t, 8, req.QueueCapacity)
	require.Equal(t, "priority", req.Strategy)
	require.NotEmpty(t, req.Scanners)
	require.Len(t, req.Endpoints, 1)
	ep := req.Endpoints[0]
	require.True(t, ep.Enabled)
	require.Equal(t, "colab-worker", ep.ID)
	require.Equal(t, "openai_compatible", ep.Protocol)
	require.Equal(t, "http://172.18.0.1:18463", ep.BaseURL)
	require.Equal(t, "Qwen/Qwen3Guard-Gen-0.6B", ep.Model)
	require.Equal(t, 20000, ep.TimeoutMS)
	require.Equal(t, 4000, ep.InputLimit)
	require.Equal(t, "synthetic-token", ep.Token)
	require.False(t, ep.ClearToken)
	current := published(req)
	require.True(t, s.owns(current))
	restore, err := s.restore(current)
	require.NoError(t, err)
	require.Equal(t, current.ConfigVersion, restore.ExpectedConfigVersion)
	require.Empty(t, restore.Endpoints)
	restored := published(restore)
	before.ConfigVersion += 2
	require.Equal(t, before, restored)
}

func TestRestoreRefusesUnrelatedChanges(t *testing.T) {
	before := audit.PublicFromStorage(audit.DefaultStorageConfig(), true, nil)
	s, err := prepare(before, true, audit.QueueStats{}, 9)
	require.NoError(t, err)
	for name, mutate := range map[string]func(*audit.PublicConfig){
		"newer":         func(c *audit.PublicConfig) { c.ConfigVersion++ },
		"older":         func(c *audit.PublicConfig) { c.ConfigVersion-- },
		"actor":         func(c *audit.PublicConfig) { c.UpdatedBy = 42 },
		"blocking":      func(c *audit.PublicConfig) { c.BlockingEnabled = true },
		"agent mode":    func(c *audit.PublicConfig) { c.AsyncAgentMode = true },
		"pass events":   func(c *audit.PublicConfig) { c.StorePassEvents = true },
		"queue":         func(c *audit.PublicConfig) { c.QueueCapacity++ },
		"worker":        func(c *audit.PublicConfig) { c.WorkerCount++ },
		"groups":        func(c *audit.PublicConfig) { c.GroupIDs = []int64{6} },
		"all groups":    func(c *audit.PublicConfig) { c.AllGroups = true },
		"scanners":      func(c *audit.PublicConfig) { c.Scanners = slices.Delete(c.Scanners, 0, 1) },
		"missing node":  func(c *audit.PublicConfig) { c.Endpoints = nil },
		"extra node":    func(c *audit.PublicConfig) { c.Endpoints = append(c.Endpoints, audit.PublicEndpoint{}) },
		"url":           func(c *audit.PublicConfig) { c.Endpoints[0].BaseURL = "http://other.invalid" },
		"missing token": func(c *audit.PublicConfig) { c.Endpoints[0].HasToken = false },
		"invalid token": func(c *audit.PublicConfig) { c.Endpoints[0].TokenStatus = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			current := published(s.enable("synthetic-token"))
			mutate(&current)
			require.False(t, s.owns(current))
			_, err := s.restore(current)
			require.Error(t, err)
		})
	}
}

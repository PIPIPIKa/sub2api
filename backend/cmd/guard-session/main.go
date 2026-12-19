// Command guard-session manages one scoped, asynchronous guard session from
// the service host. It requires local root and the deployment's own DB access.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/Wei-Shaw/sub2api/ent"
	_ "github.com/Wei-Shaw/sub2api/ent/runtime"
	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/repository"
	audit "github.com/Wei-Shaw/sub2api/internal/securityaudit"
)

const (
	baseURL   = "http://172.18.0.1:18463"
	modelID   = "Qwen/Qwen3Guard-Gen-0.6B"
	nodeID    = "colab-worker"
	tokenPath = "/etc/sub2api-colab/token"
)

type checkpoint struct {
	Before    audit.PublicConfig
	Group     int64
	AgentMode bool
	// Older active checkpoints used two workers and eight queue slots.
	// Persist the selected limits so recovery still recognizes those sessions.
	Batch bool
	// A version-confirmed handover keeps the existing endpoint and its encrypted token.
	ResumeEndpoint *audit.PublicEndpoint `json:",omitempty"`
}

func resumeCheckpoint(cur audit.PublicConfig, active audit.ActiveConfig, version int64, token string) (checkpoint, error) {
	if version <= 0 || cur.ConfigVersion != version || !active.RiskControlEnabled || !cur.Enabled ||
		cur.BlockingEnabled || cur.EffectiveMode != audit.ModeAsync || cur.WorkerCount != 4 ||
		len(cur.Endpoints) == 0 || len(active.Endpoints) != len(cur.Endpoints) {
		return checkpoint{}, errors.New("expected active asynchronous session and approved version")
	}
	ep := cur.Endpoints[0]
	if ep.ID != nodeID || ep.BaseURL != baseURL || ep.Model != modelID || !ep.Enabled ||
		ep.TokenStatus != "configured" || !active.Endpoints[0].Enabled || token == "" || active.Endpoints[0].Token != token {
		return checkpoint{}, errors.New("current worker differs from paired session")
	}
	cur.Endpoints = cur.Endpoints[1:]
	for _, other := range cur.Endpoints {
		if other.Enabled {
			return checkpoint{}, errors.New("additional active endpoint")
		}
	}
	// On disconnect, keep the administrator's other changes and remove only
	// the temporary Colab endpoint. No queued content or endpoint tokens change.
	cur.Enabled, cur.EffectiveMode = false, audit.ModeOff
	data, err := prepare(cur, true, audit.QueueStats{}, 0)
	if err != nil {
		return checkpoint{}, err
	}
	data.AgentMode, data.Batch, data.ResumeEndpoint = true, true, &ep
	return data, nil
}

func prepare(c audit.PublicConfig, gate bool, q audit.QueueStats, group int64) (checkpoint, error) {
	switch {
	case !gate:
		return checkpoint{}, errors.New("global risk control is off; left unchanged")
	case group < 0 || (!c.AllGroups && len(c.GroupIDs) == 0):
		return checkpoint{}, errors.New("invalid group scope")
	case c.ConfigVersion < 1 || c.Enabled || c.BlockingEnabled || c.EffectiveMode != audit.ModeOff:
		return checkpoint{}, errors.New("requires disabled audit")
	case q.Active != 0 || q.Queued != 0 || q.Retry != 0 || q.Processing != 0 || q.Staging != 0:
		return checkpoint{}, errors.New("pending audit jobs")
	}
	for i, ep := range c.Endpoints {
		normalized, err := audit.NormalizeBaseURL(ep.BaseURL)
		if ep.ID == nodeID && (i != 0 || !isSavedNode(ep)) || ep.ID == "" || err != nil || normalized != ep.BaseURL {
			return checkpoint{}, errors.New("managed endpoint ID collision or existing URL would change")
		}
	}
	return checkpoint{Before: c, Group: group}, nil
}

func isSavedNode(ep audit.PublicEndpoint) bool {
	return ep.ID == nodeID && ep.BaseURL == baseURL && ep.Model == modelID &&
		ep.Protocol == "openai_compatible" && ep.HasToken && ep.TokenStatus == "configured"
}

func (s checkpoint) savedNode() bool {
	return len(s.Before.Endpoints) != 0 && isSavedNode(s.Before.Endpoints[0])
}

// Save carries forward stored ciphertext by endpoint ID. Never request or
// serialize an existing token. The backup contains public configuration only.
func previousEndpoints(old audit.PublicConfig, restore bool) []audit.UpdateEndpoint {
	endpoints := make([]audit.UpdateEndpoint, 0, len(old.Endpoints))
	for _, e := range old.Endpoints {
		endpoints = append(endpoints, audit.UpdateEndpoint{ID: e.ID, Name: e.Name, Protocol: e.Protocol,
			BaseURL: e.BaseURL, Model: e.Model, TimeoutMS: e.TimeoutMS, InputLimit: e.InputLimit, Enabled: restore && e.Enabled})
	}
	return endpoints
}

func (s checkpoint) enable(token string) audit.UpdateConfigRequest {
	old, group := s.Before, s.Group
	req := audit.UpdateConfigRequest{
		ExpectedConfigVersion: old.ConfigVersion, Enabled: true, Strategy: "priority", AsyncAgentMode: s.AgentMode || old.AsyncAgentMode,
		WorkerCount: 2, QueueCapacity: 8, Scanners: old.Scanners, GroupIDs: []int64{group},
		Endpoints: []audit.UpdateEndpoint{{
			ID: nodeID, Name: "Qwen3Guard Colab", Protocol: "openai_compatible",
			BaseURL: baseURL, Model: modelID, Enabled: true, TimeoutMS: 20000, InputLimit: 4000, Token: token,
		}},
	}
	if s.Batch {
		req.WorkerCount, req.QueueCapacity = 4, 64
	}
	if ep := s.ResumeEndpoint; ep != nil {
		req.Endpoints = previousEndpoints(audit.PublicConfig{Endpoints: []audit.PublicEndpoint{*ep}}, true)
		req.StorePassEvents = old.StorePassEvents
		req.BlockingLatestTurnOnly = old.BlockingLatestTurnOnly
	}
	if group == 0 {
		req.GroupIDs, req.AllGroups = old.GroupIDs, old.AllGroups
	}
	if s.savedNode() {
		req.Endpoints = previousEndpoints(old, false)
		req.Endpoints[0].Enabled = true
	} else {
		req.Endpoints = append(req.Endpoints, previousEndpoints(old, false)...)
	}
	return req
}

// Only the exact system-owned snapshot can be restored. A moderator's
// subsequent edit, even one changing only credentials, advances the version.
func (s checkpoint) owns(cur audit.PublicConfig) bool {
	old := s.Before
	want := s.enable("")
	ep := want.Endpoints[0]
	public := audit.PublicEndpoint{ID: ep.ID, Name: ep.Name, Protocol: ep.Protocol, BaseURL: ep.BaseURL,
		Model: ep.Model, Enabled: true, TimeoutMS: ep.TimeoutMS, InputLimit: ep.InputLimit, HasToken: true, TokenStatus: "configured"}
	if cur.ConfigVersion != old.ConfigVersion+1 || cur.UpdatedBy != 0 || !cur.Enabled ||
		cur.BlockingEnabled || cur.BlockingLatestTurnOnly != want.BlockingLatestTurnOnly || cur.AsyncAgentMode != want.AsyncAgentMode ||
		cur.StorePassEvents != want.StorePassEvents || cur.AllGroups != want.AllGroups ||
		cur.Strategy != want.Strategy || cur.WorkerCount != want.WorkerCount || cur.QueueCapacity != want.QueueCapacity ||
		!reflect.DeepEqual(cur.GroupIDs, want.GroupIDs) || !reflect.DeepEqual(cur.Scanners, want.Scanners) ||
		len(cur.Endpoints) != len(want.Endpoints) || cur.Endpoints[0] != public {
		return false
	}
	others := old.Endpoints
	if s.savedNode() {
		others = others[1:]
	}
	for i, oldEndpoint := range others {
		oldEndpoint.Enabled = false
		if cur.Endpoints[i+1] != oldEndpoint {
			return false
		}
	}
	return true
}

func (s checkpoint) restore(cur audit.PublicConfig) (audit.UpdateConfigRequest, error) {
	old := s.Before
	if _, err := prepare(old, true, audit.QueueStats{}, s.Group); err != nil || !s.owns(cur) {
		return audit.UpdateConfigRequest{}, errors.New("session version or settings changed; no write")
	}
	return audit.UpdateConfigRequest{ExpectedConfigVersion: cur.ConfigVersion, Strategy: old.Strategy,
		BlockingLatestTurnOnly: old.BlockingLatestTurnOnly, AsyncAgentMode: old.AsyncAgentMode, StorePassEvents: old.StorePassEvents,
		WorkerCount: old.WorkerCount, QueueCapacity: old.QueueCapacity, Scanners: old.Scanners,
		AllGroups: old.AllGroups, GroupIDs: old.GroupIDs, Endpoints: previousEndpoints(old, true)}, nil
}

// Read only connection and encryption settings explicitly passed to the deployment.
// InitEnt and the whole-application bootstrap would migrate and seed the database.
func serviceConfig() (*config.Config, error) {
	e := os.Getenv
	dbPort, e1 := strconv.Atoi(e("DATABASE_PORT"))
	redisPort, e2 := strconv.Atoi(e("REDIS_PORT"))
	redisDB, e3 := strconv.Atoi(e("REDIS_DB"))
	if e1 != nil || e2 != nil || e3 != nil || dbPort < 1 || redisPort < 1 || redisDB < 0 ||
		e("DATABASE_HOST") == "" || e("DATABASE_USER") == "" || e("DATABASE_PASSWORD") == "" ||
		e("DATABASE_DBNAME") == "" || e("DATABASE_SSLMODE") == "" || e("REDIS_HOST") == "" {
		return nil, errors.New("missing deployment database or redis configuration")
	}
	tls := false
	if raw := e("REDIS_ENABLE_TLS"); raw != "" {
		var err error
		tls, err = strconv.ParseBool(raw)
		if err != nil {
			return nil, errors.New("invalid Redis TLS option")
		}
	}
	key := strings.TrimSpace(e("TOTP_ENCRYPTION_KEY"))
	if key == "" {
		return nil, errors.New("fixed TOTP encryption key required")
	}
	return &config.Config{
		Database: config.DatabaseConfig{Host: e("DATABASE_HOST"), Port: dbPort, User: e("DATABASE_USER"),
			Password: e("DATABASE_PASSWORD"), DBName: e("DATABASE_DBNAME"), SSLMode: e("DATABASE_SSLMODE")},
		Redis: config.RedisConfig{Host: e("REDIS_HOST"), Port: redisPort, Username: e("REDIS_USERNAME"),
			Password: e("REDIS_PASSWORD"), DB: redisDB, EnableTLS: tls, PoolSize: 2, DialTimeoutSeconds: 2,
			ReadTimeoutSeconds: 2, WriteTimeoutSeconds: 2},
		Totp:     config.TotpConfig{EncryptionKey: key, EncryptionKeyConfigured: true},
		Timezone: e("TZ"),
	}, nil
}

// Linux Stat_t.Uid is not defined on the Windows build host.
func rootOwned(info os.FileInfo) bool {
	st := reflect.Indirect(reflect.ValueOf(info.Sys()))
	if !st.IsValid() || st.Kind() != reflect.Struct {
		return false
	}
	uid := st.FieldByName("Uid")
	return uid.CanUint() && uid.Uint() == 0
}

func saveBackup(path string, data checkpoint) error {
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil || !rootOwned(dir) || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe backup directory")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("cannot create exclusive backup")
	}
	writeErr := json.NewEncoder(f).Encode(data)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if closeErr := f.Close(); writeErr != nil || closeErr != nil {
		return errors.New("cannot persist backup")
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return errors.New("cannot open backup directory")
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

func privateFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !rootOwned(info) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
		return nil, errors.New("expected private regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("private file changed")
	}
	return io.ReadAll(io.LimitReader(f, 65536))
}

func healthy(ctx context.Context, token string) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/models", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	transport := &http.Transport{DisableKeepAlives: true}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	var models struct{ Data []struct{ ID string } }
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&models) != nil {
		return false
	}
	for _, model := range models.Data {
		if model.ID == modelID {
			return true
		}
	}
	return false
}

func current(ctx context.Context, manager *audit.ConfigManager) (audit.PublicConfig, error) {
	if manager.Reload(ctx) != nil {
		return audit.PublicConfig{}, errors.New("unable to load audit settings")
	}
	return manager.Public()
}

func restore(manager *audit.ConfigManager, data checkpoint) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cur, err := current(ctx, manager)
	if err != nil {
		return err
	}
	want := data.Before
	if cur.ConfigVersion == want.ConfigVersion+2 {
		want.ConfigVersion, want.UpdatedAt, want.UpdatedBy, want.ChangeSummary = cur.ConfigVersion, cur.UpdatedAt, 0, cur.ChangeSummary
	}
	if reflect.DeepEqual(cur, want) {
		return nil
	}
	req, err := data.restore(cur)
	if err != nil {
		return err
	}
	if _, err := manager.Save(ctx, req, 0); err != nil {
		return errors.New("restore failed; verify settings and version")
	}
	got, err := current(ctx, manager)
	if err != nil {
		return err
	}
	want = data.Before
	want.ConfigVersion, want.UpdatedAt, want.UpdatedBy, want.ChangeSummary = cur.ConfigVersion+1, got.UpdatedAt, 0, got.ChangeSummary
	if !reflect.DeepEqual(got, want) {
		return errors.New("restored settings verification failed")
	}
	fmt.Printf("restored=true version=%d\n", got.ConfigVersion)
	return nil
}

func run(ctx context.Context, action string, group int64, backup string, agent bool, resume int64) (failure error) {
	cfg, err := serviceConfig()
	if err != nil {
		return err
	}
	encryptor, err := repository.NewAESEncryptor(cfg)
	if err != nil {
		return errors.New("invalid TOTP encryption key")
	}
	driver, err := entsql.Open(dialect.Postgres, cfg.Database.DSNWithTimezone(cfg.Timezone)+" connect_timeout=5")
	if err != nil {
		return errors.New("database connection failed")
	}
	driver.DB().SetMaxOpenConns(2)
	client := ent.NewClient(ent.Driver(driver))
	defer func() { _ = client.Close() }()
	redis := repository.InitRedis(cfg)
	defer func() { _ = redis.Close() }()
	manager := audit.NewConfigManager(driver.DB(), repository.NewSettingRepository(client), redis, encryptor, cfg)
	if action == "restore" {
		var data checkpoint
		raw, err := privateFile(backup)
		if err != nil || json.Unmarshal(raw, &data) != nil {
			return errors.New("invalid backup")
		}
		return restore(manager, data)
	}
	setup, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	old, err := current(setup, manager)
	if err != nil {
		return err
	}
	active, loaded := manager.Active()
	stats, err := audit.NewPostgreSQLRepository(driver.DB()).QueueStats(setup)
	if !loaded || err != nil {
		return errors.New("cannot inspect queue or configuration")
	}
	redisOK := redis.Ping(setup).Err() == nil
	fmt.Printf("gate=%t enabled=%t mode=%s version=%d endpoints=%d redis=%t queue_active=%d done=%d failed=%d\n",
		active.RiskControlEnabled, old.Enabled, old.EffectiveMode, old.ConfigVersion, len(old.Endpoints), redisOK,
		stats.Active, stats.Done, stats.Failed)
	fmt.Printf("all_groups=%t group_ids=%v worker_count=%d queue_capacity=%d async_agent_mode=%t\n", old.AllGroups, old.GroupIDs, old.WorkerCount, old.QueueCapacity, old.AsyncAgentMode)
	for i, ep := range old.Endpoints {
		fmt.Printf("endpoint=%d enabled=%t has_token=%t\n", i+1, ep.Enabled, ep.HasToken)
	}
	if action == "register" || action == "probe" {
		return registerOrProbe(setup, manager, old, active, stats, action, backup)
	}
	if action == "status" {
		return nil
	}
	if (action != "start" && action != "check-resume") || group < 0 || !redisOK {
		return errors.New("invalid command, group or Redis unavailable")
	}
	raw, err := privateFile(tokenPath)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || !healthy(setup, token) {
		return errors.New("guard offline or rejected authentication")
	}
	var data checkpoint
	if resume != 0 || action == "check-resume" {
		if !agent || group != 0 {
			return errors.New("resume requires --agent and --group 0")
		}
		data, err = resumeCheckpoint(old, active, resume, token)
	} else {
		data, err = prepare(old, active.RiskControlEnabled, stats, group)
		data.AgentMode, data.Batch = agent, agent
	}
	if err != nil {
		return err
	}
	if action == "check-resume" {
		fmt.Println("handover_check=true")
		return nil
	}
	if data.savedNode() && (len(active.Endpoints) == 0 || active.Endpoints[0].Token != token) {
		return errors.New("saved Colab credential does not match this worker")
	}
	if err := saveBackup(backup, data); err != nil {
		return err
	}
	saved, err := manager.Save(setup, data.enable(token), 0)
	if err != nil {
		return errors.New("could not confirm activation; check status before any further action")
	}
	// Do not undo a competing session when another start wins the CAS.
	defer func() { failure = errors.Join(failure, restore(manager, data)) }()
	if !data.owns(saved) || saved.EffectiveMode != audit.ModeAsync {
		return errors.New("guard activation verification failed")
	}
	fmt.Printf("active=true mode=async_audit all_groups=%t group_ids=%v version=%d\n", saved.AllGroups, saved.GroupIDs, saved.ConfigVersion)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if !healthy(ctx, token) {
				fmt.Println("guard_offline=true")
				return nil
			}
		}
	}
}

func main() {
	if os.Geteuid() != 0 || len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "requires local root: guard-session status|register|probe|start|restore [--group 9] [--backup PATH]")
		os.Exit(2)
	}
	flags := flag.NewFlagSet("guard-session", flag.ExitOnError)
	group := flags.Int64("group", 9, "one production group, 0 retains previous scope")
	agent := flags.Bool("agent", false, "use agent audit scope for this session only")
	resume := flags.Int64("resume-version", 0, "explicitly approved active configuration version for handover")
	backup := flags.String("backup", "/etc/sub2api-colab/guard-session.json", "private, exclusive backup")
	if err := flags.Parse(os.Args[2:]); err != nil {
		os.Exit(2)
	}
	action := os.Args[1]
	if flags.NArg() != 0 || (action != "status" && action != "start" && action != "restore" && action != "check-resume" && action != "register" && action != "probe") {
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, action, *group, *backup, *agent, *resume); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

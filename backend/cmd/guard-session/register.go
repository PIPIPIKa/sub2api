package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	audit "github.com/Wei-Shaw/sub2api/internal/securityaudit"
)

// Registration persists a disabled row. Activation remains an explicit,
// separately supervised operation.
func registration(c audit.PublicConfig, token string) (audit.UpdateConfigRequest, error) {
	if c.Enabled || c.BlockingEnabled || c.EffectiveMode != audit.ModeOff || len(token) != 64 {
		return audit.UpdateConfigRequest{}, errors.New("registration requires inactive audit and local relay credential")
	}
	for _, ep := range c.Endpoints {
		if ep.ID == nodeID || ep.BaseURL == baseURL || ep.Name == "Qwen3Guard Colab" {
			return audit.UpdateConfigRequest{}, errors.New("existing worker must be verified, not overwritten")
		}
	}
	ep := audit.UpdateEndpoint{ID: nodeID, Name: "Qwen3Guard Colab", Protocol: "openai_compatible", BaseURL: baseURL, Model: modelID, TimeoutMS: 20000, InputLimit: 4000, Token: token}
	return audit.UpdateConfigRequest{ExpectedConfigVersion: c.ConfigVersion, Strategy: c.Strategy,
		WorkerCount: c.WorkerCount, QueueCapacity: c.QueueCapacity, Scanners: c.Scanners, AllGroups: c.AllGroups, GroupIDs: c.GroupIDs,
		StorePassEvents: c.StorePassEvents, AsyncAgentMode: c.AsyncAgentMode, BlockingLatestTurnOnly: c.BlockingLatestTurnOnly,
		Endpoints: append([]audit.UpdateEndpoint{ep}, previousEndpoints(c, true)...),
	}, nil
}

func matchesRegistration(before, after audit.PublicConfig) bool {
	if len(after.Endpoints) != len(before.Endpoints)+1 || after.ConfigVersion != before.ConfigVersion+1 {
		return false
	}
	e := after.Endpoints[0]
	if !isSavedNode(e) || e.Name != "Qwen3Guard Colab" || e.Enabled || e.TimeoutMS != 20000 || e.InputLimit != 4000 {
		return false
	}
	after.Endpoints = after.Endpoints[1:]
	after.ConfigVersion, after.UpdatedBy, after.UpdatedAt, after.ChangeSummary = before.ConfigVersion, before.UpdatedBy, before.UpdatedAt, before.ChangeSummary
	return reflect.DeepEqual(before, after)
}

func relayStatus(ctx context.Context, token string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/status", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Transport{DisableKeepAlives: true}).RoundTrip(req)
	if err != nil {
		return false, errors.New("relay connection failed")
	}
	defer func() { _ = resp.Body.Close() }()
	var state struct{ Ready *bool }
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&state) != nil || state.Ready == nil {
		return false, errors.New("relay authentication or status failed")
	}
	return *state.Ready, nil
}

func registerOrProbe(ctx context.Context, m *audit.ConfigManager, old audit.PublicConfig, active audit.ActiveConfig, q audit.QueueStats, action, backup string) error {
	raw, err := privateFile(tokenPath)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(raw))
	ready, err := relayStatus(ctx, token)
	if err != nil {
		return err
	}
	saved := old
	if action == "register" && !(checkpoint{Before: old}).savedNode() {
		if !strings.HasPrefix(filepath.Clean(backup), "/root/sub2api-backups/") {
			return errors.New("specify private registration backup path")
		}
		cp, err := prepare(old, active.RiskControlEnabled, q, 0)
		if err != nil {
			return err
		}
		req, err := registration(old, token)
		if err != nil {
			return err
		}
		if err = saveBackup(backup, cp); err != nil {
			return err
		}
		if _, err = m.Save(ctx, req, 0); err != nil {
			return errors.New("registration failed, recheck config version")
		}
		saved, err = current(ctx, m)
		if err != nil {
			return err
		}
		if !matchesRegistration(old, saved) {
			return errors.New("configuration changed during verification")
		}
		fmt.Printf("registered=true other_settings_unchanged=true backup=%s\n", backup)
	}
	actual, ok := m.Active()
	if !ok || len(saved.Endpoints) == 0 || len(actual.Endpoints) == 0 || !isSavedNode(saved.Endpoints[0]) || actual.Endpoints[0].Token != token {
		return errors.New("worker credential or node mismatch")
	}
	fmt.Printf("saved_version=%d audit_mode=%s node_enabled=%t model=%s endpoint=%s saved_token_verified=true ready=%t\n", saved.ConfigVersion, saved.EffectiveMode, saved.Endpoints[0].Enabled, modelID, baseURL, ready)
	svc := audit.NewPromptService(m, nil, nil, audit.NewOpenAICompatibleScanner(), audit.NewAtomicMetrics())
	ep := previousEndpoints(saved, true)[0]
	p := svc.Probe(ctx, audit.ProbeRequest{Endpoint: ep})
	fmt.Printf("sub2api_probe=%t http=%d latency_ms=%d token_applied=%t code=%s\n", p.OK, p.HTTPStatus, p.LatencyMS, p.TokenApplied, p.ErrorCode)
	if !p.TokenApplied || (!p.OK && (ready || p.HTTPStatus != 503)) {
		return errors.New("unexpected probe result")
	}
	return nil
}

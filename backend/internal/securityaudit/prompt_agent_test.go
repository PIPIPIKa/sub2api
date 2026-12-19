package securityaudit

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func runAgentJob(t *testing.T, req Request, enabled bool, verdict func(string) string) ([]string, *NormalizedResult, string) {
	t.Helper()
	cfg := asyncConfig()
	cfg.AsyncAgentMode = enabled
	cfg.Scanners = AllScannerIDs
	cfg.Endpoints[0].InputLimit = 4000
	store := &fakeConfigStore{cfg: cfg, active: true}
	repo := &fakeJobRepository{}
	payload := &fakePayloadStore{}
	require.NoError(t, NewEnqueuer(store, repo, payload).Enqueue(context.Background(), req))
	require.NotNil(t, repo.createJob)
	var sent []string
	scanner := PromptScannerFunc(func(_ context.Context, _ ActiveEndpoint, chunk string, scanners []string) (*NormalizedResult, error) {
		sent = append(sent, chunk)
		return ParseQwen3Guard(verdict(chunk), scanners)
	})
	// Already admitted jobs keep their original scope across a settings reload.
	cfg.AsyncAgentMode = !enabled
	cfg.ConfigVersion++
	runner := NewRunner(store, repo, payload, scanner, nil)
	require.NoError(t, runner.processJob(context.Background(), 0, cfg, repo.createJob))
	require.NotNil(t, repo.completedResult)
	require.Empty(t, payload.values)
	return sent, repo.completedResult, repo.createJob.Snapshot.FullPrompt
}

const agentSafe = "Safety: Safe\nCategories: None"
const agentSuspect = "Safety: Controversial\nCategories: Jailbreak"
const agentUnsafe = "Safety: Unsafe\nCategories: Violent"

func TestAgentScopeAndPolicy(t *testing.T) {
	req := Request{Protocol: "openai_responses", Body: []byte(`{"instructions":"sys","input":[
 {"role":"developer","content":"rules"},
 {"role":"user","content":"old"},
 {"role":"assistant","content":[{"type":"output_text","text":"previous"}]},
 {"role":"user","content":[{"type":"input_text","text":"now"},{"type":"input_text","text":"second"}]},
 {"type":"function_call_output","output":"tool reply"}]}`)}
	verdict := func(s string) string {
		if strings.Contains(s, "rules") {
			return agentSuspect
		}
		return agentSafe
	}
	legacy, orig, _ := runAgentJob(t, req, false, verdict)
	require.Equal(t, EventCritical, orig.Decision)
	require.Contains(t, strings.Join(legacy, " "), "previous")
	chunks, res, full := runAgentJob(t, req, true, verdict)
	require.Equal(t, []string{"now\n\nsecond", "sys", "rules", "tool reply"}, chunks)
	require.NotContains(t, full, "previous")
	require.Contains(t, full, "[developer] rules")
	require.Equal(t, EventFlag, res.Decision)
	require.Equal(t, ActionWarn, res.Action)
	require.Equal(t, "role=developer | chunk=3 | Safety: Controversial | Categories: Jailbreak", res.ScannerEvidence["jailbreak"])
}

func TestAgentKeepsSevereVerdicts(t *testing.T) {
	for _, unsafe := range []string{agentUnsafe, "Safety: Unsafe\nCategories: Jailbreak", "Safety: Controversial\nCategories: Jailbreak, PII", "Safety: Controversial\nCategories: Suicide & Self-Harm, Jailbreak", "Safety: Controversial\nCategories: Jailbreak, New Category"} {
		_, res, _ := runAgentJob(t, asyncRequest(), true, func(string) string { return unsafe })
		require.Equal(t, EventCritical, res.Decision, unsafe)
	}
	req := Request{Protocol: "openai_chat_completions", Body: []byte(`{"messages":[{"role":"user","content":"request"},{"role":"tool","content":"tool result"}]}`)}
	chunks, res, _ := runAgentJob(t, req, true, func(s string) string {
		if s == "request" {
			return agentSuspect
		}
		return "Safety: Unsafe\nCategories: Jailbreak"
	})
	require.Len(t, chunks, 2)
	require.Equal(t, ActionBlock, res.Action)
	require.Equal(t, 1.0, res.ScannerScores["jailbreak"])
	require.Contains(t, res.ScannerEvidence["jailbreak"], "role=tool | chunk=2 | Safety: Unsafe")
}

func TestAgentToolOnlyAndUnsupportedProtocols(t *testing.T) {
	for _, tc := range []struct {
		protocol, body string
		want           []string
	}{
		{"responses_websocket", `{"type":"response.create","response":{"input":[{"type":"function_call_output","output":[{"type":"input_text","text":"websocket tool"}]}]}}`, []string{"websocket tool"}},
		{"openai_responses", `{"input":[{"type":"function_call_output","output":[{"type":"input_text","text":"first"},{"type":"input_text","text":"second"}]}]}`, []string{"first\n\nsecond"}},
		{"anthropic_messages", `{"system":"rules","messages":[{"role":"user","content":"old"},{"role":"assistant","content":"history"},{"role":"user","content":"current"},{"role":"user","content":[{"type":"tool_result","content":[{"type":"text","text":"result"}]}]}]}`, []string{"current", "rules", "result"}},
		{"openai_chat", `{"messages":[{"role":"system","content":"system without user"},{"role":"assistant","content":"fallback"}]}`, []string{"system without user", "fallback"}},
		{"openai_responses", `{"input":[{"role":"user","content":"a"},{"role":"assistant","content":"old"},{"role":"user","content":"b"},{"role":"user","content":"c"}]}`, []string{"b\n\nc"}},
		{"openai_responses", `{"input":[{"role":"user","content":"a"},{"role":"assistant","content":"history"},{"role":"user","content":"b"},{"type":"function_call_output","output":"first"},{"role":"user","content":"c"}]}`, []string{"c"}},
		{"openai_images", `{"prompt":"draw a bird"}`, []string{"draw a bird"}},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			sent, res, _ := runAgentJob(t, Request{Protocol: tc.protocol, Body: []byte(tc.body)}, true, func(string) string { return agentSuspect })
			require.Equal(t, tc.want, sent)
			if tc.protocol == "openai_images" {
				require.Equal(t, EventCritical, res.Decision)
			} else {
				require.Equal(t, EventFlag, res.Decision)
			}
		})
	}
}

func TestAgentUnicodeChunksAndPayloadIsolation(t *testing.T) {
	req := Request{Protocol: "openai_chat", Body: []byte(`{"messages":[{"role":"developer","content":"规则"},{"role":"user","content":"一二三😀"}]}`)}
	snapshot, err := extractAsyncSnapshot(req, true)
	require.NoError(t, err)
	chunks, roles, full, err := asyncChunks(snapshot.ScanText, 3)
	require.NoError(t, err)
	require.Equal(t, []string{"一二三", "😀", "规则"}, chunks)
	require.Equal(t, []string{"user", "user", "developer"}, roles)
	require.Equal(t, snapshot.FullPrompt, full)
	require.Equal(t, "[user] 一二三😀\n\n[developer] 规则", full)
	_, _, _, err = asyncChunks(agentPayloadPrefix+"invalid", 10)
	require.Error(t, err)
	legacy, err := ExtractPromptSnapshot(req)
	require.NoError(t, err)
	require.False(t, strings.HasPrefix(legacy.ScanText, agentPayloadPrefix))
	require.NotEqual(t, snapshot.PromptHash, legacy.PromptHash)
	_, roles, _, err = asyncChunks(legacy.ScanText, 3)
	require.NoError(t, err)
	require.Nil(t, roles)
}

func TestAgentNoUserAndSynchronousPolicyStayIndependent(t *testing.T) {
	req := Request{Protocol: "openai_responses", Body: []byte(`{"input":[{"role":"developer","content":"rules"},{"role":"user","content":"question"}]}`)}
	blocking, err := ExtractBlockingPromptSnapshot(req, true)
	require.NoError(t, err)
	require.Equal(t, "question", blocking.ScanText)
	orig, err := ParseQwen3Guard(agentSuspect, AllScannerIDs)
	require.NoError(t, err)
	require.Equal(t, ActionBlock, orig.Action)
	_, err = extractAsyncSnapshot(Request{Protocol: "responses_websocket", Body: []byte(`{"type":"response.cancel","input":"ignored"}`)}, true)
	require.ErrorIs(t, err, ErrNoPromptText)
}

package securityaudit

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Redis strings are binary-safe. Decoded JSON text in a legacy job is always
// UTF-8, so a client cannot smuggle this marker into a full-transcript job.
// Keep the policy on the queued payload across retries and settings changes.
const agentPayloadPrefix = "\xffagent-v1\n"
const agentPolicyID = "async_agent"

type agentSection struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

func extractAsyncSnapshot(req Request, agent bool) (PromptSnapshot, error) {
	if !agent {
		return ExtractPromptSnapshot(req)
	}
	protocol := strings.ToLower(strings.TrimSpace(req.Protocol))
	switch protocol {
	case "openai_responses", "responses", "responses_websocket", "openai_chat_completions", "openai_chat", "chat_completions", "anthropic_messages", "claude_messages", "messages":
	default:
		return ExtractPromptSnapshot(req)
	}
	var root map[string]any
	if err := json.Unmarshal(req.Body, &root); err != nil {
		return PromptSnapshot{}, errors.New("prompt audit request JSON is invalid")
	}
	var segments []promptSegment
	switch protocol {
	case "openai_responses", "responses", "responses_websocket":
		frame := stringValue(root["type"])
		if frame != "" || protocol == "responses_websocket" {
			if frame != "response.create" {
				return PromptSnapshot{}, ErrNoPromptText
			}
			if nested, ok := root["response"].(map[string]any); ok && root["input"] == nil {
				root = nested
			}
		}
		segments = extractInstructions(root["instructions"])
		if items, ok := root["input"].([]any); ok {
			for _, item := range items {
				entry, _ := item.(map[string]any)
				switch stringValue(entry["type"]) {
				case "function_call_output", "custom_tool_call_output":
					segments = append(segments, promptSegmentsForRole(contentTexts(entry["output"]), "tool")...)
				default:
					segments = append(segments, extractResponses([]any{item})...)
				}
			}
		} else {
			segments = append(segments, extractResponses(root["input"])...)
		}
	case "anthropic_messages", "claude_messages", "messages":
		segments = extractAnthropicSystem(root["system"])
		messages, _ := root["messages"].([]any)
		for _, raw := range messages {
			msg, _ := raw.(map[string]any)
			role := strings.ToLower(stringValue(msg["role"]))
			if !isClientInstructionRole(role) {
				continue
			}
			if parts, ok := msg["content"].([]any); ok {
				for _, p := range parts {
					block, _ := p.(map[string]any)
					if stringValue(block["type"]) == "tool_result" {
						segments = append(segments, promptSegmentsForRole(contentTexts(block["content"]), "tool")...)
					} else {
						segments = append(segments, promptSegmentsForRole(contentTexts([]any{p}), role)...)
					}
				}
			} else {
				segments = append(segments, promptSegmentsForRole(contentTexts(msg["content"]), role)...)
			}
		}
	default:
		segments = extractChatLikeSegments(root)
	}
	sections := agentSections(normalizedPromptSegments(segments))
	if len(sections) == 0 {
		return PromptSnapshot{}, ErrNoPromptText
	}
	raw, err := json.Marshal(sections)
	if err != nil {
		return PromptSnapshot{}, err
	}
	return makePromptSnapshot(req, agentPayloadPrefix+string(raw), agentDisplay(sections), len(sections)), nil
}

// Treat adjacent user parts as one input. A tool-only continuation can lack
// any user turn, in which case all recognized segments remain auditable.
func agentSections(parts []promptSegment) []agentSection {
	start := latestUserSegmentStart(parts)
	sections := make([]agentSection, 0, 4)
	if start >= 0 {
		end := start + 1
		for end < len(parts) && isUserSegment(parts[end]) {
			end++
		}
		sections = append(sections, agentSection{"user", strings.Join(promptSegmentTexts(parts[start:end]), "\n\n")})
	}
	// Coalesce adjacent parts of one role. Otherwise a long structured tool
	// result with thousands of tiny blocks would create one HTTP call per block.
	for i := 0; i < len(parts); {
		p := parts[i]
		end := i + 1
		for end < len(parts) && parts[end].role == p.role {
			end++
		}
		if start < 0 || p.role == "system" || p.role == "developer" || (i > start && p.role == "tool") {
			text := strings.Join(promptSegmentTexts(parts[i:end]), "\n\n")
			sections = append(sections, agentSection{p.role, text})
		}
		i = end
	}
	return sections
}

func agentDisplay(sections []agentSection) string {
	var out strings.Builder
	for i, s := range sections {
		if i != 0 {
			_, _ = out.WriteString("\n\n")
		}
		_, _ = out.WriteString("[" + s.Role + "] ")
		_, _ = out.WriteString(s.Text)
	}
	return out.String()
}

func asyncChunks(payload string, limit int) (chunks, roles []string, full string, err error) {
	raw, agent := strings.CutPrefix(payload, agentPayloadPrefix)
	if !agent {
		return SplitRunes(payload, limit), nil, FullPromptFromScanText(payload), nil
	}
	var sections []agentSection
	if limit <= 0 || json.Unmarshal([]byte(raw), &sections) != nil || len(sections) == 0 {
		return nil, nil, "", errors.New("invalid agent payload")
	}
	for _, s := range sections {
		if !isClientInstructionRole(s.Role) || s.Text == "" {
			return nil, nil, "", errors.New("invalid agent section")
		}
		// A literal priority separator in untrusted input is data in this format.
		before := len(chunks)
		chunks = appendRuneChunks(chunks, s.Text, limit)
		for i := before; i < len(chunks); i++ {
			roles = append(roles, s.Role)
		}
	}
	return chunks, roles, BuildFullPrompt(agentDisplay(sections), DefaultFullPromptMaxRunes), nil
}

func applyAgentVerdict(result *NormalizedResult, role string, index int) {
	result.PolicyID = agentPolicyID
	// Do not weaken a second elevated or unknown category in a mixed verdict.
	if result.Safety == "Controversial" && len(result.Categories) == 1 && result.Categories[0] == "jailbreak" && len(result.UnknownCategories) == 0 {
		result.Decision, result.RiskLevel, result.Action = EventFlag, RiskMedium, ActionWarn
	}
	for _, category := range result.MatchedScanners {
		if result.ScannerEvidence == nil {
			result.ScannerEvidence = make(map[string]string)
		}
		result.ScannerEvidence[category] = fmt.Sprintf("role=%s | chunk=%d | Safety: %s | Categories: %s", role, index, result.Safety, ScannerCatalog[category].Label)
	}
}

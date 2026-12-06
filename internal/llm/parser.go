package llm

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Neda-Zarei/deep-guard/pkg/types"
	"github.com/rs/zerolog/log"
)

// APIResponse represents the structured JSON response from the LLM
type APIResponse struct {
	Findings []types.Finding `json:"findings"`
}

// ParseResponse parses and validates a JSON response from the LLM API
func ParseResponse(rawResponse string) (*APIResponse, error) {
	// Trim whitespace
	rawResponse = strings.TrimSpace(rawResponse)

	if rawResponse == "" {
		return nil, fmt.Errorf("empty response from API")
	}

	// Attempt to parse JSON
	var response APIResponse
	if err := json.Unmarshal([]byte(rawResponse), &response); err != nil {
		log.Debug().
			Err(err).
			Str("raw_response", truncateForLog(rawResponse, 500)).
			Msg("failed to parse JSON response")
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}

	// Validate the parsed response
	if err := ValidateAPIResponse(&response); err != nil {
		log.Debug().
			Err(err).
			Str("raw_response", truncateForLog(rawResponse, 500)).
			Msg("response validation failed")
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	return &response, nil
}

// ParseResponseWithRetry attempts to parse a response, and if it fails, it can signal a retry
// Returns: (response, shouldRetry, error)
func ParseResponseWithRetry(rawResponse string, attemptNumber int) (*APIResponse, bool, error) {
	// Lenient: strict JSON first, then unwrap ```json fences / surrounding prose.
	// Local and smaller models fence their JSON despite the instruction; without
	// this every fenced reply cost a second API call and was often still dropped.
	response, err := ParseResponseLenient(rawResponse)

	if err == nil {
		// Success
		return response, false, nil
	}

	// First attempt failed - should retry with stricter prompt
	if attemptNumber == 1 {
		log.Warn().
			Err(err).
			Str("raw_response", truncateForLog(rawResponse, 500)).
			Msg("first parse attempt failed, will retry with stricter prompt")
		return nil, true, err
	}

	// Second attempt failed - give up
	log.Error().
		Err(err).
		Str("raw_response", truncateForLog(rawResponse, 500)).
		Msg("second parse attempt failed, skipping chunk")
	return nil, false, err
}

// CreateStricterPrompt wraps the original prompt with additional emphasis on JSON-only output
func CreateStricterPrompt(originalPrompt string) string {
	prefix := `CRITICAL INSTRUCTION: You MUST respond with ONLY valid JSON. No explanations, no markdown code blocks, no additional text.

Your response must start with { and end with }. Nothing else.

If you include ANY text outside the JSON object, the response will be rejected.

Example of CORRECT response:
{"findings": [{"type": "sql_injection", "severity": "high", "confidence": 0.9, "line": 5, "message": "SQL injection vulnerability", "recommendation": "Use parameterized queries"}]}

Example of INCORRECT response (DO NOT DO THIS):
Here's the analysis:
` + "```json" + `
{"findings": [...]}
` + "```" + `

---

`
	return prefix + originalPrompt
}

// truncateForLog truncates a string for logging purposes
func truncateForLog(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "... [truncated]"
}

// ExtractJSONFromMarkdown attempts to extract JSON from markdown code blocks
// This is a fallback parser for common LLM mistakes
func ExtractJSONFromMarkdown(response string) string {
	// Look for ```json ... ``` blocks
	jsonBlockStart := "```json"
	jsonBlockEnd := "```"

	startIdx := strings.Index(response, jsonBlockStart)
	if startIdx == -1 {
		// Try without language specifier
		jsonBlockStart = "```"
		startIdx = strings.Index(response, jsonBlockStart)
	}

	if startIdx != -1 {
		// Find the content after the opening ```
		contentStart := startIdx + len(jsonBlockStart)
		endIdx := strings.Index(response[contentStart:], jsonBlockEnd)
		if endIdx != -1 {
			extracted := strings.TrimSpace(response[contentStart : contentStart+endIdx])
			log.Debug().
				Str("extracted_json", truncateForLog(extracted, 200)).
				Msg("extracted JSON from markdown code block")
			return extracted
		}
	}

	return response
}

// ParseResponseLenient is a more lenient parser that tries to extract JSON from common formats
func ParseResponseLenient(rawResponse string) (*APIResponse, error) {
	// First try normal parsing
	response, err := ParseResponse(rawResponse)
	if err == nil {
		return response, nil
	}

	// Try extracting from markdown
	extracted := ExtractJSONFromMarkdown(rawResponse)
	if extracted != rawResponse {
		response, err = ParseResponse(extracted)
		if err == nil {
			log.Debug().Msg("successfully parsed JSON after extracting from markdown")
			return response, nil
		}
	}

	if i, j := strings.Index(extracted, "{"), strings.LastIndex(extracted, "}"); i >= 0 && j > i {
		extracted = extracted[i : j+1]
	}
	for _, fixed := range []string{fixEscapes(extracted), fixEscapes(requoteStrings(extracted))} {
		if response, err = ParseResponse(fixed); err == nil {
			log.Debug().Msg("successfully parsed JSON after repairing strings")
			return response, nil
		}
	}

	// All attempts failed
	return nil, err
}

// stringField matches a one-line `"key": "value",` pair, value taken up to the last quote.
var stringField = regexp.MustCompile(`^(\s*"\w+":\s*)(?:"(.*)"|'(.*)')(\s*,?\s*)$`)

// requoteStrings rewrites each one-line string value as valid JSON. Local models
// copy code into these strings with its quotes unescaped or wrapped in '.
func requoteStrings(s string) string {
	lines := strings.Split(s, "\n")
	for k, line := range lines {
		if m := stringField.FindStringSubmatch(line); m != nil {
			lines[k] = m[1] + `"` + escapeBareQuotes(m[2]+m[3]) + `"` + m[4]
		}
	}
	return strings.Join(lines, "\n")
}

func escapeBareQuotes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			b.WriteString(s[i : i+2])
			i++
		case s[i] == '"':
			b.WriteString(`\"`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// fixEscapes turns \' into ' and doubles the backslash of any other escape JSON does not know.
func fixEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch c := s[i+1]; {
			case c == '\'':
			case strings.IndexByte(`"\\/bfnrtu`, c) >= 0:
				b.WriteByte('\\')
			default:
				b.WriteString(`\\`)
			}
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

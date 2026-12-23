package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Neda-Zarei/deep-guard/internal/chunker"
	"github.com/Neda-Zarei/deep-guard/internal/kb"
	"github.com/rs/zerolog/log"
	"github.com/sashabaranov/go-openai"
)

const (
	// OpenAIBaseURL is the default API endpoint.
	OpenAIBaseURL = "https://api.openai.com/v1"

	// GapGPTBaseURL and GapGPTCDNURL are OpenAI-compatible academic proxy endpoints.
	// Override the default by setting DEEPGUARD_OPENAI_BASE_URL to either value.
	GapGPTBaseURL = "https://api.gapgpt.app/v1"
	GapGPTCDNURL  = "https://api.gapapi.com/v1"
)

// client wraps the openai api client with retry logic and token tracking
type Client struct {
	client  *openai.Client
	model   string
	tracker *Tracker
}

// NewClient creates a new LLM client. It targets the OpenAI API by default.
// Override the endpoint by setting DEEPGUARD_OPENAI_BASE_URL (e.g. to use
// an OpenAI-compatible proxy such as GapGPT).
func NewClient(apiKey, model string) *Client {
	config := openai.DefaultConfig(apiKey)
	config.HTTPClient = &http.Client{Transport: fixedTemperature{http.DefaultTransport, envTemperature()}}
	if baseURL := os.Getenv("DEEPGUARD_OPENAI_BASE_URL"); baseURL != "" {
		config.BaseURL = baseURL
	}

	return &Client{
		client:  openai.NewClientWithConfig(config),
		model:   model,
		tracker: NewTracker(),
	}
}

// newClientWithBaseURL creates a new llm client with custom base url (for testing)
func NewClientWithBaseURL(apiKey, model, baseURL string) *Client {
	config := openai.DefaultConfig(apiKey)
	config.HTTPClient = &http.Client{Transport: fixedTemperature{http.DefaultTransport, envTemperature()}}
	config.BaseURL = baseURL

	return &Client{
		client:  openai.NewClientWithConfig(config),
		model:   model,
		tracker: NewTracker(),
	}
}

// analyze sends a code chunk with kb context to the llm for vulnerability analysis
// returns structured response with findings, token usage, and cost
func (c *Client) Analyze(ctx context.Context, chunk chunker.CodeChunk, kbContext []kb.KBEntry, prompt string) (*Response, error) {
	log.Debug().
		Str("component", "llm").
		Str("chunk_id", chunk.ID).
		Str("function", chunk.FunctionName).
		Str("model", c.model).
		Msg("starting llm analysis")

	var response *Response
	var analyzeErr error

	// wrap the api call with retry logic
	err := withRetry(ctx, func(attemptCtx context.Context) error {
		resp, err := c.callAPI(attemptCtx, prompt)
		if err != nil {
			return err
		}
		response = resp
		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("llm analysis failed: %w", err)
	}

	// record token usage
	c.tracker.Record(response.PromptTokens, response.CompletionTokens, response.Cost)

	log.Info().
		Str("component", "llm").
		Str("chunk_id", chunk.ID).
		Int("prompt_tokens", response.PromptTokens).
		Int("completion_tokens", response.CompletionTokens).
		Float64("cost", response.Cost).
		Msg("llm analysis completed")

	return response, analyzeErr
}

// Complete sends a system and a user message, asks for a JSON object, and returns
// the raw reply. Used by post-processing stages (judge, verifier) that build their own prompts.
func (c *Client) Complete(ctx context.Context, system, user string) (string, error) {
	var response *Response
	err := withRetry(ctx, func(attemptCtx context.Context) error {
		resp, err := c.callChat(attemptCtx, []openai.ChatCompletionMessage{
			{Role: openai.ChatMessageRoleSystem, Content: system},
			{Role: openai.ChatMessageRoleUser, Content: user},
		}, &openai.ChatCompletionResponseFormat{Type: openai.ChatCompletionResponseFormatTypeJSONObject})
		if err != nil {
			return err
		}
		response = resp
		return nil
	})
	if err != nil {
		return "", err
	}
	c.tracker.Record(response.PromptTokens, response.CompletionTokens, response.Cost)
	return response.Findings, nil
}

// AnalyzeWithParsing sends a code chunk for analysis and parses the response into structured findings
// Implements retry logic with stricter prompts if parsing fails
// Returns: (parsed findings, response metadata, error)
func (c *Client) AnalyzeWithParsing(ctx context.Context, chunk chunker.CodeChunk, kbContext []kb.KBEntry, prompt string) (*APIResponse, *Response, error) {
	log.Debug().
		Str("component", "llm").
		Str("chunk_id", chunk.ID).
		Str("function", chunk.FunctionName).
		Str("file", chunk.FilePath).
		Msg("starting llm analysis with parsing")

	// First attempt with original prompt
	response, err := c.Analyze(ctx, chunk, kbContext, prompt)
	if err != nil {
		return nil, nil, fmt.Errorf("first API call failed: %w", err)
	}

	// Try parsing the response (lenient first)
	parsedResponse, shouldRetry, parseErr := ParseResponseWithRetry(response.Findings, 1)

	if parseErr == nil {
		// Success! Enrich findings with context
		EnrichFindings(parsedResponse, &chunk)
		log.Info().
			Str("component", "llm").
			Str("chunk_id", chunk.ID).
			Int("findings_count", len(parsedResponse.Findings)).
			Msg("successfully parsed response on first attempt")
		return parsedResponse, response, nil
	}

	// First attempt failed - retry with stricter prompt if needed
	if shouldRetry {
		log.Warn().
			Str("component", "llm").
			Str("chunk_id", chunk.ID).
			Err(parseErr).
			Msg("retrying with stricter prompt")

		stricterPrompt := CreateStricterPrompt(prompt)
		response2, err := c.Analyze(ctx, chunk, kbContext, stricterPrompt)
		if err != nil {
			log.Error().
				Str("component", "llm").
				Str("chunk_id", chunk.ID).
				Err(err).
				Msg("second API call failed, skipping chunk")
			return nil, response, fmt.Errorf("retry API call failed: %w", err)
		}

		// Try parsing the second response
		parsedResponse2, _, parseErr2 := ParseResponseWithRetry(response2.Findings, 2)
		if parseErr2 == nil {
			// Success on retry! Enrich findings with context
			EnrichFindings(parsedResponse2, &chunk)
			log.Info().
				Str("component", "llm").
				Str("chunk_id", chunk.ID).
				Int("findings_count", len(parsedResponse2.Findings)).
				Msg("successfully parsed response on retry attempt")
			return parsedResponse2, response2, nil
		}

		// Second attempt also failed - skip chunk
		log.Error().
			Str("component", "llm").
			Str("chunk_id", chunk.ID).
			Str("file", chunk.FilePath).
			Str("function", chunk.FunctionName).
			Err(parseErr2).
			Msg("failed to parse response after retry, skipping chunk")
		return nil, response2, fmt.Errorf("parsing failed after retry: %w", parseErr2)
	}

	// No retry needed (second attempt), just fail
	log.Error().
		Str("component", "llm").
		Str("chunk_id", chunk.ID).
		Str("file", chunk.FilePath).
		Str("function", chunk.FunctionName).
		Err(parseErr).
		Msg("parsing failed, skipping chunk")
	return nil, response, fmt.Errorf("parsing failed: %w", parseErr)
}

// callAPI makes a single api call to openai/gapgpt
func (c *Client) callAPI(ctx context.Context, prompt string) (*Response, error) {
	return c.callChat(ctx, []openai.ChatCompletionMessage{{Role: openai.ChatMessageRoleUser, Content: prompt}}, nil)
}

func (c *Client) callChat(ctx context.Context, messages []openai.ChatCompletionMessage, format *openai.ChatCompletionResponseFormat) (*Response, error) {
	// Space out calls across workers when a provider rate limit is configured.
	if err := throttle(ctx); err != nil {
		return nil, err
	}

	// create chat completion request
	req := openai.ChatCompletionRequest{
		Model:          c.model,
		Messages:       messages,
		Temperature:    0.0, // deterministic output for security analysis
		ResponseFormat: format,
	}

	// call api
	resp, err := c.client.CreateChatCompletion(ctx, req)
	if err != nil {
		return nil, c.handleAPIError(err)
	}

	// validate response
	if len(resp.Choices) == 0 {
		return nil, errors.New("no choices in api response")
	}

	// extract token usage
	promptTokens := resp.Usage.PromptTokens
	completionTokens := resp.Usage.CompletionTokens

	// calculate cost
	cost := calculateCost(c.model, promptTokens, completionTokens)

	// build response
	response := &Response{
		Findings:         resp.Choices[0].Message.Content,
		PromptTokens:     promptTokens,
		CompletionTokens: completionTokens,
		Cost:             cost,
		ModelUsed:        c.model,
	}

	return response, nil
}

// handleAPIError converts openai api errors to retryable errors when appropriate
func (c *Client) handleAPIError(err error) error {
	// check if it's an openai api error
	var apiErr *openai.APIError
	if errors.As(err, &apiErr) {
		statusCode := apiErr.HTTPStatusCode

		// client errors (4xx except 429) are not retryable
		if statusCode >= 400 && statusCode < 500 && statusCode != http.StatusTooManyRequests {
			log.Error().
				Str("component", "llm").
				Int("status_code", statusCode).
				Str("message", apiErr.Message).
				Msg("client error, not retrying")
			return fmt.Errorf("api client error (status %d): %s", statusCode, apiErr.Message)
		}

		// rate limit or server error - retryable
		if isRetryable(statusCode) {
			return &retryableError{
				statusCode: statusCode,
				message:    apiErr.Message,
				retryAfter: 0, // retry-after header not easily accessible from apierror
			}
		}
	}

	// network or other errors - wrap as retryable
	log.Debug().
		Str("component", "llm").
		Err(err).
		Msg("network or unknown error, treating as retryable")

	return &retryableError{
		statusCode: 0,
		message:    err.Error(),
		retryAfter: 0,
	}
}

// getTracker returns the token/cost tracker
func (c *Client) GetTracker() *Tracker {
	return c.tracker
}

// SetModel changes the model used for API calls
func (c *Client) SetModel(model string) {
	c.model = model
}

// GetModel returns the current model
func (c *Client) GetModel() string {
	return c.model
}

// exceedsBudget checks if the cumulative cost exceeds the budget cap
func (c *Client) ExceedsBudget(budgetCap float64) bool {
	return c.tracker.ExceedsBudget(budgetCap)
}

// fixedTemperature sets "temperature" on chat requests. go-openai drops a zero
// temperature (omitempty), which leaves the server's default sampling temperature,
// and its smallest non-zero float breaks the llama.cpp sampler behind Ollama.
type fixedTemperature struct {
	base  http.RoundTripper
	value float64
}

// envTemperature is DEEPGUARD_TEMPERATURE, 0 when unset.
func envTemperature() float64 {
	t, _ := strconv.ParseFloat(os.Getenv("DEEPGUARD_TEMPERATURE"), 64)
	return t
}

func (z fixedTemperature) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body == nil || !strings.HasSuffix(req.URL.Path, "/chat/completions") {
		return z.base.RoundTrip(req)
	}
	raw, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, err
	}
	var body map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&body) == nil {
		body["temperature"] = z.value
		if b, err := json.Marshal(body); err == nil {
			raw = b
		}
	}
	req = req.Clone(req.Context())
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }
	return z.base.RoundTrip(req)
}

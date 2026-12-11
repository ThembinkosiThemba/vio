package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Ollama speaks Ollama's native /api/chat. vio prefers it over Ollama's /v1
// because only the native API lets us set the context window (num_ctx): the
// default of 4k on smaller GPUs is too small for vio's prompt and tool schemas,
// and the model silently loses them. See specs/decisions.md.
type Ollama struct {
	cfg    Config
	client *http.Client

	mu   sync.Mutex
	info *OllamaModel // from /api/show, fetched once per session
}

// Defaults for local models.
const (
	ollamaDefaultCtx = 64 << 10 // Ollama recommends at least 64k for agents
	ollamaKeepAlive  = "30m"    // keep the model loaded between turns
)

// OllamaToolModels are suggested when the chosen model can't call tools.
var OllamaToolModels = []string{"qwen3", "gpt-oss", "llama3.1", "mistral-small3.2"}

// NewOllama returns an Ollama provider. A base URL ending in /v1 (vio's old
// default) is accepted and trimmed to the server root.
func NewOllama(c Config) *Ollama {
	c.BaseURL = OllamaBase(c.BaseURL)
	return &Ollama{cfg: c, client: &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ResponseHeaderTimeout: 5 * time.Minute, // loading a model can take a while
		IdleConnTimeout:       90 * time.Second,
	}}}
}

// OllamaBase normalises an Ollama server URL: empty uses $OLLAMA_HOST or
// localhost, a bare host:port gets a scheme, and a trailing /v1 is dropped.
func OllamaBase(base string) string {
	if base == "" {
		base = os.Getenv("OLLAMA_HOST")
	}
	if base == "" {
		return "http://localhost:11434"
	}
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	base = strings.TrimRight(base, "/")
	base = strings.TrimSuffix(base, "/v1")
	base = strings.TrimSuffix(base, "/api")
	// OLLAMA_HOST=0.0.0.0 means "listen everywhere"; connect via loopback.
	base = strings.Replace(base, "://0.0.0.0", "://127.0.0.1", 1)
	if !strings.Contains(strings.SplitN(base, "://", 2)[1], ":") && !strings.HasPrefix(base, "https://") {
		base += ":11434"
	}
	return base
}

func (o *Ollama) Name() string  { return o.cfg.Provider }
func (o *Ollama) Model() string { return o.cfg.Model }

// OllamaModel is what vio needs to know about a local model.
type OllamaModel struct {
	Name     string
	Tools    bool // can call tools
	Thinking bool // supports the think parameter
	Context  int  // the model's own maximum context, 0 if unknown
}

// NumCtx is the context window vio asks for: the configured size (default
// 64k), capped at what the model supports.
func (m OllamaModel) NumCtx(configured int) int {
	n := configured
	if n <= 0 {
		n = ollamaDefaultCtx
	}
	if m.Context > 0 && m.Context < n {
		n = m.Context
	}
	return n
}

// Wire types (only the fields vio uses).

type olMessage struct {
	Role      string       `json:"role"`
	Content   string       `json:"content"`
	Thinking  string       `json:"thinking,omitempty"`
	ToolCalls []olToolCall `json:"tool_calls,omitempty"`
	ToolName  string       `json:"tool_name,omitempty"`
}

type olToolCall struct {
	Function struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"` // a JSON object, not a string
	} `json:"function"`
}

type olRequest struct {
	Model     string         `json:"model"`
	Messages  []olMessage    `json:"messages"`
	Tools     []oaTool       `json:"tools,omitempty"` // same shape as OpenAI's
	Stream    bool           `json:"stream"`
	Think     *bool          `json:"think,omitempty"`
	KeepAlive string         `json:"keep_alive,omitempty"`
	Options   map[string]any `json:"options,omitempty"`
}

type olChunk struct {
	Message         olMessage `json:"message"`
	Done            bool      `json:"done"`
	DoneReason      string    `json:"done_reason"`
	PromptEvalCount int       `json:"prompt_eval_count"`
	EvalCount       int       `json:"eval_count"`
	Error           string    `json:"error"`
}

// ollamaNative keeps a turn's thinking so it can be replayed to the model.
type ollamaNative struct{ Thinking string }

func (o *Ollama) buildRequest(req Request, m OllamaModel) olRequest {
	out := olRequest{
		Model:     o.cfg.Model,
		Stream:    true,
		KeepAlive: ollamaKeepAlive,
		Options:   map[string]any{"num_ctx": m.NumCtx(o.cfg.NumCtx)},
	}
	if req.MaxTokens > 0 {
		out.Options["num_predict"] = req.MaxTokens
	}
	if m.Thinking {
		t := true
		out.Think = &t
	}
	if req.System != "" {
		out.Messages = append(out.Messages, olMessage{Role: "system", Content: req.System})
	}
	// Ollama has no tool-call ids; results are matched by tool name. vio's ids
	// are synthetic, so map them back to the name of the call they answer.
	names := map[string]string{}
	for _, msg := range req.Messages {
		switch msg.Role {
		case RoleAssistant:
			am := olMessage{Role: "assistant", Content: msg.Text}
			if n, ok := msg.Native.(ollamaNative); ok {
				am.Thinking = n.Thinking
			}
			for _, tc := range msg.ToolCalls {
				names[tc.ID] = tc.Name
				var c olToolCall
				c.Function.Name = tc.Name
				c.Function.Arguments = tc.Args
				if len(c.Function.Arguments) == 0 {
					c.Function.Arguments = json.RawMessage("{}")
				}
				am.ToolCalls = append(am.ToolCalls, c)
			}
			out.Messages = append(out.Messages, am)
		case RoleUser:
			for _, tr := range msg.ToolResults {
				out.Messages = append(out.Messages, olMessage{Role: "tool", ToolName: names[tr.CallID], Content: tr.Content})
			}
			if msg.Text != "" {
				out.Messages = append(out.Messages, olMessage{Role: "user", Content: msg.Text})
			}
		}
	}
	for _, t := range req.Tools {
		ot := oaTool{Type: "function"}
		ot.Function.Name, ot.Function.Description, ot.Function.Parameters = t.Name, t.Description, t.Schema
		out.Tools = append(out.Tools, ot)
	}
	return out
}

// Chat streams one turn. The first call checks the model can use tools.
func (o *Ollama) Chat(ctx context.Context, req Request, onText func(string)) (Response, error) {
	m, err := o.modelInfo(ctx)
	if err != nil {
		return Response{}, err
	}
	if !m.Tools {
		return Response{}, fmt.Errorf("ollama: %s can't call tools, and vio needs a model that can. Try one of: %s (e.g. `ollama pull %s`), then /model",
			o.cfg.Model, strings.Join(OllamaToolModels, ", "), OllamaToolModels[0])
	}
	body, err := json.Marshal(o.buildRequest(req, m))
	if err != nil {
		return Response{}, err
	}
	resp, err := o.post(ctx, "/api/chat", body)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	return parseOllamaStream(resp.Body, onText)
}

func (o *Ollama) post(ctx context.Context, path string, body []byte) (*http.Response, error) {
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, o.cfg.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if o.cfg.APIKey != "" {
		hr.Header.Set("Authorization", "Bearer "+o.cfg.APIKey)
	}
	resp, err := o.client.Do(hr)
	if err != nil {
		return nil, fmt.Errorf("ollama: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, fmt.Errorf("ollama: HTTP %d: %s", resp.StatusCode, apiErrorMessage(msg))
	}
	return resp, nil
}

func (o *Ollama) modelInfo(ctx context.Context) (OllamaModel, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.info != nil {
		return *o.info, nil
	}
	m, err := showModel(ctx, o.client, o.cfg.BaseURL, o.cfg.APIKey, o.cfg.Model)
	if err != nil {
		return m, err
	}
	o.info = &m
	return m, nil
}

// showModel asks /api/show what a model can do.
func showModel(ctx context.Context, client *http.Client, base, key, model string) (OllamaModel, error) {
	m := OllamaModel{Name: model}
	body, _ := json.Marshal(map[string]string{"model": model})
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/show", bytes.NewReader(body))
	if err != nil {
		return m, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if key != "" {
		hr.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := client.Do(hr)
	if err != nil {
		return m, fmt.Errorf("ollama: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return m, fmt.Errorf("ollama: model %s: HTTP %d: %s", model, resp.StatusCode, apiErrorMessage(msg))
	}
	var out struct {
		Capabilities []string       `json:"capabilities"`
		ModelInfo    map[string]any `json:"model_info"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return m, fmt.Errorf("ollama: model %s: %w", model, err)
	}
	// Servers older than the capabilities field: assume tools and let the
	// model prove otherwise rather than refuse a model that may work.
	m.Tools = len(out.Capabilities) == 0
	for _, c := range out.Capabilities {
		switch c {
		case "tools":
			m.Tools = true
		case "thinking":
			m.Thinking = true
		}
	}
	for k, v := range out.ModelInfo {
		if strings.HasSuffix(k, ".context_length") {
			if n, ok := v.(float64); ok {
				m.Context = int(n)
			}
		}
	}
	return m, nil
}

// parseOllamaStream reads Ollama's NDJSON stream and assembles the turn.
// Thinking is kept for replay but not streamed as answer text.
func parseOllamaStream(r io.Reader, onText func(string)) (Response, error) {
	var (
		text, thinking strings.Builder
		msg            = Message{Role: RoleAssistant}
		last           olChunk
		done           bool
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ch olChunk
		if err := json.Unmarshal(line, &ch); err != nil {
			return Response{}, fmt.Errorf("ollama: bad stream chunk: %w", err)
		}
		if ch.Error != "" {
			return Response{}, fmt.Errorf("ollama: %s", ch.Error)
		}
		if ch.Message.Content != "" {
			text.WriteString(ch.Message.Content)
			if onText != nil {
				onText(ch.Message.Content)
			}
		}
		thinking.WriteString(ch.Message.Thinking)
		for _, tc := range ch.Message.ToolCalls {
			args := tc.Function.Arguments
			if len(bytes.TrimSpace(args)) == 0 || string(args) == "null" {
				args = json.RawMessage("{}")
			}
			msg.ToolCalls = append(msg.ToolCalls, ToolCall{ID: newCallID(), Name: tc.Function.Name, Args: args})
		}
		if ch.Done {
			last, done = ch, true
			break
		}
	}
	if err := sc.Err(); err != nil {
		return Response{}, fmt.Errorf("ollama: %w", err)
	}
	if !done {
		return Response{}, errors.New("ollama: the response ended before the model finished; check the Ollama server log")
	}
	msg.Text = text.String()
	if t := thinking.String(); t != "" {
		msg.Native = ollamaNative{Thinking: t}
	}
	stop := StopEnd
	switch {
	case len(msg.ToolCalls) > 0:
		stop = StopToolUse
	case last.DoneReason == "length":
		stop = StopMaxTokens
	}
	return Response{Message: msg, StopReason: stop, Usage: Usage{InputTokens: last.PromptEvalCount, OutputTokens: last.EvalCount}}, nil
}

// OllamaModels lists an Ollama server's models with what each can do (used
// by setup to mark which can use tools).
func OllamaModels(ctx context.Context, base, key string) ([]OllamaModel, error) {
	base = OllamaBase(base)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	hr, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/tags", nil)
	if err != nil {
		return nil, err
	}
	if key != "" {
		hr.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(hr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var tags struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tags); err != nil {
		return nil, err
	}
	out := make([]OllamaModel, 0, len(tags.Models))
	for _, t := range tags.Models {
		m, err := showModel(ctx, http.DefaultClient, base, key, t.Name)
		if err != nil {
			m = OllamaModel{Name: t.Name, Tools: true} // unknown: don't hide it
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

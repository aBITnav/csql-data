package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/csql-data/internal/pii"
)

// Policy defines hard security boundaries enforced outside the LLM's parameter space to prevent
// Confused-Deputy attacks, indirect prompt-injection database swaps, and raw PII exfiltration.
type Policy struct {
	AllowedSources    []string `json:"allowedSources,omitempty"`    // URI prefixes/globs e.g. ["sqlite:///tmp/", "cloudsql://proj:us-central1:staging"]
	DeniedTables      []string `json:"deniedTables,omitempty"`      // blocked sensitive tables e.g. ["payroll", "admin_secrets"]
	EnforcedTenantID  string   `json:"enforcedTenantId,omitempty"`  // bound RLS tenant outside LLM reach
	DLPScrubResponses bool     `json:"dlpScrubResponses"`           // automatically scrub PII + nested JSONB PII in every tool output
	DLPSalt           string   `json:"dlpSalt,omitempty"`
	AllowWrites       bool     `json:"allowWrites"`
	AgentID           string   `json:"agentId,omitempty"`
	UserIdentity      string   `json:"userIdentity,omitempty"`
}

// DefaultPolicy enables inline DLP scrubbing and read-safe defaults.
func DefaultPolicy() Policy {
	return Policy{
		DLPScrubResponses: true,
		DLPSalt:           "csql-mcp-dlp-v3",
		AllowWrites:       false,
		AgentID:           "csql-data-mcp-agent",
	}
}

// LoadPolicy loads a JSON Policy file from disk.
func LoadPolicy(path string) (Policy, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Policy{}, err
	}
	p := DefaultPolicy()
	if err := json.Unmarshal(raw, &p); err != nil {
		return Policy{}, fmt.Errorf("parsing MCP policy %s: %w", path, err)
	}
	return p, nil
}

// CheckSourceAllowed enforces the AllowedSources whitelist (mitigating Confused-Deputy DB swaps).
func (p Policy) CheckSourceAllowed(uri string) error {
	if len(p.AllowedSources) == 0 || strings.TrimSpace(uri) == "" {
		return nil
	}
	for _, allowed := range p.AllowedSources {
		if allowed == "*" || strings.HasPrefix(uri, allowed) {
			return nil
		}
		if ok, _ := filepath.Match(allowed, uri); ok {
			return nil
		}
	}
	return fmt.Errorf("policy blocked (confused-deputy guard): target %q is outside allowedSources whitelist", uri)
}

// CheckTablesAllowed blocks access if any requested table or query mentions a denied table.
func (p Policy) CheckTablesAllowed(text string) error {
	if len(p.DeniedTables) == 0 || text == "" {
		return nil
	}
	low := strings.ToLower(text)
	for _, dt := range p.DeniedTables {
		d := strings.ToLower(strings.TrimSpace(dt))
		if d != "" && strings.Contains(low, d) {
			return fmt.Errorf("policy blocked (table firewall): access to restricted table %q is denied", dt)
		}
	}
	return nil
}

// ScrubPayload recursively inspects any JSON-serializable MCP response object and masks PII
// (emails, SSNs, Luhn credit cards, JWTs, API keys, and nested JSONB PII) before tokens reach the LLM.
func ScrubPayload(v any, salt string) (any, int64) {
	if salt == "" {
		salt = "csql-mcp-dlp-v3"
	}
	// Round-trip through JSON generic types so Go structs are scrubbed uniformly
	raw, err := json.Marshal(v)
	if err != nil {
		return v, 0
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return v, 0
	}
	var count int64
	cleaned := walkScrub("", generic, salt, &count)
	return cleaned, count
}

func walkScrub(key string, node any, salt string, count *int64) any {
	switch x := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, child := range x {
			out[k] = walkScrub(k, child, salt, count)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, child := range x {
			out[i] = walkScrub(key, child, salt, count)
		}
		return out
	case string:
		// First check if the string itself is a nested JSON payload
		if maskedJSON, n, changed := pii.MaskJSONString(x, salt); changed {
			*count += n
			return maskedJSON
		}
		// Skip safe structural metadata keys that shouldn't be mistaken for PII
		lowKey := strings.ToLower(key)
		if lowKey == "sql" || lowKey == "predatasql" || lowKey == "postdatasql" || lowKey == "policyyaml" || lowKey == "fixitsql" || lowKey == "zerodowntimeddl" {
			return x
		}
		if cat, ok := pii.ClassifyValue(key, x); ok {
			*count++
			return pii.MaskDeterministic(cat, key, x, salt)
		}
		return x
	default:
		return node
	}
}

// AuditEvent is emitted in Google Cloud Logging structured JSON format for every MCP tool invocation.
type AuditEvent struct {
	Severity       string    `json:"severity"` // INFO, WARNING, ERROR
	Timestamp      time.Time `json:"timestamp"`
	AgentID        string    `json:"agentId"`
	UserIdentity   string    `json:"userIdentity,omitempty"`
	EnforcedTenant string    `json:"enforcedTenant,omitempty"`
	Tool           string    `json:"tool"`
	Decision       string    `json:"decision"` // ALLOW, BLOCKED, ERROR
	Reason         string    `json:"reason,omitempty"`
	RedactedFields int64     `json:"redactedFields"`
	LatencyMs      int64     `json:"latencyMs"`
}

type auditLogger struct {
	mu sync.Mutex
	w  io.Writer
}

func (a *auditLogger) Log(ev AuditEvent) {
	if a == nil || a.w == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = a.w.Write(append(b, '\n'))
}

package mcp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestMCPConfusedDeputyFirewallInlineDLPProgressiveContextAndAuditLog(t *testing.T) {
	dir := t.TempDir()
	allowedDB := filepath.Join(dir, "allowed_staging.db")
	snapDir := filepath.Join(dir, "snaps")

	db, err := sql.Open("sqlite", allowedDB)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, meta_json TEXT);`,
		`CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id), total REAL);`,
		`CREATE TABLE payroll (id INTEGER PRIMARY KEY, salary REAL);`,
		`CREATE TABLE inventory (id INTEGER PRIMARY KEY, sku TEXT);`,
		`INSERT INTO customers VALUES (1, 'ceo@secret.com', '123-45-6789', '{"billing":{"card":"4532-0151-1283-0366"}}');`,
		`INSERT INTO orders VALUES (10, 1, 500.0);`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	// Build strict policy: ONLY allow allowedDB, deny `payroll`, enforce inline DLP scrubbing, log audit events
	pol := Policy{
		AllowedSources:    []string{"sqlite://" + allowedDB},
		DeniedTables:      []string{"payroll"},
		EnforcedTenantID:  "tenant-acme",
		DLPScrubResponses: true,
		DLPSalt:           "test-dlp",
		AllowWrites:       true,
		AgentID:           "antigravity-sre-agent",
		UserIdentity:      "abhinav@google.com",
	}

	// 1. Snapshot allowed DB, then insert a sensitive row so sandbox_diff returns it -> verify inline DLP scrubs it!
	reqs := []string{
		// Attack A: Confused-deputy target swap to unapproved payroll DB -> MUST BE BLOCKED
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pii_scan","arguments":{"source":"sqlite:///etc/executive_payroll.db"}}}`,
		// Attack B: Denied table mentioned in schema query -> MUST BE BLOCKED
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_schema_context","arguments":{"source":"sqlite://` + allowedDB + `","query":"show payroll salaries"}}}`,
		// Valid Progressive Schema Context -> includes orders + 1-hop FK neighbor customers, excludes payroll!
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_schema_context","arguments":{"source":"sqlite://` + allowedDB + `","query":"orders checkout","token_budget":200}}}`,
		// Valid sandbox_snapshot
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_snapshot","arguments":{"source":"sqlite://` + allowedDB + `","name":"base","store_dir":"` + snapDir + `"}}}`,
	}

	var out, auditBuf bytes.Buffer
	srv := &Server{Policy: pol, AuditOut: &auditBuf, In: strings.NewReader(strings.Join(reqs, "\n") + "\n"), Out: &out}
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 responses, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "confused-deputy guard") {
		t.Fatalf("expected confused-deputy block on unauthorized DB swap, got: %s", lines[0])
	}
	if !strings.Contains(lines[1], "table firewall") {
		t.Fatalf("expected table firewall block on payroll query, got: %s", lines[1])
	}
	if !strings.Contains(lines[2], "orders") || !strings.Contains(lines[2], "customers") || strings.Contains(lines[2], "payroll") {
		t.Fatalf("expected progressive schema context with orders+customers and no payroll, got: %s", lines[2])
	}

	// Now insert a row with raw PII into allowedDB and call sandbox_diff -> inline DLP MUST scrub email, SSN & card!
	db2, err := sql.Open("sqlite", allowedDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db2.Exec(`INSERT INTO customers VALUES (2, 'leak@victim.io', '987-65-4321', '{"billing":{"card":"4532-0151-1283-0366"}}')`); err != nil {
		t.Fatal(err)
	}
	_ = db2.Close()

	var diffOut bytes.Buffer
	diffReq := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_diff","arguments":{"source":"sqlite://` + allowedDB + `","name":"base","store_dir":"` + snapDir + `"}}}` + "\n"
	srv2 := &Server{Policy: pol, AuditOut: &auditBuf, In: strings.NewReader(diffReq), Out: &diffOut}
	if err := srv2.Serve(context.Background()); err != nil {
		t.Fatalf("sandbox_diff Serve failed: %v", err)
	}
	diffStr := diffOut.String()
	if strings.Contains(diffStr, "leak@victim.io") || strings.Contains(diffStr, "987-65-4321") || strings.Contains(diffStr, "4532-0151-1283-0366") {
		t.Fatalf("INLINE DLP FAILURE: raw PII leaked into MCP response:\n%s", diffStr)
	}
	if !strings.Contains(diffStr, "@redacted.example.com") {
		t.Fatalf("expected scrubbed email placeholder in MCP sandbox_diff response:\n%s", diffStr)
	}

	// Verify Cloud Logging Audit Trail captured ALLOW, BLOCKED, and redactedFields > 0
	auditLines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	if len(auditLines) != 5 {
		t.Fatalf("expected 5 structured audit events, got %d", len(auditLines))
	}
	var lastAudit AuditEvent
	if err := json.Unmarshal([]byte(auditLines[4]), &lastAudit); err != nil {
		t.Fatal(err)
	}
	if lastAudit.Decision != "ALLOW" || lastAudit.RedactedFields < 3 || lastAudit.EnforcedTenant != "tenant-acme" {
		t.Fatalf("expected audit event with redactedFields>=3 & tenant-acme, got %+v", lastAudit)
	}
}

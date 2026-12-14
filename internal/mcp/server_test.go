package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPServerInitializeListCallAndWriteGuardrail(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"impact_simulate","arguments":{"rows":5000000,"avg_row_bytes":256,"indexes":2,"mode":"copy_logged"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"convert_ddl","arguments":{"source_engine":"oracle","target_dialect":"alloydb","ddl":"CREATE TABLE HR.EMP (ID NUMBER(10,0) PRIMARY KEY, NAME VARCHAR2(80 CHAR));"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"verify_deep","arguments":{"source":"sqlite://:memory:","target":"sqlite://:memory:","repair":true}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	srv := &Server{AllowWrites: false, In: strings.NewReader(input), Out: &out}
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("MCP Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}

	// Verify initialize
	if !strings.Contains(lines[0], "csql-data-mcp") {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}
	// Verify 8 tools listed
	var listResp struct {
		Result struct {
			Tools []toolSpec `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil || len(listResp.Result.Tools) != 23 {
		t.Fatalf("expected 23 MCP tools, got %d (%v)", len(listResp.Result.Tools), err)
	}
	// Verify impact_simulate returned WAL & PITR data
	if !strings.Contains(lines[2], "walGeneratedGb") || !strings.Contains(lines[2], "pitrArchiveGb") {
		t.Fatalf("unexpected impact_simulate response: %s", lines[2])
	}
	// Verify Oracle -> AlloyDB convert_ddl worked via MCP
	if !strings.Contains(lines[3], "google_columnar_engine.add") || !strings.Contains(lines[3], "VARCHAR(80)") {
		t.Fatalf("unexpected convert_ddl response: %s", lines[3])
	}
	// Verify write guardrail blocked repair=true when AllowWrites=false
	if !strings.Contains(lines[4], "guardrail blocked") {
		t.Fatalf("expected write guardrail block on verify_deep repair=true, got: %s", lines[4])
	}
}

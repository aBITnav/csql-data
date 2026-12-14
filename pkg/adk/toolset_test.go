package adk

import (
	"testing"

	"github.com/aBITnav/csql-data/pkg/csqldata"
	"google.golang.org/adk/tool"
)

func TestADKGoToolsetReadOnlyVsWriteRBACAndSchemaGeneration(t *testing.T) {
	// 1. Read-safe default policy: exposes ONLY the 14 read-safe tools (hides mutating tools!)
	roClient := csqldata.New(csqldata.Config{
		Policy: csqldata.Policy{
			DLPScrubResponses: true,
			AllowWrites:       false,
		},
	})
	roTS, err := NewToolset(Config{Client: roClient, RequireConfirmationForWrites: true})
	if err != nil {
		t.Fatalf("NewToolset(ro) failed: %v", err)
	}
	if roTS.Name() != "csql_data_toolset" {
		t.Fatalf("unexpected toolset name: %s", roTS.Name())
	}

	roTools, err := roTS.Tools(nil)
	if err != nil {
		t.Fatalf("roTS.Tools failed: %v", err)
	}
	if len(roTools) != 15 {
		t.Fatalf("expected 15 read-safe ADK tools when AllowWrites=false, got %d", len(roTools))
	}

	// Verify every tool has a non-empty Name and Description
	seen := map[string]bool{}
	for _, tl := range roTools {
		if tl.Name() == "" || tl.Description() == "" {
			t.Fatalf("ADK tool missing name/description: %+v", tl)
		}
		seen[tl.Name()] = true
	}
	for _, mustHave := range []string{"preflight_audit", "convert_ddl", "pii_scan", "get_schema_context", "sandbox_snapshot", "sandbox_diff", "impact_simulate", "cloud_doctor", "redis_audit", "nosql_convert", "generate_dossier"} {
		if !seen[mustHave] {
			t.Errorf("missing expected ADK read-safe tool %q", mustHave)
		}
	}
	if seen["sandbox_restore"] || seen["eval_migration"] {
		t.Fatalf("write tools should NOT be exposed when AllowWrites=false")
	}

	// 2. Write-enabled policy: exposes all 22 ADK tools (15 read + 7 HITL-confirmed write tools)
	rwClient := csqldata.New(csqldata.Config{
		Policy: csqldata.Policy{
			DLPScrubResponses: true,
			AllowWrites:       true,
		},
	})
	rwTS, err := NewToolset(Config{Name: "custom_dba_tools", Client: rwClient, RequireConfirmationForWrites: true})
	if err != nil {
		t.Fatalf("NewToolset(rw) failed: %v", err)
	}
	rwTools, err := rwTS.Tools(nil)
	if err != nil {
		t.Fatalf("rwTS.Tools failed: %v", err)
	}
	if len(rwTools) != 22 {
		t.Fatalf("expected 22 ADK tools when AllowWrites=true, got %d", len(rwTools))
	}

	// Verify tool.FilterToolset compatibility from official google.golang.org/adk/tool
	filtered := tool.FilterToolset(rwTS, tool.StringPredicate([]string{"preflight_audit", "impact_simulate"}))
	fTools, err := filtered.Tools(nil)
	if err != nil || len(fTools) != 2 {
		t.Fatalf("ADK FilterToolset expected 2 tools, got %d (%v)", len(fTools), err)
	}
}

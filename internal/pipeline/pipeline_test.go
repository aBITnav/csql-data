package pipeline

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
)

func TestBuildPlanTopologicalOrderAndCycleDetection(t *testing.T) {
	yamlSpec := `
name: out-of-order-dag
steps:
  - id: verify_dr
    action: dr_drill
    needs: [extract_subset]
  - id: snap
    action: sandbox_snapshot
  - id: extract_subset
    action: subset
    needs: [snap]
`
	spec, err := ParseSpec([]byte(yamlSpec))
	if err != nil {
		t.Fatalf("ParseSpec failed: %v", err)
	}
	plan, ordered, err := BuildPlan(spec)
	if err != nil {
		t.Fatalf("BuildPlan failed: %v", err)
	}
	if !plan.Valid || len(ordered) != 3 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if ordered[0].ID != "snap" || ordered[1].ID != "extract_subset" || ordered[2].ID != "verify_dr" {
		t.Fatalf("wrong topological order: %v -> %v -> %v", ordered[0].ID, ordered[1].ID, ordered[2].ID)
	}

	// Cycle detection must error cleanly
	cyclic := `
name: cyclic
steps:
  - id: a
    action: impact_sim
    needs: [b]
  - id: b
    action: impact_sim
    needs: [a]
`
	cspec, err := ParseSpec([]byte(cyclic))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildPlan(cspec); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got %v", err)
	}
}

func TestPipelineRunResumeAndAutoRollback(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbFile := filepath.Join(tmp, "app.db")
	dbURI := "sqlite://" + dbFile

	h, err := conn.Open(ctx, dbURI, "", 2)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	_, err = h.DB.Exec(`
		CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL, balance INTEGER NOT NULL);
		INSERT INTO customers VALUES (1, 'alice@acme.io', 500), (2, 'bob@acme.io', 750);
	`)
	_ = h.Close()
	if err != nil {
		t.Fatalf("seed db: %v", err)
	}

	snapDir := filepath.Join(tmp, "snaps")
	bundleDir := filepath.Join(tmp, "bundle")
	copyDir := filepath.Join(tmp, "bundle-copy")
	ckptFile := filepath.Join(tmp, "pipeline.ckpt.json")

	// 1. Happy-path multi-step pipeline (snapshot -> preflight -> pii_scan -> subset -> dr_drill -> cp)
	specYAML := fmt.Sprintf(`
name: enterprise-e2e-migration
vars:
  db: %q
  snaps: %q
  bundle: %q
  copy: %q
steps:
  - id: snap
    action: sandbox_snapshot
    params:
      source: "${db}"
      store_dir: "${snaps}"
      name: pre_flight
  - id: preflight
    action: preflight
    needs: [snap]
    params:
      source: "${db}"
  - id: pii
    action: pii_scan
    needs: [snap]
    params:
      source: "${db}"
  - id: subset
    action: subset
    needs: [preflight, pii]
    params:
      source: "${db}"
      out: "${bundle}"
      percent: 100
      mask_pii: true
  - id: dr
    action: dr_drill
    needs: [subset]
    params:
      archive: "${bundle}"
  - id: archive_cp
    action: cp
    needs: [dr]
    params:
      from: "${bundle}"
      to: "${copy}"
`, dbURI, snapDir, bundleDir, copyDir)

	spec, err := ParseSpec([]byte(specYAML))
	if err != nil {
		t.Fatalf("ParseSpec: %v", err)
	}

	rep, err := Run(ctx, spec, RunOptions{CheckpointFile: ckptFile})
	if err != nil {
		t.Fatalf("pipeline.Run failed: %v", err)
	}
	if rep.Status != "PASS" || rep.StepsPassed != 6 || rep.StepsFailed != 0 {
		t.Fatalf("unexpected pipeline report: %+v", rep)
	}
	if !strings.Contains(rep.MarkdownSummary, "enterprise-e2e-migration") {
		t.Fatalf("expected markdown summary, got %s", rep.MarkdownSummary)
	}

	// 2. Resume run must skip all 6 already-completed steps via checkpoint
	resumed, err := Run(ctx, spec, RunOptions{CheckpointFile: ckptFile, Resume: true})
	if err != nil {
		t.Fatalf("resume Run failed: %v", err)
	}
	if resumed.Status != "PASS" || resumed.StepsResumed != 6 || resumed.StepsPassed != 0 {
		t.Fatalf("expected 6 resumed steps, got %+v", resumed)
	}

	// 3. Failure + automatic rollback restores mutated database state cleanly!
	rollbackYAML := fmt.Sprintf(`
name: failing-pipeline-with-rollback
rollback_source: %q
rollback_store_dir: %q
rollback_snapshot: pre_mut
steps:
  - id: snap
    action: sandbox_snapshot
    params:
      source: %q
      store_dir: %q
      name: pre_mut
  - id: mutate
    action: sql_exec
    needs: [snap]
    params:
      source: %q
      sql: "UPDATE customers SET balance = 999999 WHERE id = 1;"
  - id: explode
    action: sql_exec
    needs: [mutate]
    params:
      source: %q
      sql: "SELECT * FROM nonexistent_table_boom;"
`, dbURI, snapDir, dbURI, snapDir, dbURI, dbURI)

	rbSpec, err := ParseSpec([]byte(rollbackYAML))
	if err != nil {
		t.Fatal(err)
	}
	rbRep, err := Run(ctx, rbSpec, RunOptions{})
	if err != nil {
		t.Fatalf("rollback pipeline unexpected error: %v", err)
	}
	if rbRep.Status != "FAILED" || !rbRep.RollbackTriggered || !rbRep.RollbackSucceeded {
		t.Fatalf("expected automatic rollback to trigger and succeed, got %+v", rbRep)
	}

	// Verify row balance in SQLite was restored back to 500 (not 999999)!
	h2, err := conn.Open(ctx, dbURI, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	var bal int
	if err := h2.DB.QueryRow(`SELECT balance FROM customers WHERE id = 1`).Scan(&bal); err != nil {
		t.Fatal(err)
	}
	if bal != 500 {
		t.Fatalf("expected automatic rollback to restore balance=500, got %d", bal)
	}
}

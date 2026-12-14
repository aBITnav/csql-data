package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
)

func execCLI(t *testing.T, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := NewRootCmd(strings.NewReader(""), &stdout, &stderr)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("csql-data %v failed: %v\nstdout: %s\nstderr: %s", args, err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

func TestV5CLICommandsEndToEnd(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Seed two SQLite databases
	srcDB := filepath.Join(tmp, "src.db")
	tgtDB := filepath.Join(tmp, "tgt.db")
	for _, p := range []string{srcDB, tgtDB} {
		h, err := conn.Open(ctx, "sqlite://"+p, "", 2)
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.DB.Exec(`
			CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
			INSERT INTO users VALUES (1, 'alice@acme.io'), (2, 'bob@acme.io');
		`)
		_ = h.Close()
		if err != nil {
			t.Fatal(err)
		}
	}

	// 1. version command reports 5.0.0
	verOut := execCLI(t, "version")
	if !strings.Contains(verOut, "5.0.0") {
		t.Fatalf("expected version 5.0.0, got %s", verOut)
	}

	// 2. report command generates HTML + JSON Executive Dossier
	reportDir := filepath.Join(tmp, "dossier")
	repOut := execCLI(t, "--json", "report", "--source", "sqlite://"+srcDB, "--out-dir", reportDir, "--title", "V5 CLI Dossier")
	if !strings.Contains(repOut, "V5 CLI Dossier") {
		t.Fatalf("unexpected report output: %s", repOut)
	}
	if _, err := os.Stat(filepath.Join(reportDir, "migration-dossier.html")); err != nil {
		t.Fatalf("missing migration-dossier.html: %v", err)
	}

	// 3. ai-fix repairs a broken lock-hazardous migration and writes verified fixed SQL
	upPath := filepath.Join(tmp, "up.sql")
	downPath := filepath.Join(tmp, "down.sql")
	fixedUp := filepath.Join(tmp, "up.fixed.sql")
	fixedDown := filepath.Join(tmp, "down.fixed.sql")
	_ = os.WriteFile(upPath, []byte("ALTER TABLE users ADD COLUMN role TEXT NOT NULL;\nCREATE TABLE logs (id INTEGER PRIMARY KEY);\n"), 0o644)
	_ = os.WriteFile(downPath, []byte("ALTER TABLE users DROP COLUMN role;\n"), 0o644)

	aiOut := execCLI(t, "--json", "ai-fix", "--source", "sqlite://"+srcDB, "--up", upPath, "--down", downPath, "--write-up", fixedUp, "--write-down", fixedDown)
	var aiMap map[string]any
	if err := json.Unmarshal([]byte(aiOut), &aiMap); err != nil || aiMap["verified"] != true {
		t.Fatalf("expected verified ai-fix JSON, got: %s", aiOut)
	}
	if _, err := os.Stat(fixedUp); err != nil {
		t.Fatalf("expected fixed up.sql written: %v", err)
	}

	// 4. cp copies & masks PII + converts JSONL -> Parquet
	srcObjDir := filepath.Join(tmp, "objs-src")
	dstObjDir := filepath.Join(tmp, "objs-dst")
	_ = os.MkdirAll(srcObjDir, 0o755)
	_ = os.WriteFile(filepath.Join(srcObjDir, "events.jsonl"), []byte("{\"id\":1,\"email\":\"secret@corp.io\"}\n"), 0o644)
	cpOut := execCLI(t, "--json", "cp", "--from", srcObjDir, "--to", dstObjDir, "--mask-pii", "--to-parquet")
	if !strings.Contains(cpOut, `"parquetConverted": 1`) {
		t.Fatalf("unexpected cp output: %s", cpOut)
	}

	// 5. drift-watch runs 1 cycle comparing srcDB and tgtDB
	dwOut := execCLI(t, "--json", "drift-watch", "--source", "sqlite://"+srcDB, "--target", "sqlite://"+tgtDB, "--max-cycles", "1", "--poll", "10ms")
	if !strings.Contains(dwOut, `"lastAllMatched": true`) {
		t.Fatalf("unexpected drift-watch output: %s", dwOut)
	}

	// 6. pipeline validate + plan + run
	pipePath := filepath.Join(tmp, "pipeline.yaml")
	pipeYAML := fmt.Sprintf(`name: cli-v5-smoke
steps:
  - id: preflight
    action: preflight
    params:
      source: %q
  - id: impact
    action: impact_sim
    needs: [preflight]
    params:
      rows: 1000000
`, "sqlite://"+srcDB)
	_ = os.WriteFile(pipePath, []byte(pipeYAML), 0o644)

	execCLI(t, "pipeline", "validate", "-f", pipePath)
	planOut := execCLI(t, "pipeline", "plan", "-f", pipePath)
	if !strings.Contains(planOut, "preflight") || !strings.Contains(planOut, "impact") {
		t.Fatalf("unexpected pipeline plan output: %s", planOut)
	}
	ckptPath := filepath.Join(tmp, "p.ckpt.json")
	runOut := execCLI(t, "--json", "pipeline", "run", "-f", pipePath, "--checkpoint", ckptPath)
	if !strings.Contains(runOut, `"status": "PASS"`) {
		t.Fatalf("unexpected pipeline run output: %s", runOut)
	}
}

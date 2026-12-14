package appscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanDirDetectsMySQLMSSQLOracleIdiomsAndEmitsPatch(t *testing.T) {
	dir := t.TempDir()

	goFile := `package repo
const q1 = "SELECT IFNULL(name, 'anon'), GROUP_CONCAT(tag) FROM users LIMIT 20, 10"
const q2 = "INSERT INTO orders (id) VALUES (1) ON DUPLICATE KEY UPDATE id=1"
`
	pyFile := `
SQL = "SELECT TOP 50 * FROM dbo.orders WITH (NOLOCK) WHERE ISNULL(status, '') = 'open' AND created_at < GETDATE()"
ORA = "SELECT NVL(code, 'X'), SYSDATE FROM DUAL WHERE ROWNUM <= 5"
`
	if err := os.WriteFile(filepath.Join(dir, "repo.go"), []byte(goFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "queries.py"), []byte(pyFile), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanDir(dir, true)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if rep.FilesScanned != 2 {
		t.Fatalf("expected 2 files scanned, got %d", rep.FilesScanned)
	}
	if rep.FindingsCount < 9 {
		t.Fatalf("expected >=9 dialect findings, got %d: %+v", rep.FindingsCount, rep.Findings)
	}
	if !strings.Contains(rep.SuggestedPatch, "LIMIT 10 OFFSET 20") {
		t.Fatalf("expected LIMIT offset,count rewrite in patch:\n%s", rep.SuggestedPatch)
	}
	if !strings.Contains(rep.SuggestedPatch, "COALESCE(") {
		t.Fatalf("expected COALESCE rewrite in patch:\n%s", rep.SuggestedPatch)
	}
	if !strings.Contains(rep.SuggestedPatch, "CURRENT_TIMESTAMP") {
		t.Fatalf("expected CURRENT_TIMESTAMP rewrite in patch:\n%s", rep.SuggestedPatch)
	}
}

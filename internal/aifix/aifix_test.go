package aifix

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/evalmig"
)

func openTestSQLite(t *testing.T) *conn.Handle {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "aifix.db")
	h, err := conn.Open(context.Background(), "sqlite://"+dbPath, "", 2)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	_, err = h.DB.Exec(`
		CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
		INSERT INTO users (id, email) VALUES (1, 'alice@example.com'), (2, 'bob@example.com');
	`)
	if err != nil {
		t.Fatalf("seed sqlite: %v", err)
	}
	return h
}

func TestHeuristicFixerHealsLockHazardAndReversibility(t *testing.T) {
	ctx := context.Background()
	h := openTestSQLite(t)

	// Intentionally broken migration:
	//  1. ADD COLUMN role TEXT NOT NULL; -> BLOCKER lock hazard (ADD_NOT_NULL_WITHOUT_DEFAULT) AND fails SQLite on non-empty table
	//  2. CREATE TABLE audit_log (...) -> missing DROP TABLE audit_log in down.sql (breaks reversibility!)
	badUp := `
ALTER TABLE users ADD COLUMN role TEXT NOT NULL;
CREATE TABLE audit_log (id INTEGER PRIMARY KEY, created_at TEXT DEFAULT GETDATE());
`
	badDown := `
ALTER TABLE users DROP COLUMN role;
`

	rep, err := Run(ctx, Options{
		DB:          h.DB,
		Engine:      h.Target.Engine,
		Database:    h.Target.Database,
		UpSQL:       badUp,
		DownSQL:     badDown,
		FailOnLocks: true,
		MaxAttempts: 3,
		Assertions: []evalmig.Assertion{
			{Name: "users_preserved", Query: "SELECT COUNT(*) FROM users", Expected: "2"},
		},
		Fixer: HeuristicFixer{},
	})
	if err != nil {
		t.Fatalf("aifix.Run error: %v", err)
	}
	if rep.InitialPassed {
		t.Fatalf("expected initial evaluation to fail")
	}
	if !rep.Verified {
		t.Fatalf("expected HeuristicFixer to produce a verified migration, got history=%+v finalEval=%+v", rep.History, rep.FinalEval)
	}
	if !strings.Contains(strings.ToUpper(rep.FinalUpSQL), "DEFAULT ''") {
		t.Fatalf("expected DEFAULT '' added to up.sql, got:\n%s", rep.FinalUpSQL)
	}
	if !strings.Contains(strings.ToUpper(rep.FinalDownSQL), "DROP TABLE IF EXISTS AUDIT_LOG") {
		t.Fatalf("expected DROP TABLE IF EXISTS audit_log in down.sql, got:\n%s", rep.FinalDownSQL)
	}
	if !rep.FinalEval.Reversible {
		t.Fatalf("expected final migration to be byte-for-byte reversible")
	}
}

func TestGeminiFixerRetryOn429AndSandboxVerify(t *testing.T) {
	ctx := context.Background()
	h := openTestSQLite(t)

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		fixJSON, _ := json.Marshal(map[string]any{
			"upSql":       "CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL);",
			"downSql":     "DROP TABLE IF EXISTS sessions;",
			"explanation": "Fixed syntax typo CREAT -> CREATE and added IF EXISTS rollback",
			"changes":     []string{"Fixed CREATE TABLE syntax", "Added DROP TABLE IF EXISTS sessions"},
		})
		resp := map[string]any{
			"candidates": []map[string]any{
				{
					"content": map[string]any{
						"parts": []map[string]any{
							{"text": "```json\n" + string(fixJSON) + "\n```"},
						},
					},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	rep, err := Run(ctx, Options{
		DB:          h.DB,
		Engine:      h.Target.Engine,
		Database:    h.Target.Database,
		UpSQL:       "CREAT TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL);",
		DownSQL:     "DROP TABLE sessions;",
		FailOnLocks: true,
		MaxAttempts: 2,
		Fixer: &GeminiFixer{
			APIKey:   "fake-test-key",
			Model:    "gemini-2.5-flash",
			Endpoint: srv.URL,
		},
	})
	if err != nil {
		t.Fatalf("GeminiFixer Run failed: %v", err)
	}
	if !rep.Verified || rep.AttemptsUsed != 1 {
		t.Fatalf("expected Verified=true in 1 attempt, got %+v", rep)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 HTTP calls (1x 429 retry + 1x 200), got %d", calls.Load())
	}
}

package evalmig

import (
	"context"
	"database/sql"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	_ "modernc.org/sqlite"
)

func TestEvalMigrationPassesReversibleUpDownWithAssertions(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL); INSERT INTO users VALUES (1,'a@b.com'),(2,'c@d.com');`); err != nil {
		t.Fatal(err)
	}

	upSQL := `
CREATE TABLE user_flags (user_id INTEGER PRIMARY KEY, beta INTEGER NOT NULL DEFAULT 1);
INSERT INTO user_flags (user_id, beta) SELECT id, 1 FROM users;
`
	downSQL := `DROP TABLE IF EXISTS user_flags;`

	rep, err := Run(ctx, Options{
		DB:       db,
		Engine:   conn.EngineSQLite,
		Database: "app",
		UpSQL:    upSQL,
		DownSQL:  downSQL,
		Assertions: []Assertion{
			{Name: "flags_backfilled", Query: "SELECT COUNT(*) FROM user_flags WHERE beta = 1", Expected: "2"},
		},
		FailOnLocks: true,
	})
	if err != nil {
		t.Fatalf("evalmig.Run failed: %v", err)
	}
	if !rep.Passed || !rep.UpExecuted || !rep.DownExecuted || !rep.Reversible {
		t.Fatalf("expected passing reversible migration, got %+v", rep)
	}
	if rep.BaselineHash != rep.PostDownHash {
		t.Fatalf("expected post-down hash == baseline hash, got %s vs %s", rep.PostDownHash, rep.BaselineHash)
	}
}

func TestEvalMigrationCatchesLockHazardsAndBrokenRollback(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT); INSERT INTO orders VALUES (1,'open');`); err != nil {
		t.Fatal(err)
	}

	// Hazardous non-concurrent index + broken down.sql that forgets to drop the new table
	upSQL := `
CREATE TABLE audit_tmp (id INTEGER PRIMARY KEY, msg TEXT);
INSERT INTO audit_tmp VALUES (1, 'hello');
CREATE INDEX idx_orders_status ON orders (status);
`
	brokenDownSQL := `DROP INDEX IF EXISTS idx_orders_status;`

	rep, err := Run(ctx, Options{
		DB:          db,
		Engine:      conn.EngineSQLite,
		Database:    "app",
		UpSQL:       upSQL,
		DownSQL:     brokenDownSQL,
		FailOnLocks: true,
	})
	if err != nil {
		t.Fatalf("evalmig.Run error: %v", err)
	}
	if rep.Passed {
		t.Fatalf("expected eval to FAIL on lock hazard + broken down.sql")
	}
	if rep.Reversible {
		t.Fatalf("expected Reversible=false when audit_tmp is left behind")
	}
	if len(rep.LockHazards) == 0 || rep.LockHazards[0].RuleID != "INDEX_WITHOUT_CONCURRENTLY" {
		t.Fatalf("expected INDEX_WITHOUT_CONCURRENTLY hazard, got %+v", rep.LockHazards)
	}
	if rep.ResidualDiff == nil || len(rep.ResidualDiff.TablesAdded) != 1 || rep.ResidualDiff.TablesAdded[0] != "audit_tmp" {
		t.Fatalf("expected residual diff flagging leftover audit_tmp, got %+v", rep.ResidualDiff)
	}
}

func TestLintLockHazardsCoversAllPostgreSQLKillers(t *testing.T) {
	sql := `
ALTER TABLE orders ADD COLUMN tenant_id INT NOT NULL;
ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(18,4);
ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id);
CREATE INDEX idx_bad ON orders(created_at);
`
	hazards := LintLockHazards("up.sql", sql)
	found := map[string]bool{}
	for _, h := range hazards {
		found[h.RuleID] = true
	}
	for _, want := range []string{"ADD_NOT_NULL_WITHOUT_DEFAULT", "ALTER_COLUMN_TYPE_REWRITE", "ADD_FK_WITHOUT_NOT_VALID", "INDEX_WITHOUT_CONCURRENTLY", "MISSING_LOCK_TIMEOUT"} {
		if !found[want] {
			t.Errorf("missing expected lock hazard rule %s (got %+v)", want, hazards)
		}
	}
}

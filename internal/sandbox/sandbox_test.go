package sandbox

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	_ "modernc.org/sqlite"
)

func TestSandboxSnapshotDiffAndTransactionalRestore(t *testing.T) {
	ctx := context.Background()
	storeDir := t.TempDir()

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	stmts := []string{
		`PRAGMA foreign_keys = ON;`,
		`CREATE TABLE accounts (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, balance INTEGER NOT NULL);`,
		`CREATE TABLE transfers (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id), amount INTEGER NOT NULL);`,
		`INSERT INTO accounts VALUES (1,'alice',1000),(2,'bob',500);`,
		`INSERT INTO transfers VALUES (10,1,200),(11,2,50);`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Take baseline snapshot
	meta, err := Snapshot(ctx, SnapshotOptions{
		DB:       db,
		Engine:   conn.EngineSQLite,
		Database: "bank",
		StoreDir: storeDir,
		Name:     "before_agent_edit",
	})
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}
	if meta.TotalTables != 2 || meta.TotalRows != 4 || meta.StateHash == "" {
		t.Fatalf("unexpected snapshot meta: %+v", meta)
	}

	// 2. Simulate agent mutations: UPDATE, INSERT, DELETE
	if _, err := db.Exec(`UPDATE accounts SET balance = 999999 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO accounts VALUES (3,'mallory',0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM transfers WHERE id = 11`); err != nil {
		t.Fatal(err)
	}

	// 3. Diff should report exact 1 insert, 1 update (with before/after), 1 delete
	diffRep, err := Diff(ctx, db, conn.EngineSQLite, "bank", storeDir, "before_agent_edit", 10)
	if err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	if diffRep.Identical {
		t.Fatalf("expected non-identical diff after mutations")
	}
	if len(diffRep.TableDiffs) != 2 {
		t.Fatalf("expected 2 changed tables, got %+v", diffRep.TableDiffs)
	}
	accDiff := diffRep.TableDiffs[0]
	if accDiff.Table != "accounts" || accDiff.InsertedCount != 1 || accDiff.UpdatedCount != 1 {
		t.Fatalf("unexpected accounts diff: %+v", accDiff)
	}
	trDiff := diffRep.TableDiffs[1]
	if trDiff.Table != "transfers" || trDiff.DeletedCount != 1 {
		t.Fatalf("unexpected transfers diff: %+v", trDiff)
	}

	// 4. One-call rollback restore
	restRep, err := Restore(ctx, db, conn.EngineSQLite, storeDir, "before_agent_edit", "")
	if err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if restRep.RestoredRows != 4 {
		t.Fatalf("expected 4 restored rows, got %d", restRep.RestoredRows)
	}

	// 5. Diff after restore must be 100% identical (zero drift!)
	afterDiff, err := Diff(ctx, db, conn.EngineSQLite, "bank", storeDir, "before_agent_edit", 10)
	if err != nil {
		t.Fatalf("post-restore Diff failed: %v", err)
	}
	if !afterDiff.Identical || afterDiff.CurrentHash != meta.StateHash {
		t.Fatalf("expected byte-for-byte identical state after restore, got %+v", afterDiff)
	}

	// 6. List snapshots
	snaps, err := List(storeDir)
	if err != nil || len(snaps) != 1 || snaps[0].Name != "before_agent_edit" {
		t.Fatalf("unexpected List output: %+v (%v)", snaps, err)
	}
}

func TestSandboxSQLiteAtomicFileSwapRestore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "app.db")
	storeDir := filepath.Join(dir, "snaps")

	db, err := sql.Open("sqlite", dbFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes VALUES (1, 'v1');`); err != nil {
		t.Fatal(err)
	}

	meta, err := Snapshot(ctx, SnapshotOptions{
		DB:         db,
		Engine:     conn.EngineSQLite,
		SQLiteFile: dbFile,
		StoreDir:   storeDir,
		Name:       "v1",
	})
	if err != nil || !meta.HasFileBackup {
		t.Fatalf("expected file-backed snapshot, got meta=%+v err=%v", meta, err)
	}

	// Destructively drop the table and close DB
	if _, err := db.Exec(`DROP TABLE notes;`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	// Restore via instant file swap
	rep, err := Restore(ctx, nil, conn.EngineSQLite, storeDir, "v1", dbFile)
	if err != nil || rep.Mode != "sqlite_file_swap" {
		t.Fatalf("expected sqlite_file_swap restore, got rep=%+v err=%v", rep, err)
	}

	// Re-open DB and confirm dropped table + row are completely back!
	db2, err := sql.Open("sqlite", dbFile)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	var body string
	if err := db2.QueryRow(`SELECT body FROM notes WHERE id = 1`).Scan(&body); err != nil || body != "v1" {
		t.Fatalf("expected restored row body='v1', got %q (%v)", body, err)
	}
}

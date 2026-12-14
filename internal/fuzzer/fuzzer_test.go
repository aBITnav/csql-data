package fuzzer

import (
	"context"
	"database/sql"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	_ "modernc.org/sqlite"
)

func TestFuzzerRespectsFKsExercisesAdversarialBoundariesAndReportsCheckRejections(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	stmts := []string{
		`PRAGMA foreign_keys = ON;`,
		`CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL, meta_json TEXT, created_at TEXT);`,
		`CREATE TABLE invoices (
			id INTEGER PRIMARY KEY,
			org_id INTEGER REFERENCES orgs(id),
			email TEXT UNIQUE,
			amount REAL CHECK (amount >= 0),
			notes TEXT
		);`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := Run(ctx, Options{
		DB:           db,
		Engine:       conn.EngineSQLite,
		Database:     "fuzzdb",
		RowsPerTable: 20,
		Seed:         77,
	})
	if err != nil {
		t.Fatalf("fuzzer.Run failed: %v", err)
	}
	if rep.TablesFuzzed != 2 {
		t.Fatalf("expected 2 tables fuzzed, got %d", rep.TablesFuzzed)
	}
	if rep.TableCounts["orgs"] != 20 {
		t.Fatalf("expected 20 orgs inserted, got %d", rep.TableCounts["orgs"])
	}
	// invoices has CHECK (amount >= 0), so negative boundary floats (-0.0001, -1.0) should be cleanly caught & reported!
	if rep.ConstraintRejected == 0 {
		t.Fatalf("expected negative boundary amounts to trigger CHECK constraint rejections, got 0")
	}
	if rep.TableCounts["invoices"] == 0 {
		t.Fatalf("expected valid boundary invoice rows to succeed alongside CHECK rejections")
	}
	if len(rep.CategoriesExercised) < 5 {
		t.Fatalf("expected >=5 adversarial categories exercised, got %v", rep.CategoriesExercised)
	}
}

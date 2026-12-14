package upscale

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	_ "modernc.org/sqlite"
)

func TestProfileAndUpscale10xZeroPIIAndFKIntact(t *testing.T) {
	ctx := context.Background()
	src, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	tgt, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer tgt.Close()

	ddl := []string{
		`PRAGMA foreign_keys = ON;`,
		`CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT, tier TEXT, score REAL);`,
		`CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id), amount REAL, notes TEXT);`,
	}
	for _, db := range []*sql.DB{src, tgt} {
		for _, s := range ddl {
			if _, err := db.Exec(s); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Seed 10 customers and 20 orders with NULL notes (50%) and skewed tier
	for i := 1; i <= 10; i++ {
		tier := "free"
		if i <= 2 {
			tier = "enterprise"
		}
		if _, err := src.Exec(`INSERT INTO customers VALUES (?, ?, ?, ?)`, i, "secret.user"+string(rune('a'+i))+"@corp.com", tier, float64(i*10)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 20; i++ {
		var notes any
		if i%2 == 0 {
			notes = "urgent shipment"
		}
		if _, err := src.Exec(`INSERT INTO orders VALUES (?, ?, ?, ?)`, i, (i%10)+1, float64(i)*12.5, notes); err != nil {
			t.Fatal(err)
		}
	}

	prof, err := ProfileDatabase(ctx, src, conn.EngineSQLite, "prod", 1000)
	if err != nil {
		t.Fatalf("ProfileDatabase failed: %v", err)
	}

	// Verify ZERO PII leaked into saved profile JSON
	profPath := filepath.Join(t.TempDir(), "stats.json")
	if err := SaveProfile(profPath, prof); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadProfile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(loaded)
	if strings.Contains(string(raw), "@corp.com") || strings.Contains(string(raw), "urgent shipment") {
		t.Fatalf("PII leaked into zero-PII profile JSON: %s", string(raw))
	}

	// Upscale 10x into FK-enforced target SQLite DB
	rep, err := Generate(ctx, GenerateOptions{
		TargetDB:    tgt,
		TargetEng:   conn.EngineSQLite,
		Profile:     loaded,
		ScaleFactor: 10.0,
		Seed:        99,
	})
	if err != nil {
		t.Fatalf("upscale.Generate failed: %v", err)
	}
	if rep.TableRowCounts["customers"] != 100 || rep.TableRowCounts["orders"] != 200 {
		t.Fatalf("expected 100 customers & 200 orders at 10x, got %+v", rep.TableRowCounts)
	}

	// Verify NULL ratio preserved approximately (~50% on orders.notes)
	var nullNotes int
	if err := tgt.QueryRow(`SELECT COUNT(*) FROM orders WHERE notes IS NULL`).Scan(&nullNotes); err != nil {
		t.Fatal(err)
	}
	if nullNotes < 60 || nullNotes > 140 {
		t.Fatalf("expected ~100 NULL notes (50%%), got %d", nullNotes)
	}
}

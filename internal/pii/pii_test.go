package pii

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	_ "modernc.org/sqlite"
)

func TestPIIScanDetectsFlatAndNestedJSONBPII(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, profile_json TEXT)`); err != nil {
		t.Fatal(err)
	}
	nested := `{"contact":{"email":"alice@corp.io","phone":"+1-415-555-1234"},"billing":{"card":"4532-0151-1283-0366"},"meta":{"tier":"pro"}}`
	if _, err := db.Exec(`INSERT INTO customers VALUES (1, 'alice@corp.io', '123-45-6789', ?)`, nested); err != nil {
		t.Fatal(err)
	}

	rep, err := Scan(context.Background(), ScanOptions{
		DB:         db,
		Engine:     conn.EngineSQLite,
		Database:   "test",
		SampleRows: 50,
	})
	if err != nil {
		t.Fatalf("pii.Scan failed: %v", err)
	}
	if rep.FindingsCount < 5 {
		t.Fatalf("expected >=5 findings (flat email, ssn + nested email, phone, card), got %d: %+v", rep.FindingsCount, rep.Findings)
	}
	if rep.JSONBFindings < 3 {
		t.Fatalf("expected >=3 JSONB findings, got %d", rep.JSONBFindings)
	}
	if !strings.Contains(rep.PolicyYAML, "PCI-DSS") || !strings.Contains(rep.PolicyYAML, "$.billing.card") {
		t.Fatalf("expected PCI-DSS and $.billing.card in PolicyYAML:\n%s", rep.PolicyYAML)
	}
}

func TestMaskJSONStringDeterministicAndPreservesNonPII(t *testing.T) {
	raw := `{"contact":{"email":"bob@acme.io"},"billing":{"card":"4532-0151-1283-0366"},"tier":"enterprise","count":42}`
	m1, n1, ok1 := MaskJSONString(raw, "salt-1")
	m2, n2, ok2 := MaskJSONString(raw, "salt-1")
	if !ok1 || !ok2 || n1 != 2 || n2 != 2 || m1 != m2 {
		t.Fatalf("expected deterministic 2-field JSON mask, got n1=%d m1=%s m2=%s", n1, m1, m2)
	}
	if strings.Contains(m1, "bob@acme.io") || strings.Contains(m1, "4532-0151") {
		t.Fatalf("PII leaked into masked JSON: %s", m1)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(m1), &parsed); err != nil {
		t.Fatalf("masked output is not valid JSON: %v", err)
	}
	if parsed["tier"] != "enterprise" {
		t.Fatalf("non-PII field should be preserved, got %v", parsed["tier"])
	}
}

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV4CLIMultiCloudDoctorAndNoSQLMongoDynamoDB(t *testing.T) {
	work := t.TempDir()

	// 1. NoSQL MongoDB Extended JSON -> live SQLite with --mask-pii + DDL file
	mongoFile := filepath.Join(work, "orders.json")
	mongoData := `{"_id":{"$oid":"aaa111"},"email":"ceo@secret.io","amount":{"$numberDecimal":"88.50"}}` + "\n"
	if err := os.WriteFile(mongoFile, []byte(mongoData), 0o644); err != nil {
		t.Fatal(err)
	}
	ddlOut := filepath.Join(work, "orders_pg.sql")
	targetDB := "sqlite://" + filepath.Join(work, "nosql.db")
	out, err := runCLI(t, "nosql", "--from", mongoFile, "--table", "orders", "--mode", "jsonb", "--mask-pii", "--target", targetDB, "--ddl-out", ddlOut, "--json")
	if err != nil || !strings.Contains(out, `"detectedFormat": "mongo"`) || !strings.Contains(out, `"rowsImported": 1`) {
		t.Fatalf("nosql mongo import failed: err=%v out=%s", err, out)
	}
	ddlBytes, err := os.ReadFile(ddlOut)
	if err != nil || !strings.Contains(string(ddlBytes), "USING GIN (doc jsonb_path_ops)") {
		t.Fatalf("expected GIN index DDL written: %v (%s)", err, string(ddlBytes))
	}

	// 2. Multi-cloud `cloud-doctor` alias auditing AWS RDS + Azure SQL Terraform
	tfDir := filepath.Join(work, "infra")
	_ = os.MkdirAll(tfDir, 0o755)
	_ = os.WriteFile(filepath.Join(tfDir, "aws.tf"), []byte(`resource "aws_db_instance" "x" { publicly_accessible = true }`), 0o644)
	out, err = runCLI(t, "cloud-doctor", "--dir", tfDir, "--json")
	if err != nil || !strings.Contains(out, "AWS_RDS_PUBLICLY_ACCESSIBLE") {
		t.Fatalf("cloud-doctor AWS audit failed: err=%v out=%s", err, out)
	}
}

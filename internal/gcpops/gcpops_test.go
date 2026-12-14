package gcpops

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGCPDoctorCatchesBrokenTerraformAndCloudRunTraps(t *testing.T) {
	dir := t.TempDir()

	badTF := `
resource "google_sql_database_instance" "prod" {
  name                = "prod-db"
  encryption_key_name = "projects/p/locations/us/keyRings/r/cryptoKeys/k"
  deletion_protection = false
  settings {
    ip_configuration {
      authorized_networks {
        value = "0.0.0.0/0"
      }
    }
  }
}
resource "google_sql_user" "admin" {
  name     = "admin"
  instance = google_sql_database_instance.prod.name
  password = "SuperSecretPlaintextPassword123!"
}
`
	badJob := `
apiVersion: run.googleapis.com/v1
kind: Job
spec:
  template:
    spec:
      containers:
        - image: gcr.io/p/csql-data:latest
          env:
            - name: DB_URL
              value: cloudsql://proj:us-central1:prod/app
            - name: GOOGLE_APPLICATION_CREDENTIALS
              value: /keys/sa.json
            - name: SECRET_KEY
              valueFrom:
                secretKeyRef:
                  name: my-sec
                  version: latest
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(badTF), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "terraform.tfstate"), []byte(`{"version":4}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "job.yaml"), []byte(badJob), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := RunDoctor(dir)
	if err != nil {
		t.Fatalf("RunDoctor failed: %v", err)
	}
	if rep.PostureScore > 20 {
		t.Fatalf("expected very low posture score for severely broken infra, got %d", rep.PostureScore)
	}

	gotRules := map[string]bool{}
	for _, f := range rep.Findings {
		gotRules[f.RuleID] = true
	}
	expected := []string{
		"TFSTATE_COMMITTED_SECRET_LEAK",
		"TERRAFORM_PLAINTEXT_SQL_PASSWORD",
		"CLOUDSQL_PUBLIC_0_0_0_0",
		"CLOUDSQL_IAM_AUTH_DISABLED",
		"CMEK_MISSING_KMS_IAM_BINDING",
		"CLOUDSQL_PITR_MISSING",
		"CLOUDSQL_DELETION_PROTECTION_OFF",
		"CLOUDSQL_TLS_NOT_ENFORCED",
		"SECRET_MANAGER_UNPINNED_LATEST",
		"CLOUDRUN_MISSING_VPC_OR_CLOUDSQL_ANNOTATION",
		"STATIC_SA_JSON_KEY_USED",
	}
	for _, rule := range expected {
		if !gotRules[rule] {
			t.Errorf("expected doctor to flag %s, findings=%+v", rule, rep.Findings)
		}
	}
}

func TestGCPScaffoldPassesGCPDoctorWithPerfect100Score(t *testing.T) {
	outDir := t.TempDir()
	res, err := GenerateScaffold(ScaffoldOptions{
		ProjectID:    "acme-prod",
		Region:       "us-central1",
		InstanceName: "orders-pg",
		DatabaseName: "orders",
		OutDir:       outDir,
	})
	if err != nil {
		t.Fatalf("GenerateScaffold failed: %v", err)
	}
	if len(res.Files) != 3 {
		t.Fatalf("expected 3 scaffold files, got %v", res.Files)
	}

	// Closed-loop verification: generated scaffold MUST pass gcp-doctor with 100/100 and 0 findings!
	rep, err := RunDoctor(outDir)
	if err != nil {
		t.Fatalf("RunDoctor on generated scaffold failed: %v", err)
	}
	if rep.PostureScore != 100 || len(rep.Findings) != 0 {
		t.Fatalf("expected generated scaffold to score 100/100 with 0 findings, got score=%d findings=%+v", rep.PostureScore, rep.Findings)
	}
}

func TestCloudDoctorAuditsAWSRDSAndAzureSQLTerraform(t *testing.T) {
	dir := t.TempDir()
	awsAzTF := `
resource "aws_db_instance" "legacy" {
  engine              = "postgres"
  publicly_accessible = true
  storage_encrypted   = false
}
resource "azurerm_mssql_server" "erp" {
  name = "erp-sql"
}
resource "azurerm_mssql_firewall_rule" "open" {
  start_ip_address = "0.0.0.0"
  end_ip_address   = "255.255.255.255"
}
`
	if err := os.WriteFile(filepath.Join(dir, "multicloud.tf"), []byte(awsAzTF), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := RunDoctor(dir)
	if err != nil {
		t.Fatalf("RunDoctor failed: %v", err)
	}
	got := map[string]bool{}
	for _, f := range rep.Findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{"AWS_RDS_PUBLICLY_ACCESSIBLE", "AWS_RDS_STORAGE_UNENCRYPTED", "AWS_RDS_IAM_AUTH_DISABLED", "AZURE_SQL_PUBLIC_FIREWALL", "AZURE_ENTRA_ID_AUTH_MISSING"} {
		if !got[want] {
			t.Errorf("expected multi-cloud finding %s, got %+v", want, rep.Findings)
		}
	}
}

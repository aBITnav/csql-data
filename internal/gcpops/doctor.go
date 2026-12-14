package gcpops

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Finding describes one GCP Cloud SQL / Terraform / Secret Manager / CMEK / Cloud Run misconfiguration.
type Finding struct {
	RuleID      string `json:"ruleId"`
	Severity    string `json:"severity"` // CRITICAL, HIGH, MEDIUM
	File        string `json:"file"`
	Line        int    `json:"line,omitempty"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

// DoctorReport summarizes GCP IaC & Cloud SQL posture checks.
type DoctorReport struct {
	RootDir        string    `json:"rootDir"`
	FilesAudited   int       `json:"filesAudited"`
	PostureScore   int       `json:"postureScore"` // 0..100
	CriticalCount  int       `json:"criticalCount"`
	HighCount      int       `json:"highCount"`
	MediumCount    int       `json:"mediumCount"`
	Findings       []Finding `json:"findings"`
}

var (
	reSQLUserPassword = regexp.MustCompile(`(?is)resource\s+"google_sql_user"[^{]*\{[^}]*\bpassword\s*=\s*"[^"$]+"`)
	rePlainPassLine   = regexp.MustCompile(`(?i)\bpassword\s*=\s*"([^"$][^"]+)"`)
	rePublicWildcard  = regexp.MustCompile(`(?i)value\s*=\s*"0\.0\.0\.0/0"`)
	reUnpinnedSecret  = regexp.MustCompile(`(?i)(?:version\s*:\s*["']?latest["']?|versions/latest)`)
	reGACKeyFile      = regexp.MustCompile(`(?i)GOOGLE_APPLICATION_CREDENTIALS`)
)

// RunDoctor audits a directory of Terraform (.tf/.tfvars/.tfstate) and Cloud Run / K8s YAML manifests
// for the top 10 production GCP Cloud SQL security, CMEK, Secret Manager, and networking traps.
func RunDoctor(rootDir string) (DoctorReport, error) {
	rep := DoctorReport{RootDir: rootDir}

	var allTF strings.Builder
	var tfFiles []string
	var yamlFiles []string

	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".terraform" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		rel, _ := filepath.Rel(rootDir, path)
		if rel == "" {
			rel = path
		}

		// Check 1: Committed Terraform state file (leaks DB passwords in plaintext!)
		if strings.HasSuffix(d.Name(), ".tfstate") || strings.Contains(d.Name(), ".tfstate.") {
			rep.FilesAudited++
			raw, _ := os.ReadFile(path)
			rep.Findings = append(rep.Findings, Finding{
				RuleID:      "TFSTATE_COMMITTED_SECRET_LEAK",
				Severity:    "CRITICAL",
				File:        rel,
				Message:     fmt.Sprintf("Terraform state file (%d bytes) found in workspace; `google_sql_user` passwords and TLS keys leak in plaintext.", len(raw)),
				Remediation: "Remove .tfstate from git, rotate exposed DB passwords, and store state in a CMEK-encrypted GCS backend.",
			})
			return nil
		}

		if ext == ".tf" || ext == ".tfvars" {
			rep.FilesAudited++
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return nil
			}
			txt := string(raw)
			allTF.WriteString("\n" + txt)
			tfFiles = append(tfFiles, rel)
			auditSingleTF(rel, txt, &rep.Findings)
			auditMultiCloudTF(rel, txt, &rep.Findings)
		} else if ext == ".yaml" || ext == ".yml" {
			rep.FilesAudited++
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return nil
			}
			yamlFiles = append(yamlFiles, rel)
			auditCloudRunYAML(rel, string(raw), &rep.Findings)
		}
		return nil
	})
	if err != nil {
		return rep, err
	}

	// Cross-file Terraform checks (since Cloud SQL instance & KMS IAM member may be in separate .tf files)
	tfCorpus := allTF.String()
	hasCloudSQL := strings.Contains(tfCorpus, `"google_sql_database_instance"`)
	if hasCloudSQL {
		refFile := "terraform"
		if len(tfFiles) > 0 {
			refFile = tfFiles[0]
		}
		// Check 2: IAM Auth flag
		if !strings.Contains(tfCorpus, "cloudsql.iam_authentication") {
			rep.Findings = append(rep.Findings, Finding{
				RuleID:      "CLOUDSQL_IAM_AUTH_DISABLED",
				Severity:    "HIGH",
				File:        refFile,
				Message:     "Cloud SQL instance does not enable `cloudsql.iam_authentication = \"on\"`; forces password rotation & state-file risk.",
				Remediation: "Add `database_flags { name = \"cloudsql.iam_authentication\" value = \"on\" }` and use `CLOUD_IAM_SERVICE_ACCOUNT` users.",
			})
		}
		// Check 3: CMEK KMS service-agent binding
		if strings.Contains(tfCorpus, "encryption_key_name") && !strings.Contains(tfCorpus, "roles/cloudkms.cryptoKeyEncrypterDecrypter") {
			rep.Findings = append(rep.Findings, Finding{
				RuleID:      "CMEK_MISSING_KMS_IAM_BINDING",
				Severity:    "CRITICAL",
				File:        refFile,
				Message:     "Cloud SQL `encryption_key_name` (CMEK) is configured, but no `roles/cloudkms.cryptoKeyEncrypterDecrypter` binding for the Cloud SQL service agent was found.",
				Remediation: "Add `google_project_service_identity` (sqladmin.googleapis.com) + `google_kms_crypto_key_iam_member` granting `roles/cloudkms.cryptoKeyEncrypterDecrypter` BEFORE creating the instance.",
			})
		}
		// Check 4: PITR enabled
		if !strings.Contains(tfCorpus, "point_in_time_recovery_enabled") {
			rep.Findings = append(rep.Findings, Finding{
				RuleID:      "CLOUDSQL_PITR_MISSING",
				Severity:    "HIGH",
				File:        refFile,
				Message:     "Cloud SQL `backup_configuration` does not enable `point_in_time_recovery_enabled = true`.",
				Remediation: "Enable PITR and configure `transaction_log_retention_days = 7` (plus Backup & DR Immutable Vault for compliance).",
			})
		}
		// Check 5: Deletion protection
		if !strings.Contains(tfCorpus, "deletion_protection") || strings.Contains(tfCorpus, "deletion_protection = false") {
			rep.Findings = append(rep.Findings, Finding{
				RuleID:      "CLOUDSQL_DELETION_PROTECTION_OFF",
				Severity:    "HIGH",
				File:        refFile,
				Message:     "Cloud SQL `deletion_protection` is missing or set to `false`.",
				Remediation: "Set `deletion_protection = true` on production Cloud SQL instances.",
			})
		}
		// Check 6: SSL / TLS enforcement
		if !strings.Contains(tfCorpus, "ENCRYPTED_ONLY") && !strings.Contains(tfCorpus, "TRUSTED_CLIENT_CERTIFICATE_REQUIRED") && !strings.Contains(tfCorpus, "require_ssl") {
			rep.Findings = append(rep.Findings, Finding{
				RuleID:      "CLOUDSQL_TLS_NOT_ENFORCED",
				Severity:    "HIGH",
				File:        refFile,
				Message:     "Cloud SQL `ip_configuration` does not enforce `ssl_mode = \"ENCRYPTED_ONLY\"` or client certificates.",
				Remediation: "Set `ssl_mode = \"ENCRYPTED_ONLY\"` (or `TRUSTED_CLIENT_CERTIFICATE_REQUIRED`) inside `ip_configuration`.",
			})
		}
	}
	_ = yamlFiles

	// Count severities & score
	for _, f := range rep.Findings {
		switch f.Severity {
		case "CRITICAL":
			rep.CriticalCount++
		case "HIGH":
			rep.HighCount++
		default:
			rep.MediumCount++
		}
	}
	score := 100 - rep.CriticalCount*22 - rep.HighCount*12 - rep.MediumCount*5
	if score < 0 {
		score = 0
	}
	rep.PostureScore = score
	return rep, nil
}

func auditSingleTF(rel, txt string, findings *[]Finding) {
	if reSQLUserPassword.MatchString(txt) {
		*findings = append(*findings, Finding{
			RuleID:      "TERRAFORM_PLAINTEXT_SQL_PASSWORD",
			Severity:    "CRITICAL",
			File:        rel,
			Line:        findLine(txt, "password"),
			Message:     "Hardcoded plaintext `password` inside `google_sql_user` leaks directly into Terraform state & git.",
			Remediation: "Use `CLOUD_IAM_SERVICE_ACCOUNT` auth (`type = \"CLOUD_IAM_SERVICE_ACCOUNT\"`) or Terraform 1.11 ephemeral write-only `password_wo` backed by Secret Manager.",
		})
	} else if rePlainPassLine.MatchString(txt) && strings.Contains(txt, "google_sql") {
		*findings = append(*findings, Finding{
			RuleID:      "TERRAFORM_HARDCODED_PASSWORD",
			Severity:    "HIGH",
			File:        rel,
			Line:        findLine(txt, "password"),
			Message:     "Hardcoded credential string detected in Terraform config.",
			Remediation: "Source secrets dynamically from Google Secret Manager or switch to Cloud SQL IAM Authentication.",
		})
	}

	if rePublicWildcard.MatchString(txt) {
		*findings = append(*findings, Finding{
			RuleID:      "CLOUDSQL_PUBLIC_0_0_0_0",
			Severity:    "CRITICAL",
			File:        rel,
			Line:        findLine(txt, "0.0.0.0/0"),
			Message:     "Cloud SQL authorized_networks opens database port to the entire internet (`0.0.0.0/0`).",
			Remediation: "Disable `ipv4_enabled`, use Private IP / Private Service Connect + Cloud SQL Auth Proxy or `csql` embedded mTLS connector.",
		})
	}

	if reGACKeyFile.MatchString(txt) {
		*findings = append(*findings, Finding{
			RuleID:      "STATIC_SA_JSON_KEY_USED",
			Severity:    "HIGH",
			File:        rel,
			Line:        findLine(txt, "GOOGLE_APPLICATION_CREDENTIALS"),
			Message:     "Static `GOOGLE_APPLICATION_CREDENTIALS` service account JSON key referenced.",
			Remediation: "Replace static JSON keys with Workload Identity Federation (CI) and attached runtime Service Accounts (Cloud Run/GKE).",
		})
	}
}

func auditCloudRunYAML(rel, txt string, findings *[]Finding) {
	isCloudRun := strings.Contains(txt, "run.googleapis.com") || strings.Contains(txt, "kind: Job") || strings.Contains(txt, "kind: Service")
	if !isCloudRun {
		return
	}
	if reUnpinnedSecret.MatchString(txt) {
		*findings = append(*findings, Finding{
			RuleID:      "SECRET_MANAGER_UNPINNED_LATEST",
			Severity:    "MEDIUM",
			File:        rel,
			Line:        findLine(txt, "latest"),
			Message:     "Cloud Run manifest references Secret Manager version `latest`, risking silent breakage on uncoordinated secret rotations.",
			Remediation: "Pin an explicit Secret Manager version number (e.g. `version: '3'`) and roll out rotations via CI.",
		})
	}
	if strings.Contains(strings.ToLower(txt), "cloudsql") && !strings.Contains(txt, "vpc-access") && !strings.Contains(txt, "network-interfaces") && !strings.Contains(txt, "cloudsql-instances") {
		*findings = append(*findings, Finding{
			RuleID:      "CLOUDRUN_MISSING_VPC_OR_CLOUDSQL_ANNOTATION",
			Severity:    "HIGH",
			File:        rel,
			Message:     "Cloud Run workload references Cloud SQL without Direct VPC Egress (`run.googleapis.com/network-interfaces`) or Cloud SQL Auth Proxy annotation.",
			Remediation: "Add `run.googleapis.com/network-interfaces` (Direct VPC Egress) for Private IP Cloud SQL connectivity.",
		})
	}
	if reGACKeyFile.MatchString(txt) {
		*findings = append(*findings, Finding{
			RuleID:      "STATIC_SA_JSON_KEY_USED",
			Severity:    "HIGH",
			File:        rel,
			Line:        findLine(txt, "GOOGLE_APPLICATION_CREDENTIALS"),
			Message:     "Cloud Run Job sets static `GOOGLE_APPLICATION_CREDENTIALS` instead of runtime `serviceAccountName`.",
			Remediation: "Use Cloud Run's attached `serviceAccountName` + ADC for keyless authentication.",
		})
	}
}

func findLine(txt, needle string) int {
	lowNeedle := strings.ToLower(needle)
	for i, line := range strings.Split(txt, "\n") {
		if strings.Contains(strings.ToLower(line), lowNeedle) {
			return i + 1
		}
	}
	return 1
}

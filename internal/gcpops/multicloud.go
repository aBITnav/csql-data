package gcpops

import (
	"regexp"
	"strings"
)

var (
	reAWSPublicRDS    = regexp.MustCompile(`(?i)\bpublicly_accessible\s*=\s*true`)
	reAWSNoEncrypt    = regexp.MustCompile(`(?i)\bstorage_encrypted\s*=\s*false`)
	reAzureOpenFW     = regexp.MustCompile(`(?i)start_ip_address\s*=\s*"0\.0\.0\.0"`)
)

// auditMultiCloudTF audits AWS RDS/Aurora (`aws_db_instance`, `aws_rds_cluster`) and
// Azure SQL / Flexible Server (`azurerm_mssql_server`, `azurerm_postgresql_flexible_server`) Terraform blocks
// alongside GCP Cloud SQL so `gcp-doctor` / `cloud-doctor` protects all 3 hyperscalers!
func auditMultiCloudTF(rel, txt string, findings *[]Finding) {
	// AWS RDS / Aurora checks
	if strings.Contains(txt, `"aws_db_instance"`) || strings.Contains(txt, `"aws_rds_cluster"`) {
		if reAWSPublicRDS.MatchString(txt) {
			*findings = append(*findings, Finding{
				RuleID:      "AWS_RDS_PUBLICLY_ACCESSIBLE",
				Severity:    "CRITICAL",
				File:        rel,
				Line:        findLine(txt, "publicly_accessible"),
				Message:     "AWS RDS/Aurora instance sets `publicly_accessible = true`, exposing database endpoints to the internet.",
				Remediation: "Set `publicly_accessible = false` and connect via VPC private subnets or AWS Systems Manager Session Manager.",
			})
		}
		if reAWSNoEncrypt.MatchString(txt) || !strings.Contains(txt, "storage_encrypted") {
			*findings = append(*findings, Finding{
				RuleID:      "AWS_RDS_STORAGE_UNENCRYPTED",
				Severity:    "HIGH",
				File:        rel,
				Message:     "AWS RDS/Aurora resource does not enable `storage_encrypted = true` with KMS.",
				Remediation: "Enable `storage_encrypted = true` and attach a customer-managed `kms_key_id`.",
			})
		}
		if !strings.Contains(txt, "iam_database_authentication_enabled") {
			*findings = append(*findings, Finding{
				RuleID:      "AWS_RDS_IAM_AUTH_DISABLED",
				Severity:    "HIGH",
				File:        rel,
				Message:     "AWS RDS instance does not enable `iam_database_authentication_enabled = true`.",
				Remediation: "Enable RDS IAM authentication and connect passwordlessly with `csql-data ... rds://user@host:5432/db`.",
			})
		}
	}

	// Azure SQL / PostgreSQL Flexible Server checks
	if strings.Contains(txt, `"azurerm_mssql_server"`) || strings.Contains(txt, `"azurerm_postgresql_flexible_server"`) {
		if reAzureOpenFW.MatchString(txt) {
			*findings = append(*findings, Finding{
				RuleID:      "AZURE_SQL_PUBLIC_FIREWALL",
				Severity:    "CRITICAL",
				File:        rel,
				Line:        findLine(txt, "0.0.0.0"),
				Message:     "Azure SQL firewall rule permits `0.0.0.0` (all Azure/public traffic).",
				Remediation: "Disable public network access and use Azure Private Endpoint + Entra ID authentication.",
			})
		}
		if !strings.Contains(txt, "azuread_administrator") && !strings.Contains(txt, "active_directory_auth_enabled") {
			*findings = append(*findings, Finding{
				RuleID:      "AZURE_ENTRA_ID_AUTH_MISSING",
				Severity:    "HIGH",
				File:        rel,
				Message:     "Azure database resource does not configure Entra ID (`azuread_administrator` / `active_directory_auth_enabled`).",
				Remediation: "Enable Microsoft Entra ID authentication and connect via `csql-data ... azuresql://...`.",
			})
		}
	}
}

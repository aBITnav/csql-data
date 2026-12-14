package roles

import (
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
)

func TestConvertMySQLGrantsAndCloudSQLIAM(t *testing.T) {
	mysqlGrants := `
GRANT ALL PRIVILEGES ON *.* TO 'legacy_admin'@'%';
GRANT SELECT, INSERT, UPDATE ON shop.orders TO 'order_svc'@'10.0.%';
GRANT SELECT ON shop.* TO 'bi_reader'@'10.0.1.5';
`
	res := ConvertGrants(mysqlGrants, Options{
		SourceEngine:     conn.EngineMySQL,
		TargetSchema:     "public",
		CloudSQLInstance: "prod-pg-01",
		IAMDomain:        "my-gcp-proj.iam",
	})

	if len(res.UsersDetected) != 3 {
		t.Fatalf("expected 3 users, got %v", res.UsersDetected)
	}
	if res.GrantsConverted != 3 {
		t.Fatalf("expected 3 converted grants, got %d", res.GrantsConverted)
	}
	if len(res.SecurityFindings) < 2 {
		t.Fatalf("expected wildcard host + ALL PRIVILEGES security findings, got %+v", res.SecurityFindings)
	}
	if len(res.IAMCommands) != 3 {
		t.Fatalf("expected 3 gcloud IAM commands, got %v", res.IAMCommands)
	}
	if !strings.Contains(res.SQL, `GRANT SELECT, INSERT, UPDATE ON TABLE public.orders TO order_svc;`) {
		t.Fatalf("missing table-scoped grant in SQL:\n%s", res.SQL)
	}
	if !strings.Contains(res.SQL, `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO bi_reader;`) {
		t.Fatalf("missing default privileges in SQL:\n%s", res.SQL)
	}
}

func TestConvertMSSQLRolesAndOracleGrants(t *testing.T) {
	mssql := `
ALTER ROLE [db_datareader] ADD MEMBER [CORP\analytics_ro];
ALTER ROLE [db_owner] ADD MEMBER [legacy_app];
GRANT SELECT, UPDATE ON [dbo].[Invoices] TO [billing_svc];
`
	res := ConvertGrants(mssql, Options{SourceEngine: conn.EngineSQLServer})
	if len(res.UsersDetected) != 3 {
		t.Fatalf("expected 3 SQL Server users, got %v", res.UsersDetected)
	}
	if !strings.Contains(res.SQL, `CREATE ROLE analytics_ro`) {
		t.Fatalf("expected Windows domain stripped to analytics_ro:\n%s", res.SQL)
	}
	if len(res.SecurityFindings) == 0 {
		t.Fatalf("expected HIGH finding for db_owner")
	}

	ora := `GRANT CONNECT, RESOURCE, DBA TO app_owner;`
	oraRes := ConvertGrants(ora, Options{SourceEngine: conn.EngineOracle})
	if len(oraRes.UsersDetected) != 1 || oraRes.UsersDetected[0] != "app_owner" {
		t.Fatalf("unexpected oracle users: %v", oraRes.UsersDetected)
	}
	if len(oraRes.SecurityFindings) == 0 {
		t.Fatalf("expected DBA security finding for Oracle")
	}
}

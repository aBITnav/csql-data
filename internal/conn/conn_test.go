package conn

import (
	"strings"
	"testing"
)

func TestParseTargetAllEnginesAndCloudSQL(t *testing.T) {
	cases := []struct {
		raw        string
		hint       string
		wantEngine Engine
		wantCSQL   bool
		wantDB     string
		wantIAM    bool
	}{
		{"postgres://alice:pw@localhost:5432/orders?sslmode=disable", "", EnginePostgres, false, "orders", false},
		{"mysql://root:pw@127.0.0.1:3306/shop", "", EngineMySQL, false, "shop", false},
		{"sqlserver://sa:pw@127.0.0.1:1433?database=erp", "", EngineSQLServer, false, "erp", false},
		{"cloudsql://app@acme-proj:us-central1:prod-pg/orders?engine=postgres&iam=true&ip=private", "", EnginePostgres, true, "orders", true},
		{"cloudsql://root:pw@acme-proj:us-central1:legacy-mysql/billing?engine=mysql", "", EngineMySQL, true, "billing", false},
		{"cloudsql://sa:pw@acme-proj:us-central1:erp-mssql/erp?engine=sqlserver", "", EngineSQLServer, true, "erp", false},
	}

	for _, tc := range cases {
		got, err := ParseTarget(tc.raw, tc.hint)
		if err != nil {
			t.Fatalf("ParseTarget(%q) failed: %v", tc.raw, err)
		}
		if got.Engine != tc.wantEngine || got.IsCloudSQL != tc.wantCSQL || got.Database != tc.wantDB || got.IAMAuth != tc.wantIAM {
			t.Fatalf("ParseTarget(%q) = %+v, mismatch", tc.raw, got)
		}
	}

	if _, err := ParseTarget("cloudsql://bad-instance/db", ""); err == nil {
		t.Fatal("expected error for malformed cloudsql connection name")
	}

	dsn := normalizeMySQLDSN("mysql://root:secret@127.0.0.1:3306/shop")
	if !strings.HasPrefix(dsn, "root:secret@tcp(127.0.0.1:3306)/shop?") || !strings.Contains(dsn, "parseTime=true") {
		t.Fatalf("unexpected normalized MySQL DSN: %q", dsn)
	}
}

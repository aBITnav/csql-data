package csqldata

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestPublicGoSDKInProcessEndToEndWithPolicyAndInlineDLP(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "staging.db")
	dbURI := "sqlite://" + dbFile

	db, err := sql.Open("sqlite", dbFile)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, ssn TEXT); INSERT INTO users VALUES (1,'a@corp.com','123-45-6789');`)
	_ = db.Close()

	client := New(Config{
		Policy: Policy{
			AllowedSources:    []string{dbURI},
			DeniedTables:      []string{"payroll"},
			DLPScrubResponses: true,
			AllowWrites:       true,
		},
	})

	// 1. Confused-deputy policy blocks unauthorized DB swap
	if _, err := client.PIIScan(ctx, PIIScanArgs{Source: "sqlite:///etc/other.db"}); err == nil || !strings.Contains(err.Error(), "confused-deputy") {
		t.Fatalf("expected confused-deputy block, got %v", err)
	}

	// 2. Snapshot -> mutate with raw PII -> SandboxDiff MUST scrub PII inline!
	snapDir := filepath.Join(dir, "snaps")
	if _, err := client.SandboxSnapshot(ctx, SandboxSnapshotArgs{Source: dbURI, Name: "s1", StoreDir: snapDir}); err != nil {
		t.Fatalf("SandboxSnapshot failed: %v", err)
	}
	db2, _ := sql.Open("sqlite", dbFile)
	_, _ = db2.Exec(`INSERT INTO users VALUES (2, 'leak@victim.io', '987-65-4321')`)
	_ = db2.Close()

	diffRep, err := client.SandboxDiff(ctx, SandboxDiffArgs{Source: dbURI, Name: "s1", StoreDir: snapDir})
	if err != nil {
		t.Fatalf("SandboxDiff failed: %v", err)
	}
	rawDiff, _ := json.Marshal(diffRep)
	if strings.Contains(string(rawDiff), "leak@victim.io") || strings.Contains(string(rawDiff), "987-65-4321") {
		t.Fatalf("SDK inline DLP failed to scrub PII: %s", string(rawDiff))
	}

	// 3. Restore back cleanly
	if _, err := client.SandboxRestore(ctx, SandboxRestoreArgs{Source: dbURI, Name: "s1", StoreDir: snapDir}); err != nil {
		t.Fatalf("SandboxRestore failed: %v", err)
	}

	// 4. Oracle DDL conversion & NoSQL DynamoDB conversion in-process
	conv, err := client.ConvertDDL(ctx, ConvertDDLArgs{
		SourceEngine:  "oracle",
		TargetDialect: "alloydb",
		DDL:           `CREATE TABLE HR.EMP (ID NUMBER(10,0) PRIMARY KEY, NAME VARCHAR2(60 CHAR));`,
	})
	if err != nil || !strings.Contains(conv.PreDataSQL, "VARCHAR(60)") {
		t.Fatalf("ConvertDDL failed: %v (%s)", err, conv.PreDataSQL)
	}

	nosqlRep, err := client.NoSQLConvert(ctx, NoSQLConvertArgs{
		Table:   "dyn_items",
		Payload: `{"Item":{"id":{"S":"k1"},"amt":{"N":"42.5"}}}`,
	})
	if err != nil || !strings.Contains(nosqlRep.DDL, "USING GIN") {
		t.Fatalf("NoSQLConvert failed: %v (%s)", err, nosqlRep.DDL)
	}

	// 5. Preflight, PIIScan, GetSchemaContext, Subset, DRDrill, EvalMigration, Fuzz, ImpactSim, VectorBenchmark, CloudDoctor, ScanAppSQL, MigrateRoles
	pf, err := client.Preflight(ctx, PreflightArgs{Source: dbURI})
	if err != nil || pf.TablesChecked != 1 {
		t.Fatalf("Preflight failed: %+v (%v)", pf, err)
	}
	piiRep, err := client.PIIScan(ctx, PIIScanArgs{Source: dbURI})
	if err != nil || piiRep.FindingsCount < 2 {
		t.Fatalf("PIIScan failed: %+v (%v)", piiRep, err)
	}
	sc, err := client.GetSchemaContext(ctx, SchemaContextArgs{Source: dbURI, Query: "users email", TokenBudget: 300})
	if err != nil || len(sc.IncludedTables) != 1 {
		t.Fatalf("GetSchemaContext failed: %+v (%v)", sc, err)
	}
	subDir := filepath.Join(dir, "golden")
	subRep, err := client.Subset(ctx, SubsetArgs{Source: dbURI, OutURI: subDir, Percent: 100, MaskPII: true, Sanitize: true})
	if err != nil || subRep.TotalRows != 1 {
		t.Fatalf("Subset failed: %+v (%v)", subRep, err)
	}
	drCert, err := client.DRDrill(ctx, DRDrillArgs{ArchiveURI: subDir, RTOSLASec: 60, RPOSLAMin: 60})
	if err != nil || drCert.Status != "PASS" {
		t.Fatalf("DRDrill failed: %+v (%v)", drCert, err)
	}
	evalRep, err := client.EvalMigration(ctx, EvalMigrationArgs{
		Source:  dbURI,
		UpSQL:   `CREATE TABLE t_eval (id INTEGER PRIMARY KEY);`,
		DownSQL: `DROP TABLE IF EXISTS t_eval;`,
	})
	if err != nil || !evalRep.Passed || !evalRep.Reversible {
		t.Fatalf("EvalMigration failed: %+v (%v)", evalRep, err)
	}
	fuzzRep, err := client.Fuzz(ctx, FuzzArgs{Target: dbURI, RowsPerTable: 4, Seed: 7})
	if err != nil || fuzzRep.RowsInserted == 0 {
		t.Fatalf("Fuzz failed: %+v (%v)", fuzzRep, err)
	}
	impRep, err := client.ImpactSimulate(ctx, ImpactSimArgs{Rows: 1_000_000, AvgRowBytes: 256, Indexes: 2})
	if err != nil || impRep.WALGeneratedGB <= 0 {
		t.Fatalf("ImpactSimulate failed: %+v (%v)", impRep, err)
	}
	vecRep, err := client.VectorBenchmark(ctx, VectorBenchmarkArgs{Dims: 64, Rows: 100, IndexType: "hnsw"})
	if err != nil || vecRep.RecallAtK <= 0 {
		t.Fatalf("VectorBenchmark failed: %+v (%v)", vecRep, err)
	}
	docRep, err := client.CloudDoctor(ctx, CloudDoctorArgs{Dir: dir})
	if err != nil || docRep.PostureScore != 100 {
		t.Fatalf("CloudDoctor failed: %+v (%v)", docRep, err)
	}
	appRep, err := client.ScanAppSQL(ctx, ScanAppArgs{Dir: dir, EmitPatch: true})
	if err != nil || appRep.RootDir != dir {
		t.Fatalf("ScanAppSQL failed: %+v (%v)", appRep, err)
	}
	roleRep, err := client.MigrateRoles(ctx, MigrateRolesArgs{SourceEngine: "mysql", GrantsSQL: "GRANT SELECT ON app.* TO 'ro'@'%'", IAMDomain: "proj.iam"})
	if err != nil || roleRep.GrantsConverted != 1 {
		t.Fatalf("MigrateRoles failed: %+v (%v)", roleRep, err)
	}
}

package nosql

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	_ "modernc.org/sqlite"
)

func TestMongoExtendedJSONImportWithPIIMaskingAndGINIndex(t *testing.T) {
	mongoDump := `
{"_id":{"$oid":"65f1a2b3c4d5e6f708091011"},"email":"alice@acme.io","total":{"$numberDecimal":"149.95"},"created_at":{"$date":"2026-06-01T12:00:00Z"},"profile":{"tier":"pro","ssn":"123-45-6789"}}
{"_id":{"$oid":"65f1a2b3c4d5e6f708091012"},"email":"bob@acme.io","total":{"$numberDecimal":"42.00"},"created_at":{"$date":"2026-06-02T15:30:00Z"},"profile":{"tier":"free","ssn":"987-65-4321"}}
`
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	rep, err := Import(context.Background(), strings.NewReader(mongoDump), db, conn.EngineSQLite, ConvertOptions{
		Table:         "mongo_orders",
		SourceFormat:  FormatAuto,
		TargetMode:    ModeJSONB,
		TargetDialect: convert.DialectAlloyDB,
		PromoteCols:   []string{"created_at"},
		MaskPII:       true,
	})
	if err != nil {
		t.Fatalf("Mongo Import failed: %v", err)
	}
	if rep.DetectedFormat != FormatMongo || rep.DocumentsRead != 2 || rep.RowsImported != 2 || rep.PIIMasked < 4 {
		t.Fatalf("unexpected Mongo import report: %+v", rep)
	}
	if !strings.Contains(rep.DDL, "USING GIN (doc jsonb_path_ops)") || !strings.Contains(rep.DDL, "google_columnar_engine.add") {
		t.Fatalf("expected GIN index & AlloyDB hint in DDL:\n%s", rep.DDL)
	}

	// Confirm unwrapped $oid ID and masked PII in SQLite!
	var id, doc string
	if err := db.QueryRow(`SELECT id, doc FROM mongo_orders WHERE id = '65f1a2b3c4d5e6f708091011'`).Scan(&id, &doc); err != nil {
		t.Fatalf("expected unwrapped $oid primary key in target DB: %v", err)
	}
	if strings.Contains(doc, "alice@acme.io") || strings.Contains(doc, "123-45-6789") {
		t.Fatalf("PII leaked into imported NoSQL doc: %s", doc)
	}
}

func TestDynamoDBExportUnwrappingAndNormalizedPostgreSQLDDL(t *testing.T) {
	dynamoDump := `
{"Item":{"id":{"S":"ord-1"},"amount":{"N":"99.5"},"paid":{"BOOL":true},"tags":{"L":[{"S":"rush"},{"S":"vip"}]},"meta":{"M":{"region":{"S":"us-east-1"}}}}}
{"Item":{"id":{"S":"ord-2"},"amount":{"N":"15"},"paid":{"BOOL":false},"tags":{"L":[{"S":"std"}]},"meta":{"M":{"region":{"S":"eu-west-1"}}}}}
`
	rep, err := Import(context.Background(), strings.NewReader(dynamoDump), nil, conn.EnginePostgres, ConvertOptions{
		Table:        "dynamo_orders",
		SourceFormat: FormatAuto,
		TargetMode:   ModeNormalized,
	})
	if err != nil {
		t.Fatalf("DynamoDB Convert failed: %v", err)
	}
	if rep.DetectedFormat != FormatDynamoDB || rep.DocumentsRead != 2 {
		t.Fatalf("expected FormatDynamoDB & 2 docs, got %+v", rep)
	}
	for _, want := range []string{"id TEXT PRIMARY KEY", "amount DOUBLE PRECISION", "paid BOOLEAN", "meta JSONB", "USING GIN (meta jsonb_path_ops)"} {
		if !strings.Contains(rep.DDL, want) {
			t.Errorf("expected %q in normalized DynamoDB DDL:\n%s", want, rep.DDL)
		}
	}
}

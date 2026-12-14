package convert

import (
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
)

func TestRoutineTranspilerAndAlloyDBSpannerDialects(t *testing.T) {
	tsql := `
CREATE TABLE [dbo].[Ledger] (
    [LedgerId] [int] IDENTITY(1,1) NOT NULL,
    [Amount] [money] NOT NULL,
    [Notes] [nvarchar](max) NULL,
    CONSTRAINT [PK_Ledger] PRIMARY KEY ([LedgerId])
)
GO
CREATE PROCEDURE [dbo].[PostLedgerEntry] (@AccountId int, @Amount money)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Now datetime = GETDATE();
    BEGIN TRY
        INSERT INTO [dbo].[Ledger] ([Amount]) VALUES (@Amount);
    END TRY
    BEGIN CATCH
        RAISERROR('Ledger insert failed', 16, 1);
    END CATCH
END
GO
`
	ds, err := catalog.ParseDDL(tsql, conn.EngineSQLServer)
	if err != nil {
		t.Fatalf("ParseDDL failed: %v", err)
	}
	if len(ds.Routines) != 1 {
		t.Fatalf("expected 1 parsed stored procedure, got %d", len(ds.Routines))
	}

	// 1. AlloyDB dialect: routine transpilation + columnar engine hint
	alloyOpts := DefaultOptions()
	alloyOpts.TargetDialect = DialectAlloyDB
	resAlloy := ToPostgres(ds, alloyOpts)

	for _, want := range []string{
		"CREATE OR REPLACE PROCEDURE public.post_ledger_entry(p_account_id INTEGER, p_amount NUMERIC(19,4))",
		"LANGUAGE plpgsql AS $$",
		"v_now TIMESTAMP := CURRENT_TIMESTAMP;",
		"EXCEPTION WHEN OTHERS THEN",
		"RAISE EXCEPTION 'Ledger insert failed';",
	} {
		if !strings.Contains(resAlloy.RoutinesSQL, want) {
			t.Errorf("RoutinesSQL missing %q:\n%s", want, resAlloy.RoutinesSQL)
		}
	}
	if !strings.Contains(resAlloy.PostDataSQL, "google_columnar_engine.add('public.ledger')") {
		t.Errorf("expected AlloyDB columnar engine hint:\n%s", resAlloy.PostDataSQL)
	}

	// 2. Cloud Spanner PG-interface dialect: bit-reversed sequence & Spanner types
	spannerOpts := DefaultOptions()
	spannerOpts.TargetDialect = DialectSpannerPG
	resSpanner := ToPostgres(ds, spannerOpts)

	for _, want := range []string{
		"OPTIONS (sequence_kind = 'bit_reversed_positive')",
		"ledger_id BIGINT DEFAULT nextval('public.seq_ledger_ledger_id')",
		"amount NUMERIC NOT NULL",
		"notes VARCHAR",
	} {
		if !strings.Contains(resSpanner.PreDataSQL, want) {
			t.Errorf("Spanner PreDataSQL missing %q:\n%s", want, resSpanner.PreDataSQL)
		}
	}
}

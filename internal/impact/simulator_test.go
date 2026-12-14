package impact

import (
	"testing"
)

func TestSimulate1TBCompareCopyLoggedVsUnloggedVsRowByRow(t *testing.T) {
	logged := Simulate(Input{
		Rows:               1_000_000_000,
		AvgRowBytes:        512,
		IndexCount:         3,
		BulkLoadMode:       "copy_logged",
		DurationMinutes:    120,
		PITRRetentionDays:  7,
		ImmutableVaultDays: 30,
	})
	unlogged := Simulate(Input{
		Rows:               1_000_000_000,
		AvgRowBytes:        512,
		IndexCount:         3,
		BulkLoadMode:       "copy_unlogged",
		DurationMinutes:    120,
		PITRRetentionDays:  7,
		ImmutableVaultDays: 30,
	})
	rowByRow := Simulate(Input{
		Rows:               1_000_000_000,
		AvgRowBytes:        512,
		IndexCount:         3,
		BulkLoadMode:       "row_by_row",
		DurationMinutes:    120,
		PITRRetentionDays:  7,
		ImmutableVaultDays: 30,
	})

	if unlogged.WALGeneratedGB >= logged.WALGeneratedGB {
		t.Fatalf("expected UNLOGGED WAL (%.2f GB) < LOGGED WAL (%.2f GB)", unlogged.WALGeneratedGB, logged.WALGeneratedGB)
	}
	if rowByRow.XIDWraparoundRisk != "CRITICAL" {
		t.Fatalf("expected CRITICAL XID wraparound risk for 1B row-by-row inserts, got %s", rowByRow.XIDWraparoundRisk)
	}
	if logged.PITRArchiveGB <= 0 || logged.ImmutableVaultGB <= 0 || logged.EstMonthlyBackupCostUSD <= 0 {
		t.Fatalf("expected non-zero PITR & Immutable Vault projections: %+v", logged)
	}
}

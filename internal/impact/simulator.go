package impact

import (
	"fmt"
	"math"
)

// Input configures a Cloud SQL / PostgreSQL WAL, Bloat, Autovacuum & PITR/Immutable Backup impact simulation.
type Input struct {
	Rows                int64   // total rows to insert/migrate (e.g. 500_000_000)
	AvgRowBytes         int     // average logical payload bytes per row (e.g. 512)
	IndexCount          int     // number of secondary B-Tree / GIN / HNSW indexes (e.g. 4)
	BulkLoadMode        string  // "copy_logged", "copy_unlogged", "row_by_row"
	DurationMinutes     float64 // target migration/load window in minutes (e.g. 60)
	PITRRetentionDays   int     // Cloud SQL PITR WAL retention window (default 7)
	ImmutableVaultDays  int     // BackupDR / Cloud SQL Immutable Backup Vault retention days (default 30)
	UpdateChurnPercent  float64 // daily % of rows updated/deleted post-migration (for autovacuum/bloat)
	StoragePricePerGBMo float64 // Cloud SQL SSD storage $/GB-month (default 0.17)
	BackupPricePerGBMo  float64 // Cloud SQL backup/PITR $/GB-month (default 0.08)
}

// Report provides quantitative WAL, bloat, XID wraparound, and Cloud SQL Data Protection cost projections.
type Report struct {
	RawDataGB                  float64           `json:"rawDataGb"`
	HeapWithOverheadGB         float64           `json:"heapWithOverheadGb"`
	IndexFootprintGB           float64           `json:"indexFootprintGb"`
	TotalDiskFootprintGB       float64           `json:"totalDiskFootprintGb"`
	RecommendedDiskSizeGB      int               `json:"recommendedDiskSizeGb"`
	WALGeneratedGB             float64           `json:"walGeneratedGb"`
	SustainedWALMBPerSec       float64           `json:"sustainedWalMbPerSec"`
	PITRArchiveGB              float64           `json:"pitrArchiveGb"`
	ImmutableVaultGB           float64           `json:"immutableVaultGb"`
	EstMonthlyStorageCostUSD   float64           `json:"estMonthlyStorageCostUsd"`
	EstMonthlyBackupCostUSD    float64           `json:"estMonthlyBackupCostUsd"`
	XIDWraparoundRisk          string            `json:"xidWraparoundRisk"` // LOW, MEDIUM, HIGH, CRITICAL
	AutovacuumPressure         string            `json:"autovacuumPressure"`
	RecommendedFlags           map[string]string `json:"recommendedCloudSqlFlags"`
	Warnings                   []string          `json:"warnings,omitempty"`
}

// Simulate models PostgreSQL tuple overhead, index bloat, WAL amplification, XID consumption,
// autovacuum pressure, and Cloud SQL PITR + Immutable Backup Vault storage footprint.
func Simulate(in Input) Report {
	if in.Rows <= 0 {
		in.Rows = 10_000_000
	}
	if in.AvgRowBytes <= 0 {
		in.AvgRowBytes = 256
	}
	if in.IndexCount < 0 {
		in.IndexCount = 2
	}
	if in.BulkLoadMode == "" {
		in.BulkLoadMode = "copy_logged"
	}
	if in.DurationMinutes <= 0 {
		in.DurationMinutes = 60
	}
	if in.PITRRetentionDays <= 0 {
		in.PITRRetentionDays = 7
	}
	if in.ImmutableVaultDays <= 0 {
		in.ImmutableVaultDays = 30
	}
	if in.UpdateChurnPercent <= 0 {
		in.UpdateChurnPercent = 5.0
	}
	if in.StoragePricePerGBMo <= 0 {
		in.StoragePricePerGBMo = 0.17
	}
	if in.BackupPricePerGBMo <= 0 {
		in.BackupPricePerGBMo = 0.08
	}

	const gb = 1024.0 * 1024.0 * 1024.0

	rawBytes := float64(in.Rows) * float64(in.AvgRowBytes)
	// PG 24-byte HeapTupleHeader + 4-byte line pointer + 8-byte alignment + ~8% page fill/free overhead
	pgTupleBytes := float64(in.AvgRowBytes+32) * 1.08
	heapBytes := float64(in.Rows) * pgTupleBytes

	// Each secondary B-Tree index averages ~48 bytes/entry + ~30% B-tree split headroom
	indexBytes := float64(in.Rows) * float64(in.IndexCount) * 48.0 * 1.30
	totalDiskBytes := heapBytes + indexBytes

	// WAL generation multiplier depends heavily on load mode:
	// - copy_unlogged: minimal WAL during load (~0.08x), then 1.0x on ALTER TABLE SET LOGGED (or 0.25x if staging)
	// - copy_logged: 1.35x heap + index build WAL + Full Page Writes (FPW)
	// - row_by_row: 3.2x WAL amplification due to per-tx commit records + FPW!
	walMultiplier := 1.35
	xidRisk := "LOW"
	var warnings []string

	switch in.BulkLoadMode {
	case "copy_unlogged":
		walMultiplier = 0.20
	case "row_by_row":
		walMultiplier = 3.20
		if in.Rows >= 500_000_000 {
			xidRisk = "CRITICAL"
			warnings = append(warnings, fmt.Sprintf("Row-by-row autocommit of %d rows consumes %d XIDs (>25%% of 2^31 wraparound limit)! Use COPY or batch transactions >= 10,000 rows.", in.Rows, in.Rows))
		} else if in.Rows >= 50_000_000 {
			xidRisk = "HIGH"
			warnings = append(warnings, "Row-by-row autocommit causes 3.2x WAL amplification and severe XID consumption; switch to `copy_logged` or `copy_unlogged`.")
		} else {
			xidRisk = "MEDIUM"
		}
	default: // copy_logged
		if in.Rows >= 1_000_000_000 {
			xidRisk = "MEDIUM"
		}
	}

	walBytes := totalDiskBytes * walMultiplier
	walGB := walBytes / gb
	sustainedWALMBs := (walBytes / (1024 * 1024)) / (in.DurationMinutes * 60.0)

	if sustainedWALMBs > 150 {
		warnings = append(warnings, fmt.Sprintf("Sustained WAL rate %.1f MB/s may saturate Cloud SQL replication & disk IOPS — throttle with `--rate` or stage via UNLOGGED + post-data indexes.", sustainedWALMBs))
	}

	// Daily steady-state WAL from update/delete churn + initial bulk load WAL retained for PITR window
	dailyChurnWALGB := (totalDiskBytes / gb) * (in.UpdateChurnPercent / 100.0) * 1.8
	pitrArchiveGB := walGB + dailyChurnWALGB*float64(in.PITRRetentionDays)

	// Cloud SQL Immutable Backup Vault: full compressed base (~0.55x disk) + incremental daily deltas
	immutableVaultGB := (totalDiskBytes/gb)*0.55 + dailyChurnWALGB*0.35*float64(in.ImmutableVaultDays)

	totalDiskGB := totalDiskBytes / gb
	recDiskGB := int(math.Max(20, math.Ceil(totalDiskGB*1.6))) // 60% headroom for temp sorts, index builds & autovacuum

	avPressure := "LOW"
	if in.UpdateChurnPercent >= 20 || in.BulkLoadMode == "row_by_row" {
		avPressure = "HIGH"
		warnings = append(warnings, "High dead-tuple churn expected — tune autovacuum_vacuum_scale_factor=0.05 and autovacuum_vacuum_cost_limit=1000.")
	} else if in.UpdateChurnPercent >= 8 {
		avPressure = "MEDIUM"
	}

	maxWalMB := int(math.Min(32768, math.Max(4096, math.Ceil(walGB*1024*0.25))))
	flags := map[string]string{
		"maintenance_work_mem":         "2097152", // 2 GB in KB
		"max_wal_size":                 fmt.Sprintf("%d", maxWalMB),
		"checkpoint_timeout":           "1800",
		"checkpoint_completion_target": "0.9",
		"autovacuum_vacuum_cost_limit": "1000",
		"synchronous_commit":           "off", // during initial offline load only
	}
	if in.BulkLoadMode == "copy_unlogged" {
		flags["wal_level"] = "minimal (staging) -> logical (cutover)"
	}

	return Report{
		RawDataGB:                round2(rawBytes / gb),
		HeapWithOverheadGB:       round2(heapBytes / gb),
		IndexFootprintGB:         round2(indexBytes / gb),
		TotalDiskFootprintGB:     round2(totalDiskGB),
		RecommendedDiskSizeGB:    recDiskGB,
		WALGeneratedGB:           round2(walGB),
		SustainedWALMBPerSec:     round2(sustainedWALMBs),
		PITRArchiveGB:            round2(pitrArchiveGB),
		ImmutableVaultGB:         round2(immutableVaultGB),
		EstMonthlyStorageCostUSD: round2(float64(recDiskGB) * in.StoragePricePerGBMo),
		EstMonthlyBackupCostUSD:  round2((pitrArchiveGB + immutableVaultGB) * in.BackupPricePerGBMo),
		XIDWraparoundRisk:        xidRisk,
		AutovacuumPressure:       avPressure,
		RecommendedFlags:         flags,
		Warnings:                 warnings,
	}
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

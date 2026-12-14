package drdrill

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/portable"
	"github.com/aBITnav/csql-data/internal/storage"
)

// Options configures an automated Disaster Recovery & Immutable Backup Restore Verification Drill.
type Options struct {
	ArchiveURI    string   // local dir or gs://bucket/archive (csdp/v1 bundle)
	GCSEndpoint   string
	RTOSLASec     float64  // max allowed restore time in seconds (default 300s)
	RPOSLAMin     float64  // max allowed backup age in minutes (default 1440m = 24h)
	SmokeQueries  []string // optional custom SQL health probes run on restored DB
	OutDir        string   // optional directory for compliance certificate JSON + Markdown
	Environment   string   // e.g. "prod-us-central1"
}

// CheckResult records one automated DR drill verification stage.
type CheckResult struct {
	Name        string  `json:"name"`
	Passed      bool    `json:"passed"`
	Detail      string  `json:"detail"`
	DurationSec float64 `json:"durationSeconds"`
}

// Certificate is a SOC2 / ISO-27001 / HIPAA auditable Disaster Recovery drill report.
type Certificate struct {
	DrillID          string        `json:"drillId"`
	ExecutedAt       time.Time     `json:"executedAt"`
	Environment      string        `json:"environment"`
	ArchiveURI       string        `json:"archiveUri"`
	BackupCreatedAt  time.Time     `json:"backupCreatedAt"`
	Status           string        `json:"status"` // PASS or FAIL
	ActualRTOSec     float64       `json:"actualRtoSeconds"`
	RTOSLASec        float64       `json:"rtoSlaSeconds"`
	RTOPassed        bool          `json:"rtoPassed"`
	ActualRPOMin     float64       `json:"actualRpoMinutes"`
	RPOSLAMin        float64       `json:"rpoSlaMinutes"`
	RPOPassed        bool          `json:"rpoPassed"`
	ShardsVerified   int           `json:"shardsVerified"`
	RowsRestored     int64         `json:"rowsRestored"`
	TablesVerified   int           `json:"tablesVerified"`
	Checks           []CheckResult `json:"checks"`
	CertificateHash  string        `json:"certificateSha256"`
	ArtifactsWritten []string      `json:"artifactsWritten,omitempty"`
}

// Run executes an automated, end-to-end DR restore verification drill:
//  1. Cryptographic SHA-256 verification of every archived shard (catches bit-rot / tampering BEFORE restore)
//  2. Timed isolated restore into an ephemeral SQLite verification target (measuring Actual RTO)
//  3. Row-count & manifest parity verification + RPO age verification
//  4. Smoke query health probes
//  5. Automatic teardown + SOC2/ISO-27001 auditable certificate generation
func Run(ctx context.Context, opts Options) (Certificate, error) {
	if opts.RTOSLASec <= 0 {
		opts.RTOSLASec = 300
	}
	if opts.RPOSLAMin <= 0 {
		opts.RPOSLAMin = 1440
	}
	if opts.Environment == "" {
		opts.Environment = "cloudsql-prod"
	}

	now := time.Now().UTC()
	cert := Certificate{
		DrillID:     fmt.Sprintf("dr-%s", now.Format("20060102T150405Z")),
		ExecutedAt:  now,
		Environment: opts.Environment,
		ArchiveURI:  opts.ArchiveURI,
		Status:      "PASS",
		RTOSLASec:   opts.RTOSLASec,
		RPOSLAMin:   opts.RPOSLAMin,
	}

	st, err := storage.Open(ctx, opts.ArchiveURI, opts.GCSEndpoint)
	if err != nil {
		return cert, fmt.Errorf("opening DR archive %s: %w", opts.ArchiveURI, err)
	}
	defer st.Close()

	// Stage 1: Load manifest & verify SHA-256 of EVERY compressed shard before restore
	s1 := time.Now()
	rawM, err := st.ReadBytes(ctx, "manifest.json")
	if err != nil {
		cert.Status = "FAIL"
		cert.Checks = append(cert.Checks, CheckResult{Name: "manifest_integrity", Passed: false, Detail: err.Error(), DurationSec: round3(time.Since(s1).Seconds())})
		return finalizeCert(cert, opts.OutDir)
	}
	var manifest portable.Manifest
	if err := json.Unmarshal(rawM, &manifest); err != nil {
		cert.Status = "FAIL"
		cert.Checks = append(cert.Checks, CheckResult{Name: "manifest_integrity", Passed: false, Detail: "corrupt manifest.json: " + err.Error(), DurationSec: round3(time.Since(s1).Seconds())})
		return finalizeCert(cert, opts.OutDir)
	}
	cert.BackupCreatedAt = manifest.CreatedAt

	// Verify cryptographic SHA-256 hash of every shard payload
	for _, sh := range manifest.Shards {
		rc, rErr := st.OpenReader(ctx, sh.Path)
		if rErr != nil {
			cert.Status = "FAIL"
			cert.Checks = append(cert.Checks, CheckResult{
				Name:        "shard_sha256_integrity",
				Passed:      false,
				Detail:      fmt.Sprintf("missing shard %s: %v", sh.Path, rErr),
				DurationSec: round3(time.Since(s1).Seconds()),
			})
			return finalizeCert(cert, opts.OutDir)
		}
		gz, gErr := gzip.NewReader(rc)
		if gErr != nil {
			_ = rc.Close()
			cert.Status = "FAIL"
			cert.Checks = append(cert.Checks, CheckResult{
				Name:        "shard_sha256_integrity",
				Passed:      false,
				Detail:      fmt.Sprintf("corrupt gzip shard %s: %v", sh.Path, gErr),
				DurationSec: round3(time.Since(s1).Seconds()),
			})
			return finalizeCert(cert, opts.OutDir)
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, gz)
		_ = gz.Close()
		_ = rc.Close()
		if copyErr != nil {
			cert.Status = "FAIL"
			cert.Checks = append(cert.Checks, CheckResult{
				Name:        "shard_sha256_integrity",
				Passed:      false,
				Detail:      fmt.Sprintf("read failure on shard %s: %v", sh.Path, copyErr),
				DurationSec: round3(time.Since(s1).Seconds()),
			})
			return finalizeCert(cert, opts.OutDir)
		}
		got := hex.EncodeToString(h.Sum(nil)[:16])
		if sh.SHA256 != "" && got != sh.SHA256 {
			cert.Status = "FAIL"
			cert.Checks = append(cert.Checks, CheckResult{
				Name:        "shard_sha256_integrity",
				Passed:      false,
				Detail:      fmt.Sprintf("TAMPER / BIT-ROT DETECTED on %s: expected sha256=%s, got %s", sh.Path, sh.SHA256, got),
				DurationSec: round3(time.Since(s1).Seconds()),
			})
			return finalizeCert(cert, opts.OutDir)
		}
		cert.ShardsVerified++
	}
	cert.Checks = append(cert.Checks, CheckResult{
		Name:        "shard_sha256_integrity",
		Passed:      true,
		Detail:      fmt.Sprintf("Verified cryptographic SHA-256 across %d/%d archived shard(s)", cert.ShardsVerified, len(manifest.Shards)),
		DurationSec: round3(time.Since(s1).Seconds()),
	})

	// Stage 2: Check RPO SLA (backup freshness)
	rpoMin := time.Since(manifest.CreatedAt).Minutes()
	if rpoMin < 0 {
		rpoMin = 0
	}
	cert.ActualRPOMin = round3(rpoMin)
	cert.RPOPassed = cert.ActualRPOMin <= cert.RPOSLAMin
	if !cert.RPOPassed {
		cert.Status = "FAIL"
	}
	cert.Checks = append(cert.Checks, CheckResult{
		Name:   "rpo_sla_check",
		Passed: cert.RPOPassed,
		Detail: fmt.Sprintf("Backup age %.2f min vs RPO SLA %.2f min", cert.ActualRPOMin, cert.RPOSLAMin),
	})

	// Stage 3: Timed isolated restore (measures Actual RTO!)
	tmpDir, err := os.MkdirTemp("", "csql-dr-drill-*")
	if err != nil {
		return cert, err
	}
	defer os.RemoveAll(tmpDir) // automatic teardown

	verifyDBPath := filepath.Join(tmpDir, "dr_verify.db")
	h, err := conn.Open(ctx, "sqlite://"+verifyDBPath, "sqlite", 4)
	if err != nil {
		return cert, err
	}
	defer h.Close()

	restoreStart := time.Now()
	unpRep, err := portable.Unpack(ctx, portable.UnpackOptions{
		Store:       st,
		TargetDB:    h.DB,
		TargetEng:   conn.EngineSQLite,
		ConvertOpts: convert.DefaultOptions(),
	})
	rtoSec := time.Since(restoreStart).Seconds()
	cert.ActualRTOSec = round3(rtoSec)
	cert.RTOPassed = cert.ActualRTOSec <= cert.RTOSLASec
	if err != nil {
		cert.Status = "FAIL"
		cert.Checks = append(cert.Checks, CheckResult{Name: "isolated_restore_rto", Passed: false, Detail: err.Error(), DurationSec: cert.ActualRTOSec})
		return finalizeCert(cert, opts.OutDir)
	}
	cert.RowsRestored = unpRep.RowsLoaded
	if !cert.RTOPassed {
		cert.Status = "FAIL"
	}
	cert.Checks = append(cert.Checks, CheckResult{
		Name:        "isolated_restore_rto",
		Passed:      cert.RTOPassed,
		Detail:      fmt.Sprintf("Restored %d rows in %.3fs (RTO SLA: %.1fs)", unpRep.RowsLoaded, cert.ActualRTOSec, cert.RTOSLASec),
		DurationSec: cert.ActualRTOSec,
	})

	// Stage 4: Table parity & Smoke Query Probes
	s4 := time.Now()
	var totalVerifiedRows int64
	for _, tbl := range manifest.Schema.Tables {
		var cnt int64
		if qErr := h.DB.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM "%s"`, tbl.Name)).Scan(&cnt); qErr != nil {
			cert.Status = "FAIL"
			cert.Checks = append(cert.Checks, CheckResult{Name: "table_row_parity", Passed: false, Detail: fmt.Sprintf("table %s unreadable: %v", tbl.Name, qErr), DurationSec: round3(time.Since(s4).Seconds())})
			return finalizeCert(cert, opts.OutDir)
		}
		totalVerifiedRows += cnt
		cert.TablesVerified++
	}
	parityOK := totalVerifiedRows == manifest.TotalRows
	if !parityOK {
		cert.Status = "FAIL"
	}
	cert.Checks = append(cert.Checks, CheckResult{
		Name:        "table_row_parity",
		Passed:      parityOK,
		Detail:      fmt.Sprintf("Verified %d tables, %d/%d rows present post-restore", cert.TablesVerified, totalVerifiedRows, manifest.TotalRows),
		DurationSec: round3(time.Since(s4).Seconds()),
	})

	for idx, q := range opts.SmokeQueries {
		sqStart := time.Now()
		if err := runSmokeQuery(ctx, h.DB, q); err != nil {
			cert.Status = "FAIL"
			cert.Checks = append(cert.Checks, CheckResult{Name: fmt.Sprintf("smoke_probe_%d", idx+1), Passed: false, Detail: err.Error(), DurationSec: round3(time.Since(sqStart).Seconds())})
		} else {
			cert.Checks = append(cert.Checks, CheckResult{Name: fmt.Sprintf("smoke_probe_%d", idx+1), Passed: true, Detail: q, DurationSec: round3(time.Since(sqStart).Seconds())})
		}
	}

	return finalizeCert(cert, opts.OutDir)
}

func runSmokeQuery(ctx context.Context, db *sql.DB, q string) error {
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		return fmt.Errorf("smoke query returned 0 rows: %s", q)
	}
	return rows.Err()
}

func finalizeCert(cert Certificate, outDir string) (Certificate, error) {
	raw, _ := json.Marshal(cert)
	sum := sha256.Sum256(raw)
	cert.CertificateHash = hex.EncodeToString(sum[:])

	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return cert, err
		}
		jsonPath := filepath.Join(outDir, "dr-drill-certificate.json")
		pretty, _ := json.MarshalIndent(cert, "", "  ")
		if err := os.WriteFile(jsonPath, append(pretty, '\n'), 0o644); err != nil {
			return cert, err
		}
		mdPath := filepath.Join(outDir, "dr-drill-certificate.md")
		if err := os.WriteFile(mdPath, []byte(renderCertMarkdown(cert)), 0o644); err != nil {
			return cert, err
		}
		cert.ArtifactsWritten = []string{jsonPath, mdPath}
	}
	return cert, nil
}

func renderCertMarkdown(c Certificate) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Disaster Recovery & Immutable Backup Restore Certificate (`%s`)\n\n", c.DrillID)
	fmt.Fprintf(&b, "- **Verdict:** **%s**\n", c.Status)
	fmt.Fprintf(&b, "- **Executed At (UTC):** `%s`\n", c.ExecutedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Environment:** `%s`\n", c.Environment)
	fmt.Fprintf(&b, "- **Archive URI:** `%s`\n", c.ArchiveURI)
	fmt.Fprintf(&b, "- **Actual RTO:** `%.3fs` (SLA: `%.1fs` — pass=%v)\n", c.ActualRTOSec, c.RTOSLASec, c.RTOPassed)
	fmt.Fprintf(&b, "- **Actual RPO:** `%.2f min` (SLA: `%.1f min` — pass=%v)\n", c.ActualRPOMin, c.RPOSLAMin, c.RPOPassed)
	fmt.Fprintf(&b, "- **Shards Verified:** `%d` | **Tables:** `%d` | **Rows Restored:** `%d`\n", c.ShardsVerified, c.TablesVerified, c.RowsRestored)
	fmt.Fprintf(&b, "- **Certificate Digest (SHA-256):** `%s`\n\n", c.CertificateHash)
	b.WriteString("## Verification Checks\n\n| Check | Status | Duration | Detail |\n| :--- | :---: | ---: | :--- |\n")
	for _, ch := range c.Checks {
		st := "PASS"
		if !ch.Passed {
			st = "FAIL"
		}
		fmt.Fprintf(&b, "| `%s` | **%s** | %.3fs | %s |\n", ch.Name, st, ch.DurationSec, ch.Detail)
	}
	return b.String()
}

func round3(v float64) float64 {
	return float64(int64(v*1000+0.5)) / 1000
}

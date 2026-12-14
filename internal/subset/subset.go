package subset

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/portable"
	"github.com/aBITnav/csql-data/internal/preflight"
	"github.com/aBITnav/csql-data/internal/storage"
)

// Options configures FK-consistent production subsetting and on-the-fly PII anonymization.
type Options struct {
	SourceDB   *sql.DB
	Engine     conn.Engine
	Database   string
	Store      storage.Store // destination portable bundle store (local or gs://)
	Percent    float64       // percentage of root rows to sample (1..100, default 10)
	MaskPII    bool          // deterministically anonymize PII columns in transit
	MaskJSONB  bool          // recursively scan & mask PII inside JSON/JSONB columns (enabled automatically with MaskPII)
	Sanitize   bool          // strip NUL bytes, fix invalid UTF-8, and map MySQL zero dates -> NULL
	Salt       string        // optional salt for deterministic pseudonym hashing
}

// Report summarizes the extracted subset and PII anonymization stats.
type Report struct {
	Percent          float64                 `json:"percent"`
	MaskPII          bool                    `json:"maskPii"`
	MaskJSONB        bool                    `json:"maskJsonb"`
	TotalTables      int                     `json:"totalTables"`
	TotalRows        int64                   `json:"totalRows"`
	PIICellsMasked   int64                   `json:"piiCellsMasked"`
	JSONBFieldsMasked int64                  `json:"jsonbFieldsMasked,omitempty"`
	SanitizeStats    preflight.SanitizeStats `json:"sanitizeStats,omitempty"`
	TableRowCounts   map[string]int64        `json:"tableRowCounts"`
	ManifestPath     string                  `json:"manifestPath"`
}

// Run extracts a referentially-intact (zero dangling foreign keys) percentage slice of a source
// database, optionally anonymizing PII columns deterministically, and writes a `csdp/v1` portable bundle.
func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.Percent <= 0 || opts.Percent > 100 {
		opts.Percent = 10
	}
	if opts.Salt == "" {
		opts.Salt = "csql-data-subset-v1"
	}

	ds, err := catalog.Introspect(ctx, opts.SourceDB, opts.Engine, opts.Database)
	if err != nil {
		return Report{}, fmt.Errorf("introspecting source for subset: %w", err)
	}
	sorted, _ := catalog.TopoSort(ds.Tables)
	ds.Tables = sorted

	manifest := portable.Manifest{
		FormatVersion: portable.BundleFormatVersion,
		CreatedAt:     time.Now().UTC(),
		SourceEngine:  opts.Engine,
		Database:      opts.Database,
		ShardRows:     100_000,
		TotalTables:   len(sorted),
		Schema:        ds,
	}
	if opts.MaskPII {
		opts.MaskJSONB = true
	}
	rep := Report{
		Percent:        opts.Percent,
		MaskPII:        opts.MaskPII,
		MaskJSONB:      opts.MaskJSONB,
		TotalTables:    len(sorted),
		TableRowCounts: make(map[string]int64, len(sorted)),
	}

	// Track kept PK values per parent table (lowercase table -> set of stringified PKs)
	keptPKs := make(map[string]map[string]bool, len(sorted))
	sanOpts := preflight.DefaultSanitizeOptions()

	for _, tbl := range sorted {
		manifest.LoadOrder = append(manifest.LoadOrder, tbl.Name)
		rows, piiMasked, jsonbMasked, pkSet, err := extractFilteredRows(ctx, opts.SourceDB, opts.Engine, tbl, keptPKs, opts.Percent, opts.MaskPII, opts.MaskJSONB, opts.Sanitize, sanOpts, &rep.SanitizeStats, opts.Salt)
		if err != nil {
			return rep, fmt.Errorf("subsetting table %s: %w", tbl.Name, err)
		}
		keptPKs[strings.ToLower(tbl.Name)] = pkSet
		rep.PIICellsMasked += piiMasked
		rep.JSONBFieldsMasked += jsonbMasked

		relPath := fmt.Sprintf("shards/%s/part-00000.jsonl.gz", tbl.Name)
		wc, err := opts.Store.OpenWriter(ctx, relPath)
		if err != nil {
			return rep, err
		}
		gz := gzip.NewWriter(wc)
		bw := bufio.NewWriterSize(gz, 64*1024)
		hasher := sha256.New()

		for _, rowObj := range rows {
			b, mErr := json.Marshal(rowObj)
			if mErr != nil {
				_ = gz.Close()
				_ = wc.Close()
				return rep, mErr
			}
			b = append(b, '\n')
			if _, wErr := bw.Write(b); wErr != nil {
				_ = gz.Close()
				_ = wc.Close()
				return rep, wErr
			}
			hasher.Write(b)
		}
		_ = bw.Flush()
		_ = gz.Close()
		if err := wc.Close(); err != nil {
			return rep, err
		}

		cnt := int64(len(rows))
		rep.TotalRows += cnt
		rep.TableRowCounts[tbl.Name] = cnt
		manifest.TotalRows += cnt
		manifest.Shards = append(manifest.Shards, portable.ShardMeta{
			Table:      tbl.Name,
			ShardIndex: 0,
			Path:       relPath,
			Rows:       cnt,
			SHA256:     hex.EncodeToString(hasher.Sum(nil)[:16]),
		})
	}

	rawM, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return rep, err
	}
	if err := opts.Store.WriteBytes(ctx, "manifest.json", append(rawM, '\n')); err != nil {
		return rep, err
	}
	rep.ManifestPath = opts.Store.Location("manifest.json")
	return rep, nil
}

func extractFilteredRows(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, keptParentPKs map[string]map[string]bool, percent float64, maskPII, maskJSONB, sanitize bool, sanOpts preflight.SanitizeOptions, sanStats *preflight.SanitizeStats, salt string) ([]map[string]any, int64, int64, map[string]bool, error) {
	colNames := make([]string, len(tbl.Columns))
	colIdx := make(map[string]int, len(tbl.Columns))
	for i, c := range tbl.Columns {
		colNames[i] = quoteForSubset(engine, c.Name)
		colIdx[strings.ToLower(c.Name)] = i
	}
	tblRef := quoteForSubset(engine, tbl.Name)
	if tbl.Schema != "" && engine != conn.EngineMySQL && engine != conn.EngineSQLite {
		tblRef = quoteForSubset(engine, tbl.Schema) + "." + tblRef
	}

	rows, err := db.QueryContext(ctx, fmt.Sprintf("SELECT %s FROM %s", strings.Join(colNames, ", "), tblRef))
	if err != nil {
		return nil, 0, 0, nil, err
	}
	defer rows.Close()

	rawVals := make([]any, len(tbl.Columns))
	scanArgs := make([]any, len(tbl.Columns))
	for i := range rawVals {
		scanArgs[i] = &rawVals[i]
	}

	// Determine whether this table has active parent FKs already subsetted
	var activeFKs []catalog.ForeignKey
	for _, fk := range tbl.ForeignKeys {
		if _, ok := keptParentPKs[strings.ToLower(fk.RefTable)]; ok && len(fk.Columns) > 0 {
			activeFKs = append(activeFKs, fk)
		}
	}

	pkColIdx := -1
	if len(tbl.PrimaryKey) == 1 {
		if idx, ok := colIdx[strings.ToLower(tbl.PrimaryKey[0])]; ok {
			pkColIdx = idx
		}
	}

	var kept []map[string]any
	var piiCount int64
	var jsonbCount int64
	pkSet := make(map[string]bool)
	var rowSeq int64

	for rows.Next() {
		if err := rows.Scan(scanArgs...); err != nil {
			return nil, piiCount, jsonbCount, nil, err
		}
		rowSeq++

		// Inclusion rule:
		//   - Child table with subsetted parent(s): keep row IFF every parent FK value exists in keptParentPKs!
		//   - Root table (no subsetted parents): deterministic hash/stride sampling at `percent%` (always keeping >=1 row).
		include := true
		if len(activeFKs) > 0 {
			for _, fk := range activeFKs {
				ci, ok := colIdx[strings.ToLower(fk.Columns[0])]
				if !ok {
					continue
				}
				v := rawVals[ci]
				if v == nil {
					continue // nullable FK is valid
				}
				parentSet := keptParentPKs[strings.ToLower(fk.RefTable)]
				if !parentSet[stringifyPK(v)] {
					include = false
					break
				}
			}
		} else if percent < 100 {
			key := fmt.Sprintf("%s:%d", tbl.Name, rowSeq)
			if pkColIdx >= 0 && rawVals[pkColIdx] != nil {
				key = tbl.Name + ":" + stringifyPK(rawVals[pkColIdx])
			}
			bucket := deterministicBucket100(key, salt)
			include = float64(bucket) < percent || (rowSeq == 1)
		}

		if !include {
			continue
		}

		if pkColIdx >= 0 && rawVals[pkColIdx] != nil {
			pkSet[stringifyPK(rawVals[pkColIdx])] = true
		}

		obj := make(map[string]any, len(tbl.Columns))
		for i, col := range tbl.Columns {
			v := rawVals[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			if sanitize && v != nil {
				if clean, sErr := preflight.SanitizeValue(ctx, tbl.Name, col.Name, v, sanOpts, sanStats); sErr == nil {
					v = clean
				}
			}
			if maskJSONB && v != nil {
				if s, ok := v.(string); ok {
					if maskedJSON, n, changed := pii.MaskJSONString(s, salt); changed {
						v = maskedJSON
						jsonbCount += n
						piiCount += n
						obj[col.Name] = v
						continue
					}
				}
			}
			if maskPII && v != nil {
				if anon, changed := AnonymizeCell(col.Name, v, salt); changed {
					v = anon
					piiCount++
				}
			}
			obj[col.Name] = v
		}
		kept = append(kept, obj)
	}

	return kept, piiCount, jsonbCount, pkSet, rows.Err()
}

// AnonymizeCell replaces PII column values with deterministic, format-preserving synthetic values
// so downstream staging joins, unique constraints, and analytics remain intact without exposing PII.
func AnonymizeCell(colName string, val any, salt string) (any, bool) {
	lower := strings.ToLower(strings.TrimSpace(colName))
	rawStr := fmt.Sprintf("%v", val)
	if rawStr == "" {
		return val, false
	}
	h := sha256.Sum256([]byte(salt + "|" + lower + "|" + rawStr))
	hex8 := hex.EncodeToString(h[:4])

	switch {
	case strings.Contains(lower, "email"):
		return fmt.Sprintf("anon_%s@redacted.example.com", hex8), true
	case strings.Contains(lower, "phone"), strings.Contains(lower, "mobile"), strings.Contains(lower, "tel"):
		num := (int(h[0])<<8 | int(h[1])) % 10000
		return fmt.Sprintf("+1-555-010-%04d", num), true
	case strings.Contains(lower, "ssn"), strings.Contains(lower, "tax_id"), strings.Contains(lower, "national_id"):
		return fmt.Sprintf("000-00-%04d", (int(h[0])<<8|int(h[1]))%10000), true
	case strings.Contains(lower, "card"), strings.Contains(lower, "iban"), strings.Contains(lower, "account_num"):
		return fmt.Sprintf("XXXX-XXXX-XXXX-%04d", (int(h[0])<<8|int(h[1]))%10000), true
	case strings.Contains(lower, "password"), strings.Contains(lower, "secret"), strings.Contains(lower, "token"):
		return "REDACTED_" + hex8, true
	case strings.Contains(lower, "full_name"), strings.Contains(lower, "first_name"), strings.Contains(lower, "last_name"), strings.Contains(lower, "owner_name"):
		return fmt.Sprintf("Redacted User %s", strings.ToUpper(hex8[:6])), true
	case strings.Contains(lower, "address"), strings.Contains(lower, "street"):
		return fmt.Sprintf("%d Redacted Way, Test City", (int(h[0])<<8|int(h[1]))%9000+100), true
	default:
		return val, false
	}
}

func deterministicBucket100(key, salt string) int {
	h := sha256.Sum256([]byte(salt + "|" + key))
	v := uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3])
	return int(v % 100)
}

func stringifyPK(v any) string {
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return fmt.Sprintf("%v", v)
}

func quoteForSubset(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}

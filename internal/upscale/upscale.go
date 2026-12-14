package upscale

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
)

// ColumnStats stores zero-PII statistical summaries used to synthesize planner-accurate rows at 10x..1000x scale.
type ColumnStats struct {
	Name          string    `json:"name"`
	DataType      string    `json:"dataType"`
	NullFraction  float64   `json:"nullFraction"`
	DistinctCount int64     `json:"distinctCount"`
	MinNum        float64   `json:"minNum,omitempty"`
	MaxNum        float64   `json:"maxNum,omitempty"`
	MeanNum       float64   `json:"meanNum,omitempty"`
	StdDevNum     float64   `json:"stdDevNum,omitempty"`
	MinStrLen     int       `json:"minStrLen,omitempty"`
	MaxStrLen     int       `json:"maxStrLen,omitempty"`
	TopWeights    []float64 `json:"topWeights,omitempty"` // Zipfian frequency weights (no raw PII values!)
	IsNumeric     bool      `json:"isNumeric,omitempty"`
	IsPK          bool      `json:"isPk,omitempty"`
}

// TableProfile stores zero-PII table-level distribution statistics.
type TableProfile struct {
	Name       string        `json:"name"`
	Schema     string        `json:"schema,omitempty"`
	SampleRows int64         `json:"sampleRows"`
	SourceRows int64         `json:"sourceRows"`
	PrimaryKey []string      `json:"primaryKey,omitempty"`
	ForeignKeys []catalog.ForeignKey `json:"foreignKeys,omitempty"`
	Columns    []ColumnStats `json:"columns"`
}

// Profile is a portable, zero-PII statistical fingerprint of a production database.
type Profile struct {
	FormatVersion string         `json:"formatVersion"`
	CreatedAt     time.Time      `json:"createdAt"`
	SourceEngine  conn.Engine    `json:"sourceEngine"`
	Database      string         `json:"database,omitempty"`
	Tables        []TableProfile `json:"tables"`
}

// ProfileDatabase samples a live database and produces a zero-PII statistical Profile.
func ProfileDatabase(ctx context.Context, db *sql.DB, engine conn.Engine, dbName string, sampleLimit int) (Profile, error) {
	if sampleLimit <= 0 {
		sampleLimit = 5000
	}
	ds, err := catalog.Introspect(ctx, db, engine, dbName)
	if err != nil {
		return Profile{}, fmt.Errorf("introspecting source for upscale profile: %w", err)
	}
	sorted, _ := catalog.TopoSort(ds.Tables)

	prof := Profile{
		FormatVersion: "csql-stats/v1",
		CreatedAt:     time.Now().UTC(),
		SourceEngine:  engine,
		Database:      dbName,
	}

	for _, tbl := range sorted {
		if len(tbl.Columns) == 0 {
			continue
		}
		tp := TableProfile{
			Name:        tbl.Name,
			Schema:      tbl.Schema,
			PrimaryKey:  tbl.PrimaryKey,
			ForeignKeys: tbl.ForeignKeys,
		}
		pkSet := make(map[string]bool)
		for _, p := range tbl.PrimaryKey {
			pkSet[strings.ToLower(p)] = true
		}

		tblRef := quoteUp(engine, tbl.Name)
		if tbl.Schema != "" && engine != conn.EngineMySQL && engine != conn.EngineSQLite {
			tblRef = quoteUp(engine, tbl.Schema) + "." + tblRef
		}
		_ = db.QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s", tblRef)).Scan(&tp.SourceRows)

		cols := make([]string, len(tbl.Columns))
		for i, c := range tbl.Columns {
			cols[i] = quoteUp(engine, c.Name)
		}
		q := fmt.Sprintf("SELECT %s FROM %s LIMIT %d", strings.Join(cols, ", "), tblRef, sampleLimit)
		if engine == conn.EngineSQLServer {
			q = fmt.Sprintf("SELECT TOP %d %s FROM %s", sampleLimit, strings.Join(cols, ", "), tblRef)
		}
		rows, err := db.QueryContext(ctx, q)
		if err != nil {
			return prof, fmt.Errorf("sampling %s: %w", tbl.Name, err)
		}

		nCols := len(tbl.Columns)
		nulls := make([]int64, nCols)
		freq := make([]map[string]int64, nCols)
		nums := make([][]float64, nCols)
		minLen := make([]int, nCols)
		maxLen := make([]int, nCols)
		for i := 0; i < nCols; i++ {
			freq[i] = make(map[string]int64)
			minLen[i] = math.MaxInt32
		}

		vals := make([]any, nCols)
		ptrs := make([]any, nCols)
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		var sampled int64
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				_ = rows.Close()
				return prof, err
			}
			sampled++
			for i := 0; i < nCols; i++ {
				v := vals[i]
				if v == nil {
					nulls[i]++
					continue
				}
				if f, ok := toFloat(v); ok {
					nums[i] = append(nums[i], f)
					freq[i][fmt.Sprintf("%.4g", f)]++
				} else {
					s := stringifyUp(v)
					if len(s) < minLen[i] {
						minLen[i] = len(s)
					}
					if len(s) > maxLen[i] {
						maxLen[i] = len(s)
					}
					freq[i][s]++
				}
			}
		}
		_ = rows.Close()
		tp.SampleRows = sampled

		for i, col := range tbl.Columns {
			cs := ColumnStats{
				Name:          col.Name,
				DataType:      col.RawType,
				DistinctCount: int64(len(freq[i])),
				IsPK:          pkSet[strings.ToLower(col.Name)],
			}
			if sampled > 0 {
				cs.NullFraction = round4(float64(nulls[i]) / float64(sampled))
			}
			if len(nums[i]) > 0 {
				cs.IsNumeric = true
				minV, maxV, sum := nums[i][0], nums[i][0], 0.0
				for _, x := range nums[i] {
					if x < minV {
						minV = x
					}
					if x > maxV {
						maxV = x
					}
					sum += x
				}
				mean := sum / float64(len(nums[i]))
				var sq float64
				for _, x := range nums[i] {
					d := x - mean
					sq += d * d
				}
				cs.MinNum = round4(minV)
				cs.MaxNum = round4(maxV)
				cs.MeanNum = round4(mean)
				cs.StdDevNum = round4(math.Sqrt(sq / float64(len(nums[i]))))
			} else if maxLen[i] > 0 {
				cs.MinStrLen = minLen[i]
				cs.MaxStrLen = maxLen[i]
			}
			// Extract top-8 Zipfian weights ONLY (zero raw values -> zero PII)
			nonNull := sampled - nulls[i]
			if nonNull > 0 && len(freq[i]) > 0 {
				counts := make([]int64, 0, len(freq[i]))
				for _, c := range freq[i] {
					counts = append(counts, c)
				}
				sort.Slice(counts, func(a, b int) bool { return counts[a] > counts[b] })
				topN := len(counts)
				if topN > 8 {
					topN = 8
				}
				for _, c := range counts[:topN] {
					cs.TopWeights = append(cs.TopWeights, round4(float64(c)/float64(nonNull)))
				}
			}
			tp.Columns = append(tp.Columns, cs)
		}
		prof.Tables = append(prof.Tables, tp)
	}
	return prof, nil
}

// SaveProfile writes a zero-PII statistical profile to disk.
func SaveProfile(path string, p Profile) error {
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

// LoadProfile reads a zero-PII statistical profile from disk.
func LoadProfile(path string) (Profile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, err
	}
	var p Profile
	return p, json.Unmarshal(raw, &p)
}

// GenerateOptions controls statistical upscaling into a target database.
type GenerateOptions struct {
	TargetDB    *sql.DB
	TargetEng   conn.Engine
	Profile     Profile
	ScaleFactor float64 // e.g. 10.0 for 10x source rows
	Seed        int64
}

// GenerateReport summarizes rows generated per table preserving profiled skew & NULL ratios.
type GenerateReport struct {
	ScaleFactor    float64          `json:"scaleFactor"`
	TotalRows      int64            `json:"totalRows"`
	TableRowCounts map[string]int64 `json:"tableRowCounts"`
	DurationSec    float64          `json:"durationSeconds"`
}

// Generate synthesizes FK-ordered rows matching the zero-PII Profile's NULL fractions,
// numeric Gaussian bounds, string lengths, and Zipfian hot-key skew into TargetDB.
func Generate(ctx context.Context, opts GenerateOptions) (GenerateReport, error) {
	if opts.ScaleFactor <= 0 {
		opts.ScaleFactor = 10
	}
	if opts.Seed == 0 {
		opts.Seed = 42
	}
	rng := rand.New(rand.NewSource(opts.Seed))
	start := time.Now()
	rep := GenerateReport{
		ScaleFactor:    opts.ScaleFactor,
		TableRowCounts: make(map[string]int64, len(opts.Profile.Tables)),
	}

	parentMaxPK := make(map[string]int64)

	for _, tp := range opts.Profile.Tables {
		targetRows := int64(math.Round(float64(maxInt64(tp.SourceRows, 1)) * opts.ScaleFactor))
		if targetRows < 1 {
			targetRows = 1
		}

		// Map FK column -> referenced parent table
		fkParent := make(map[string]string)
		for _, fk := range tp.ForeignKeys {
			if len(fk.Columns) > 0 && fk.RefTable != "" {
				fkParent[strings.ToLower(fk.Columns[0])] = strings.ToLower(fk.RefTable)
			}
		}

		colNames := make([]string, len(tp.Columns))
		placeholders := make([]string, len(tp.Columns))
		for i, c := range tp.Columns {
			colNames[i] = quoteUp(opts.TargetEng, c.Name)
			if opts.TargetEng == conn.EnginePostgres {
				placeholders[i] = fmt.Sprintf("$%d", i+1)
			} else if opts.TargetEng == conn.EngineSQLServer {
				placeholders[i] = fmt.Sprintf("@p%d", i+1)
			} else {
				placeholders[i] = "?"
			}
		}
		stmtSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
			quoteUp(opts.TargetEng, tp.Name), strings.Join(colNames, ", "), strings.Join(placeholders, ", "))

		tx, err := opts.TargetDB.BeginTx(ctx, nil)
		if err != nil {
			return rep, err
		}
		stmt, err := tx.PrepareContext(ctx, stmtSQL)
		if err != nil {
			_ = tx.Rollback()
			return rep, fmt.Errorf("preparing upscale insert for %s: %w", tp.Name, err)
		}

		args := make([]any, len(tp.Columns))
		for rowID := int64(1); rowID <= targetRows; rowID++ {
			for i, col := range tp.Columns {
				if col.IsPK {
					args[i] = rowID
					continue
				}
				if parentTbl, isFK := fkParent[strings.ToLower(col.Name)]; isFK {
					maxParent := parentMaxPK[parentTbl]
					if maxParent > 0 {
						// Zipfian skewed FK fan-out (realistic hot accounts/customers!)
						if len(col.TopWeights) > 0 && rng.Float64() < col.TopWeights[0] {
							args[i] = int64(1 + rng.Intn(int(minInt64(maxParent, 5))))
						} else {
							args[i] = int64(1) + rng.Int63n(maxParent)
						}
						continue
					}
				}
				if col.NullFraction > 0 && rng.Float64() < col.NullFraction {
					args[i] = nil
					continue
				}
				if col.IsNumeric {
					val := col.MeanNum + rng.NormFloat64()*maxFloat64(col.StdDevNum, 1)
					if val < col.MinNum {
						val = col.MinNum
					}
					if col.MaxNum > col.MinNum && val > col.MaxNum {
						val = col.MaxNum
					}
					if strings.Contains(strings.ToLower(col.DataType), "int") {
						args[i] = int64(math.Round(val))
					} else {
						args[i] = round4(val)
					}
				} else {
					// Preserve Zipfian cardinality skew using synthetic category buckets (zero PII!)
					bucket := pickZipfBucket(rng, col.TopWeights, maxInt64(col.DistinctCount, 10))
					targetLen := col.MinStrLen
					if col.MaxStrLen > col.MinStrLen {
						targetLen += rng.Intn(col.MaxStrLen - col.MinStrLen + 1)
					}
					s := fmt.Sprintf("syn_%s_%d", col.Name, bucket)
					if targetLen > len(s) && targetLen <= 128 {
						s += "_" + strings.Repeat("x", targetLen-len(s)-1)
					}
					args[i] = s
				}
			}
			if _, err := stmt.ExecContext(ctx, args...); err != nil {
				_ = stmt.Close()
				_ = tx.Rollback()
				return rep, fmt.Errorf("inserting upscaled row %d into %s: %w", rowID, tp.Name, err)
			}
		}
		_ = stmt.Close()
		if err := tx.Commit(); err != nil {
			return rep, err
		}

		parentMaxPK[strings.ToLower(tp.Name)] = targetRows
		rep.TableRowCounts[tp.Name] = targetRows
		rep.TotalRows += targetRows
	}

	rep.DurationSec = float64(int64(time.Since(start).Seconds()*1000+0.5)) / 1000
	return rep, nil
}

func pickZipfBucket(rng *rand.Rand, topWeights []float64, distinct int64) int64 {
	u := rng.Float64()
	cum := 0.0
	for idx, w := range topWeights {
		cum += w
		if u < cum {
			return int64(idx + 1)
		}
	}
	return int64(len(topWeights)+1) + rng.Int63n(maxInt64(distinct, 1))
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case float32:
		return float64(x), true
	case float64:
		return x, true
	default:
		return 0, false
	}
}

func stringifyUp(v any) string {
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return fmt.Sprintf("%v", v)
}

func quoteUp(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}

func round4(v float64) float64 { return math.Round(v*10000) / 10000 }
func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
func maxFloat64(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

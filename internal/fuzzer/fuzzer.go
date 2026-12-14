package fuzzer

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"math/rand"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
)

// Options configures deterministic adversarial boundary-value schema fuzzing.
type Options struct {
	DB          *sql.DB
	Engine      conn.Engine
	Database    string
	RowsPerTable int   // number of boundary/adversarial rows per table (default 25)
	Seed         int64 // deterministic seed
	StartID      int64 // starting PK offset (default 100000 to avoid colliding with seed rows)
}

// Rejection records a constraint violation intentionally triggered or encountered during fuzzing.
type Rejection struct {
	Table string `json:"table"`
	Row   int    `json:"row"`
	Error string `json:"error"`
}

// Report summarizes boundary categories exercised, rows accepted, and constraint rejections.
type Report struct {
	TablesFuzzed        int              `json:"tablesFuzzed"`
	RowsInserted        int64            `json:"rowsInserted"`
	ConstraintRejected  int64            `json:"constraintRejected"`
	CategoriesExercised []string         `json:"categoriesExercised"`
	TableCounts         map[string]int64 `json:"tableCounts"`
	RejectionsSample    []Rejection      `json:"rejectionsSample,omitempty"`
	DurationSec         float64          `json:"durationSeconds"`
}

var adversarialStrings = []string{
	"",                                      // empty string
	" ",                                     // whitespace only
	"O'Brien; -- DROP TABLE users;",         // SQL metacharacters / quotes
	"🚀🔥✨ Cloud SQL PostgreSQL",              // 4-byte UTF-8 emojis
	"東京データベーステスト",                          // CJK multibyte UTF-8
	"مرحبا بالعالم — עברית",                 // RTL Arabic + Hebrew
	`{"nested":[1,null,true,"quote\"here"]}`, // JSON-in-text payload
	"line1\nline2\ttabbed\\backslash",       // control/escape characters
	strings.Repeat("A", 120),                // long boundary string
}

var boundaryInts = []int64{0, 1, -1, 42, 255, 32767, -32768, 2147483647, -2147483648}

var boundaryFloats = []float64{0.0, 0.0001, -0.0001, 1.0, -1.0, 99999.99, 123456.789}

var boundaryTimestamps = []string{
	"1970-01-01T00:00:00Z", // Unix epoch
	"2024-02-29T23:59:59Z", // Leap day
	"2038-01-19T03:14:07Z", // Y2K38 boundary
	"2099-12-31T23:59:59Z", // Far future
}

// Run introspects DB in topological FK order and injects deterministic adversarial boundary values
// (NULLs, empty strings, UTF-8 emojis/CJK/RTL, SQL metacharacters, leap days, INT32/64 limits)
// while preserving foreign-key integrity and reporting any CHECK/UNIQUE constraint rejections.
func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.RowsPerTable <= 0 {
		opts.RowsPerTable = 25
	}
	if opts.Seed == 0 {
		opts.Seed = 2026
	}
	if opts.StartID <= 0 {
		opts.StartID = 100000
	}
	rng := rand.New(rand.NewSource(opts.Seed))
	start := time.Now()

	ds, err := catalog.Introspect(ctx, opts.DB, opts.Engine, opts.Database)
	if err != nil {
		return Report{}, fmt.Errorf("introspecting database for fuzzer: %w", err)
	}
	sorted, _ := catalog.TopoSort(ds.Tables)

	rep := Report{
		TableCounts: make(map[string]int64, len(sorted)),
	}
	cats := map[string]bool{}
	insertedPKs := make(map[string][]any, len(sorted))

	for _, tbl := range sorted {
		if strings.HasPrefix(tbl.Name, "sqlite_") || strings.HasPrefix(tbl.Name, "_csql_") || len(tbl.Columns) == 0 {
			continue
		}
		rep.TablesFuzzed++

		pkSet := make(map[string]bool)
		for _, p := range tbl.PrimaryKey {
			pkSet[strings.ToLower(p)] = true
		}
		fkParent := make(map[string]string)
		for _, fk := range tbl.ForeignKeys {
			if len(fk.Columns) > 0 && fk.RefTable != "" {
				fkParent[strings.ToLower(fk.Columns[0])] = strings.ToLower(fk.RefTable)
			}
		}

		cols := make([]string, len(tbl.Columns))
		phs := make([]string, len(tbl.Columns))
		for i, c := range tbl.Columns {
			cols[i] = quoteFuzz(opts.Engine, c.Name)
			if opts.Engine == conn.EnginePostgres {
				phs[i] = fmt.Sprintf("$%d", i+1)
			} else if opts.Engine == conn.EngineSQLServer {
				phs[i] = fmt.Sprintf("@p%d", i+1)
			} else {
				phs[i] = "?"
			}
		}
		tblRef := quoteFuzz(opts.Engine, tbl.Name)
		if tbl.Schema != "" && opts.Engine != conn.EngineMySQL && opts.Engine != conn.EngineSQLite {
			tblRef = quoteFuzz(opts.Engine, tbl.Schema) + "." + tblRef
		}
		stmtSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", tblRef, strings.Join(cols, ", "), strings.Join(phs, ", "))

		for r := 0; r < opts.RowsPerTable; r++ {
			args := make([]any, len(tbl.Columns))
			var primaryVal any
			for i, col := range tbl.Columns {
				lowCol := strings.ToLower(col.Name)
				if pkSet[lowCol] {
					v := opts.StartID + int64(r)
					if isTextType(col) {
						primaryVal = fmt.Sprintf("fuzz-pk-%d-%d", opts.Seed, v)
					} else {
						primaryVal = v
					}
					args[i] = primaryVal
					continue
				}
				if parentTbl, isFK := fkParent[lowCol]; isFK {
					pks := insertedPKs[parentTbl]
					if col.Nullable && r%5 == 0 {
						args[i] = nil
						cats["nullable_fk"] = true
					} else if len(pks) > 0 {
						args[i] = pks[rng.Intn(len(pks))]
					} else {
						args[i] = opts.StartID
					}
					continue
				}
				args[i] = generateAdversarialValue(col, r, rng, cats)
			}

			if _, execErr := opts.DB.ExecContext(ctx, stmtSQL, args...); execErr != nil {
				rep.ConstraintRejected++
				if len(rep.RejectionsSample) < 20 {
					rep.RejectionsSample = append(rep.RejectionsSample, Rejection{
						Table: tbl.Name,
						Row:   r,
						Error: execErr.Error(),
					})
				}
				continue
			}
			rep.RowsInserted++
			rep.TableCounts[tbl.Name]++
			if primaryVal != nil {
				insertedPKs[strings.ToLower(tbl.Name)] = append(insertedPKs[strings.ToLower(tbl.Name)], primaryVal)
			}
		}
	}

	for c := range cats {
		rep.CategoriesExercised = append(rep.CategoriesExercised, c)
	}
	rep.DurationSec = math.Round(time.Since(start).Seconds()*1000) / 1000
	return rep, nil
}

func generateAdversarialValue(col catalog.Column, rowIdx int, rng *rand.Rand, cats map[string]bool) any {
	// Exercise explicit NULL on nullable columns every 4th row
	if col.Nullable && rowIdx%4 == 0 {
		cats["explicit_null"] = true
		return nil
	}

	lowType := strings.ToLower(col.RawType + " " + col.DataType)
	lowName := strings.ToLower(col.Name)

	switch {
	case strings.Contains(lowType, "bool") || lowType == "bit":
		cats["boolean_edges"] = true
		return rowIdx%2 == 0

	case strings.Contains(lowType, "int"):
		cats["integer_boundaries"] = true
		return boundaryInts[rowIdx%len(boundaryInts)]

	case strings.Contains(lowType, "real") || strings.Contains(lowType, "float") || strings.Contains(lowType, "doub") || strings.Contains(lowType, "dec") || strings.Contains(lowType, "num"):
		cats["decimal_precision_edges"] = true
		return boundaryFloats[rowIdx%len(boundaryFloats)]

	case strings.Contains(lowType, "json") || strings.Contains(lowName, "json") || strings.Contains(lowName, "meta"):
		cats["json_edge_payloads"] = true
		payloads := []string{`{}`, `[]`, `{"k":null,"arr":[0,-1,"🚀"]}`, `{"sql":"'; DROP TABLE x; --"}`}
		return payloads[rowIdx%len(payloads)]

	case strings.Contains(lowType, "date") || strings.Contains(lowType, "time") || strings.HasSuffix(lowName, "_at"):
		cats["timestamp_leap_and_epoch"] = true
		return boundaryTimestamps[rowIdx%len(boundaryTimestamps)]

	case strings.Contains(lowType, "blob") || strings.Contains(lowType, "bytea") || strings.Contains(lowType, "binary"):
		cats["binary_payloads"] = true
		return []byte{0x01, 0x02, 0xFE, 0xFF, byte(rowIdx % 256)}

	default:
		// Text / VARCHAR — preserve uniqueness on email/unique-looking columns while injecting UTF-8/SQL edges
		if strings.Contains(lowName, "email") {
			cats["email_edge_cases"] = true
			return fmt.Sprintf("fuzz.user+%d_%d@sub.example.com", rowIdx, rng.Intn(99999))
		}
		s := adversarialStrings[rowIdx%len(adversarialStrings)]
		if strings.Contains(s, "🚀") || strings.Contains(s, "東京") || strings.Contains(s, "مرحبا") {
			cats["utf8_emoji_cjk_rtl"] = true
		} else if strings.Contains(s, "DROP TABLE") {
			cats["sql_metacharacters"] = true
		} else if s == "" || s == " " {
			cats["empty_and_whitespace"] = true
		} else {
			cats["string_length_and_escapes"] = true
		}
		if col.Length > 0 && len(s) > col.Length {
			s = s[:col.Length]
		}
		return s
	}
}

func isTextType(col catalog.Column) bool {
	low := strings.ToLower(col.RawType + " " + col.DataType)
	return strings.Contains(low, "char") || strings.Contains(low, "text") || strings.Contains(low, "uuid")
}

func quoteFuzz(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}

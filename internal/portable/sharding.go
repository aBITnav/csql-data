package portable

import (
	"fmt"
	"strings"

	"github.com/aBITnav/csql-data/internal/conn"
)

// UUIDRange represents a lock-free hex-prefix shard over a UUID primary key (`[Start, End)`).
type UUIDRange struct {
	Index  int    `json:"index"`
	Prefix string `json:"prefix"`
	Start  string `json:"start"`
	End    string `json:"end"` // empty on final shard (inclusive up to ffffffff-...)
}

// BuildUUIDPrefixShards splits the full 128-bit UUID keyspace evenly into 16 (depth=1) or
// 256 (depth=2) non-overlapping hex ranges for high-concurrency parallel scans without OFFSET.
func BuildUUIDPrefixShards(depth int) []UUIDRange {
	if depth <= 1 {
		const hexDigits = "0123456789abcdef"
		out := make([]UUIDRange, 0, 16)
		for i := 0; i < 16; i++ {
			pfx := string(hexDigits[i])
			start := pfx + "0000000-0000-0000-0000-000000000000"
			end := ""
			if i < 15 {
				end = string(hexDigits[i+1]) + "0000000-0000-0000-0000-000000000000"
			}
			out = append(out, UUIDRange{Index: i, Prefix: pfx, Start: start, End: end})
		}
		return out
	}

	out := make([]UUIDRange, 0, 256)
	for i := 0; i < 256; i++ {
		pfx := fmt.Sprintf("%02x", i)
		start := pfx + "000000-0000-0000-0000-000000000000"
		end := ""
		if i < 255 {
			end = fmt.Sprintf("%02x000000-0000-0000-0000-000000000000", i+1)
		}
		out = append(out, UUIDRange{Index: i, Prefix: pfx, Start: start, End: end})
	}
	return out
}

// UUIDRangeWhere builds the SQL WHERE predicate for one UUIDRange shard.
func UUIDRangeWhere(engine conn.Engine, pkCol string, r UUIDRange) string {
	qCol := quoteIdent(engine, pkCol)
	if r.End == "" {
		return fmt.Sprintf("%s >= '%s'", qCol, r.Start)
	}
	return fmt.Sprintf("%s >= '%s' AND %s < '%s'", qCol, r.Start, qCol, r.End)
}

// BuildCompositeCursorPredicate builds a zero-OFFSET keyset pagination WHERE predicate for
// composite Primary Keys `(k1, k2, ...) > (v1, v2, ...)`.
// Uses native row-value tuples on PostgreSQL & MySQL, and expanded disjunctive normal form
// `(k1 > v1) OR (k1 = v1 AND k2 > v2)` on SQL Server & SQLite!
func BuildCompositeCursorPredicate(engine conn.Engine, pkCols []string, lastVals []any) (string, []any, error) {
	if len(pkCols) == 0 || len(pkCols) != len(lastVals) {
		return "", nil, fmt.Errorf("pkCols (%d) and lastVals (%d) must be non-empty and equal length", len(pkCols), len(lastVals))
	}

	// Native SQL tuple comparison for PostgreSQL & MySQL
	if engine == conn.EnginePostgres || engine == conn.EngineMySQL {
		cols := make([]string, len(pkCols))
		phs := make([]string, len(pkCols))
		for i, c := range pkCols {
			cols[i] = quoteIdent(engine, c)
			if engine == conn.EnginePostgres {
				phs[i] = fmt.Sprintf("$%d", i+1)
			} else {
				phs[i] = "?"
			}
		}
		return fmt.Sprintf("(%s) > (%s)", strings.Join(cols, ", "), strings.Join(phs, ", ")), append([]any(nil), lastVals...), nil
	}

	// Expanded disjunctive form for SQL Server (@p1) and SQLite (?)
	var clauses []string
	var args []any
	paramNum := 1
	ph := func() string {
		if engine == conn.EngineSQLServer {
			s := fmt.Sprintf("@p%d", paramNum)
			paramNum++
			return s
		}
		return "?"
	}

	for i := 0; i < len(pkCols); i++ {
		var parts []string
		for j := 0; j < i; j++ {
			parts = append(parts, fmt.Sprintf("%s = %s", quoteIdent(engine, pkCols[j]), ph()))
			args = append(args, lastVals[j])
		}
		parts = append(parts, fmt.Sprintf("%s > %s", quoteIdent(engine, pkCols[i]), ph()))
		args = append(args, lastVals[i])
		clauses = append(clauses, "("+strings.Join(parts, " AND ")+")")
	}
	return "(" + strings.Join(clauses, " OR ") + ")", args, nil
}

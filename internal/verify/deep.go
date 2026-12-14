package verify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/transfer"
)

// DeepTableReport captures exact row-level hash parity & auto-repair stats for one table.
type DeepTableReport struct {
	SourceTable     string   `json:"sourceTable"`
	TargetTable     string   `json:"targetTable"`
	SourceRows      int64    `json:"sourceRows"`
	TargetRows      int64    `json:"targetRows"`
	Matched         bool     `json:"matched"`
	MissingInTarget []string `json:"missingInTarget,omitempty"`
	ExtraInTarget   []string `json:"extraInTarget,omitempty"`
	MismatchedKeys  []string `json:"mismatchedKeys,omitempty"`
	RepairedRows    int64    `json:"repairedRows,omitempty"`
}

// DeepReport aggregates row-hash verification across all tables.
type DeepReport struct {
	AllMatched   bool              `json:"allMatched"`
	TotalRepaired int64            `json:"totalRepaired,omitempty"`
	Tables       []DeepTableReport `json:"tables"`
}

// DeepOptions configures row-by-row PK hash diffing and optional automatic drift repair.
type DeepOptions struct {
	SourceDB    *sql.DB
	SourceEng   conn.Engine
	TargetDB    *sql.DB
	TargetEng   conn.Engine
	Tables      []catalog.Table
	ConvertOpts convert.Options
	Repair      bool // automatically upsert missing & mismatched rows from source -> target
	MaxDiffList int  // cap reported drifted PK samples per table (default 50)
}

// RunDeep performs deterministic SHA-256 row-hash diffing keyed by Primary Key across source & target,
// pinpointing exact missing, extra, and mutated rows and optionally repairing them in place.
func RunDeep(ctx context.Context, opts DeepOptions) (DeepReport, error) {
	if opts.MaxDiffList <= 0 {
		opts.MaxDiffList = 50
	}
	rep := DeepReport{AllMatched: true}
	sorted, _ := catalog.TopoSort(opts.Tables)

	for _, tbl := range sorted {
		tr, err := verifyOneTable(ctx, tbl, opts)
		if err != nil {
			return rep, fmt.Errorf("deep verifying table %s: %w", tbl.Name, err)
		}
		if !tr.Matched {
			rep.AllMatched = false
		}
		rep.TotalRepaired += tr.RepairedRows
		rep.Tables = append(rep.Tables, tr)
	}
	return rep, nil
}

func verifyOneTable(ctx context.Context, tbl catalog.Table, opts DeepOptions) (DeepTableReport, error) {
	tgtTableName := tbl.Name
	if opts.TargetEng == conn.EnginePostgres && opts.SourceEng != conn.EnginePostgres {
		tgtTableName = convert.NormalizeIdent(tbl.Name, opts.ConvertOpts.PreserveSourceCase)
	}

	tr := DeepTableReport{
		SourceTable: tbl.Name,
		TargetTable: tgtTableName,
		Matched:     true,
	}

	srcHashes, srcRowsByPK, err := loadRowHashes(ctx, opts.SourceDB, opts.SourceEng, tbl, tbl.Name, false, opts.ConvertOpts)
	if err != nil {
		return tr, fmt.Errorf("reading source hashes: %w", err)
	}
	tgtHashes, _, err := loadRowHashes(ctx, opts.TargetDB, opts.TargetEng, tbl, tgtTableName, opts.TargetEng == conn.EnginePostgres && opts.SourceEng != conn.EnginePostgres, opts.ConvertOpts)
	if err != nil {
		return tr, fmt.Errorf("reading target hashes: %w", err)
	}

	tr.SourceRows = int64(len(srcHashes))
	tr.TargetRows = int64(len(tgtHashes))

	var toRepair [][]any
	for pk, sHash := range srcHashes {
		tHash, exists := tgtHashes[pk]
		if !exists {
			tr.Matched = false
			if len(tr.MissingInTarget) < opts.MaxDiffList {
				tr.MissingInTarget = append(tr.MissingInTarget, pk)
			}
			if opts.Repair {
				toRepair = append(toRepair, srcRowsByPK[pk])
			}
		} else if tHash != sHash {
			tr.Matched = false
			if len(tr.MismatchedKeys) < opts.MaxDiffList {
				tr.MismatchedKeys = append(tr.MismatchedKeys, pk)
			}
			if opts.Repair {
				toRepair = append(toRepair, srcRowsByPK[pk])
			}
		}
	}
	for pk := range tgtHashes {
		if _, exists := srcHashes[pk]; !exists {
			tr.Matched = false
			if len(tr.ExtraInTarget) < opts.MaxDiffList {
				tr.ExtraInTarget = append(tr.ExtraInTarget, pk)
			}
		}
	}

	if opts.Repair && len(toRepair) > 0 && len(tbl.PrimaryKey) > 0 {
		repaired, err := upsertRepairRows(ctx, opts.TargetDB, opts.TargetEng, tbl, tgtTableName, toRepair, opts.SourceEng, opts.ConvertOpts)
		if err != nil {
			return tr, fmt.Errorf("repairing %d drifted rows in %s: %w", len(toRepair), tgtTableName, err)
		}
		tr.RepairedRows = repaired
		if len(tr.ExtraInTarget) == 0 {
			tr.Matched = true
			tr.MissingInTarget = nil
			tr.MismatchedKeys = nil
			tr.TargetRows = tr.SourceRows
		}
	}

	return tr, nil
}

func loadRowHashes(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, actualTblName string, normalizeCols bool, cOpts convert.Options) (map[string]string, map[string][]any, error) {
	colExprs := make([]string, len(tbl.Columns))
	pkIdx := 0
	for i, c := range tbl.Columns {
		name := c.Name
		if normalizeCols {
			name = convert.NormalizeIdent(name, cOpts.PreserveSourceCase)
		}
		colExprs[i] = quoteVerifyIdent(engine, name)
		if len(tbl.PrimaryKey) > 0 && strings.EqualFold(c.Name, tbl.PrimaryKey[0]) {
			pkIdx = i
		}
	}

	tblRef := quoteVerifyIdent(engine, actualTblName)
	if engine == conn.EnginePostgres {
		sch := cOpts.TargetSchema
		if sch == "" {
			sch = "public"
		}
		tblRef = quoteVerifyIdent(engine, sch) + "." + tblRef
	} else if tbl.Schema != "" && engine != conn.EngineMySQL && engine != conn.EngineSQLite {
		tblRef = quoteVerifyIdent(engine, tbl.Schema) + "." + tblRef
	}

	rows, err := db.QueryContext(ctx, fmt.Sprintf("SELECT %s FROM %s", strings.Join(colExprs, ", "), tblRef))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	rawVals := make([]any, len(tbl.Columns))
	scanArgs := make([]any, len(tbl.Columns))
	for i := range rawVals {
		scanArgs[i] = &rawVals[i]
	}

	hashes := make(map[string]string)
	byPK := make(map[string][]any)
	var seq int64

	for rows.Next() {
		if err := rows.Scan(scanArgs...); err != nil {
			return nil, nil, err
		}
		seq++
		rowCopy := make([]any, len(tbl.Columns))
		h := sha256.New()
		for i, v := range rawVals {
			if b, ok := v.([]byte); ok {
				cp := make([]byte, len(b))
				copy(cp, b)
				rowCopy[i] = cp
			} else {
				rowCopy[i] = v
			}
			h.Write([]byte(transfer.FormatValue(rowCopy[i])))
			h.Write([]byte{'|'})
		}
		pkKey := fmt.Sprintf("row#%d", seq)
		if pkIdx < len(rowCopy) && rowCopy[pkIdx] != nil {
			pkKey = transfer.FormatValue(rowCopy[pkIdx])
		}
		hashes[pkKey] = hex.EncodeToString(h.Sum(nil)[:12])
		byPK[pkKey] = rowCopy
	}
	return hashes, byPK, rows.Err()
}

func upsertRepairRows(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, actualTblName string, rows [][]any, srcEng conn.Engine, cOpts convert.Options) (int64, error) {
	normalize := engine == conn.EnginePostgres && srcEng != conn.EnginePostgres
	cols := make([]string, len(tbl.Columns))
	qCols := make([]string, len(tbl.Columns))
	for i, c := range tbl.Columns {
		name := c.Name
		if normalize {
			name = convert.NormalizeIdent(name, cOpts.PreserveSourceCase)
		}
		cols[i] = name
		qCols[i] = quoteVerifyIdent(engine, name)
	}
	pkCols := make([]string, len(tbl.PrimaryKey))
	for i, pk := range tbl.PrimaryKey {
		name := pk
		if normalize {
			name = convert.NormalizeIdent(name, cOpts.PreserveSourceCase)
		}
		pkCols[i] = quoteVerifyIdent(engine, name)
	}

	tblRef := quoteVerifyIdent(engine, actualTblName)
	if engine == conn.EnginePostgres {
		sch := cOpts.TargetSchema
		if sch == "" {
			sch = "public"
		}
		tblRef = quoteVerifyIdent(engine, sch) + "." + tblRef
	}

	phs := make([]string, len(cols))
	var updates []string
	for i := range cols {
		if engine == conn.EnginePostgres {
			phs[i] = fmt.Sprintf("$%d", i+1)
		} else {
			phs[i] = "?"
		}
		updates = append(updates, fmt.Sprintf("%s = excluded.%s", qCols[i], qCols[i]))
	}
	stmt := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (%s) DO UPDATE SET %s",
		tblRef, strings.Join(qCols, ", "), strings.Join(phs, ", "), strings.Join(pkCols, ", "), strings.Join(updates, ", "))

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var count int64
	for _, r := range rows {
		args := make([]any, len(cols))
		for i := range cols {
			v := r[i]
			if engine == conn.EnginePostgres {
				v = convert.SanitizeValue(srcEng, tbl.Columns[i], v, cOpts)
			}
			args[i] = v
		}
		if _, err := tx.ExecContext(ctx, stmt, args...); err != nil {
			return count, err
		}
		count++
	}
	return count, tx.Commit()
}

func quoteVerifyIdent(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}

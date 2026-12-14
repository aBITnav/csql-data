package cdc

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
)

// EventOp identifies an engine-native CDC row mutation operation (captures hard DELETEs too).
type EventOp string

const (
	OpInsert EventOp = "INSERT"
	OpUpdate EventOp = "UPDATE"
	OpDelete EventOp = "DELETE"
)

// ChangeEvent is the canonical engine-independent CDC event produced by PostgreSQL `pgoutput`,
// MySQL Row-Based Binlog decoders, or trigger-based CDC capture tables.
type ChangeEvent struct {
	Seq        int64          `json:"seq"`
	LSN        string         `json:"lsn,omitempty"`
	BinlogFile string         `json:"binlogFile,omitempty"`
	BinlogPos  uint64         `json:"binlogPos,omitempty"`
	Table      string         `json:"table"`
	Op         EventOp        `json:"op"`
	PK         map[string]any `json:"pk"`
	After      map[string]any `json:"after,omitempty"`
}

// PGOutputRelation caches a PostgreSQL logical decoding Relation ('R') message column layout.
type PGOutputRelation struct {
	RelID   uint32
	Schema  string
	Name    string
	Columns []string
}

// DecodePGOutputMessage parses a raw PostgreSQL `pgoutput` logical replication binary message
// ('R' Relation, 'I' Insert, 'U' Update, 'D' Delete) into a canonical ChangeEvent.
func DecodePGOutputMessage(msg []byte, relations map[uint32]PGOutputRelation) (*ChangeEvent, error) {
	if len(msg) == 0 {
		return nil, fmt.Errorf("empty pgoutput message")
	}
	r := bytes.NewReader(msg)
	msgType, err := r.ReadByte()
	if err != nil {
		return nil, err
	}

	switch msgType {
	case 'R': // Relation metadata
		var relID uint32
		if err := binary.Read(r, binary.BigEndian, &relID); err != nil {
			return nil, err
		}
		schema, err := readCString(r)
		if err != nil {
			return nil, err
		}
		name, err := readCString(r)
		if err != nil {
			return nil, err
		}
		_, _ = r.ReadByte() // replica identity
		var nCols uint16
		if err := binary.Read(r, binary.BigEndian, &nCols); err != nil {
			return nil, err
		}
		cols := make([]string, 0, nCols)
		for i := 0; i < int(nCols); i++ {
			_, _ = r.ReadByte() // flags
			colName, err := readCString(r)
			if err != nil {
				return nil, err
			}
			var typeOID, typeMod uint32
			_ = binary.Read(r, binary.BigEndian, &typeOID)
			_ = binary.Read(r, binary.BigEndian, &typeMod)
			cols = append(cols, colName)
		}
		relations[relID] = PGOutputRelation{RelID: relID, Schema: schema, Name: name, Columns: cols}
		return nil, nil

	case 'I', 'U', 'D':
		var relID uint32
		if err := binary.Read(r, binary.BigEndian, &relID); err != nil {
			return nil, err
		}
		rel, ok := relations[relID]
		if !ok {
			return nil, fmt.Errorf("unknown pgoutput relation id %d", relID)
		}
		tupleTag, err := r.ReadByte() // 'N' new tuple, 'K' key tuple, 'O' old tuple
		if err != nil {
			return nil, err
		}
		vals, err := readPGOutputTuple(r, rel.Columns)
		if err != nil {
			return nil, err
		}
		ev := &ChangeEvent{Table: rel.Name}
		switch msgType {
		case 'I':
			ev.Op = OpInsert
			ev.After = vals
		case 'U':
			ev.Op = OpUpdate
			if tupleTag == 'K' || tupleTag == 'O' {
				ev.PK = vals
				if nextTag, nErr := r.ReadByte(); nErr == nil && nextTag == 'N' {
					afterVals, aErr := readPGOutputTuple(r, rel.Columns)
					if aErr != nil {
						return nil, aErr
					}
					ev.After = afterVals
				}
			} else {
				ev.After = vals
			}
		case 'D':
			ev.Op = OpDelete
			ev.PK = vals
		}
		return ev, nil

	default:
		return nil, nil // Begin ('B'), Commit ('C'), Truncate ('T'), etc.
	}
}

func readPGOutputTuple(r *bytes.Reader, cols []string) (map[string]any, error) {
	var nCols uint16
	if err := binary.Read(r, binary.BigEndian, &nCols); err != nil {
		return nil, err
	}
	out := make(map[string]any, nCols)
	for i := 0; i < int(nCols); i++ {
		colName := fmt.Sprintf("col_%d", i)
		if i < len(cols) {
			colName = cols[i]
		}
		kind, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		switch kind {
		case 'n': // SQL NULL
			out[colName] = nil
		case 'u': // unchanged TOAST
			continue
		case 't': // text value
			var length uint32
			if err := binary.Read(r, binary.BigEndian, &length); err != nil {
				return nil, err
			}
			buf := make([]byte, length)
			if _, err := r.Read(buf); err != nil {
				return nil, err
			}
			out[colName] = string(buf)
		}
	}
	return out, nil
}

func readCString(r *bytes.Reader) (string, error) {
	var buf []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == 0 {
			return string(buf), nil
		}
		buf = append(buf, b)
	}
}

// InstallSQLiteCDCTriggers attaches lightweight INSERT/UPDATE/DELETE capture triggers to a table
// writing into `_csql_cdc_log` so hard DELETEs and non-watermark UPDATEs are captured without altering table schemas.
func InstallSQLiteCDCTriggers(ctx context.Context, db *sql.DB, tbl catalog.Table) error {
	if len(tbl.PrimaryKey) == 0 {
		return fmt.Errorf("table %s requires a primary key for CDC capture", tbl.Name)
	}
	_, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS _csql_cdc_log (
			seq INTEGER PRIMARY KEY AUTOINCREMENT,
			tbl TEXT NOT NULL,
			op TEXT NOT NULL,
			pk_json TEXT NOT NULL,
			after_json TEXT
		)`)
	if err != nil {
		return err
	}

	pkCol := tbl.PrimaryKey[0]
	var newPairs []string
	for _, c := range tbl.Columns {
		newPairs = append(newPairs, fmt.Sprintf("'%s', NEW.%q", c.Name, c.Name))
	}
	afterExpr := fmt.Sprintf("json_object(%s)", strings.Join(newPairs, ", "))
	newPKExpr := fmt.Sprintf("json_object('%s', NEW.%q)", pkCol, pkCol)
	oldPKExpr := fmt.Sprintf("json_object('%s', OLD.%q)", pkCol, pkCol)

	triggers := []string{
		fmt.Sprintf(`CREATE TRIGGER IF NOT EXISTS _csql_cdc_ins_%s AFTER INSERT ON %q BEGIN
			INSERT INTO _csql_cdc_log (tbl, op, pk_json, after_json) VALUES ('%s', 'INSERT', %s, %s);
		END`, tbl.Name, tbl.Name, tbl.Name, newPKExpr, afterExpr),
		fmt.Sprintf(`CREATE TRIGGER IF NOT EXISTS _csql_cdc_upd_%s AFTER UPDATE ON %q BEGIN
			INSERT INTO _csql_cdc_log (tbl, op, pk_json, after_json) VALUES ('%s', 'UPDATE', %s, %s);
		END`, tbl.Name, tbl.Name, tbl.Name, newPKExpr, afterExpr),
		fmt.Sprintf(`CREATE TRIGGER IF NOT EXISTS _csql_cdc_del_%s AFTER DELETE ON %q BEGIN
			INSERT INTO _csql_cdc_log (tbl, op, pk_json, after_json) VALUES ('%s', 'DELETE', %s, NULL);
		END`, tbl.Name, tbl.Name, tbl.Name, oldPKExpr),
	}
	for _, trig := range triggers {
		if _, err := db.ExecContext(ctx, trig); err != nil {
			return fmt.Errorf("installing CDC trigger on %s: %w", tbl.Name, err)
		}
	}
	return nil
}

// ReadSQLiteCDCEvents reads captured INSERT/UPDATE/DELETE events after `afterSeq`.
func ReadSQLiteCDCEvents(ctx context.Context, db *sql.DB, afterSeq int64) ([]ChangeEvent, error) {
	rows, err := db.QueryContext(ctx, `SELECT seq, tbl, op, pk_json, COALESCE(after_json, '') FROM _csql_cdc_log WHERE seq > ? ORDER BY seq ASC`, afterSeq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []ChangeEvent
	for rows.Next() {
		var ev ChangeEvent
		var opStr, pkJSON, afterJSON string
		if err := rows.Scan(&ev.Seq, &ev.Table, &opStr, &pkJSON, &afterJSON); err != nil {
			return nil, err
		}
		ev.Op = EventOp(opStr)
		_ = json.Unmarshal([]byte(pkJSON), &ev.PK)
		if afterJSON != "" {
			_ = json.Unmarshal([]byte(afterJSON), &ev.After)
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

// ApplyChangeEvents replays a stream of INSERT/UPDATE/DELETE ChangeEvents idempotently onto TargetDB,
// including hard DELETE propagation!
func ApplyChangeEvents(ctx context.Context, targetDB *sql.DB, targetEng conn.Engine, events []ChangeEvent) (inserts, updates, deletes int64, err error) {
	for _, ev := range events {
		switch ev.Op {
		case OpDelete:
			if len(ev.PK) == 0 {
				continue
			}
			var conds []string
			var args []any
			idx := 1
			for k, v := range ev.PK {
				conds = append(conds, fmt.Sprintf("%s = %s", quoteCDC(targetEng, k), placeholderCDC(targetEng, idx)))
				args = append(args, v)
				idx++
			}
			q := fmt.Sprintf("DELETE FROM %s WHERE %s", quoteCDC(targetEng, ev.Table), strings.Join(conds, " AND "))
			if _, err = targetDB.ExecContext(ctx, q, args...); err != nil {
				return inserts, updates, deletes, fmt.Errorf("applying CDC DELETE on %s: %w", ev.Table, err)
			}
			deletes++

		case OpInsert, OpUpdate:
			if len(ev.After) == 0 {
				continue
			}
			cols := make([]string, 0, len(ev.After))
			vals := make([]any, 0, len(ev.After))
			phs := make([]string, 0, len(ev.After))
			idx := 1
			for k, v := range ev.After {
				cols = append(cols, quoteCDC(targetEng, k))
				vals = append(vals, v)
				phs = append(phs, placeholderCDC(targetEng, idx))
				idx++
			}
			var pkCols []string
			for k := range ev.PK {
				pkCols = append(pkCols, quoteCDC(targetEng, k))
			}
			if len(pkCols) == 0 {
				pkCols = []string{cols[0]}
			}
			var updatesSet []string
			for _, c := range cols {
				updatesSet = append(updatesSet, fmt.Sprintf("%s = excluded.%s", c, c))
			}
			q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (%s) DO UPDATE SET %s",
				quoteCDC(targetEng, ev.Table), strings.Join(cols, ", "), strings.Join(phs, ", "),
				strings.Join(pkCols, ", "), strings.Join(updatesSet, ", "))
			if _, err = targetDB.ExecContext(ctx, q, vals...); err != nil {
				return inserts, updates, deletes, fmt.Errorf("applying CDC %s on %s: %w", ev.Op, ev.Table, err)
			}
			if ev.Op == OpInsert {
				inserts++
			} else {
				updates++
			}
		}
	}
	return inserts, updates, deletes, nil
}

func placeholderCDC(engine conn.Engine, idx int) string {
	switch engine {
	case conn.EnginePostgres:
		return fmt.Sprintf("$%d", idx)
	case conn.EngineSQLServer:
		return fmt.Sprintf("@p%d", idx)
	default:
		return "?"
	}
}

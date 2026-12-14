package transfer

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// PGCopyBatchWriter uses PostgreSQL's native wire-protocol `COPY FROM STDIN` via pgx/v5
// (5-10x faster than multi-row parameterized INSERT for multi-hundred-GB / Multi-TB loads),
// with automatic graceful fallback to SQLBatchWriter if the underlying driver is not pgx.
type PGCopyBatchWriter struct {
	DB               *sql.DB
	NormalizePGNames bool
	PreserveCase     bool
	FastLoadSession  bool // sets synchronous_commit = off per COPY session
	Fallback         *SQLBatchWriter
}

// WriteBatch streams rows over PostgreSQL COPY FROM STDIN (or falls back to batched INSERT).
func (w *PGCopyBatchWriter) WriteBatch(ctx context.Context, tbl catalog.Table, rows [][]any) error {
	if len(rows) == 0 {
		return nil
	}

	cols := make([]string, len(tbl.Columns))
	for i, c := range tbl.Columns {
		if w.NormalizePGNames {
			cols[i] = convert.NormalizeIdent(c.Name, w.PreserveCase)
		} else {
			cols[i] = c.Name
		}
	}
	tblName := tbl.Name
	schName := tbl.Schema
	if w.NormalizePGNames {
		tblName = convert.NormalizeIdent(tbl.Name, w.PreserveCase)
		if schName == "" || strings.EqualFold(schName, "dbo") || strings.EqualFold(schName, "main") {
			schName = "public"
		} else {
			schName = convert.NormalizeIdent(schName, w.PreserveCase)
		}
	}
	if schName == "" {
		schName = "public"
	}

	sqlConn, err := w.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer sqlConn.Close()

	usedCopy := false
	var copyErr error
	rawErr := sqlConn.Raw(func(driverConn any) error {
		pgxStdConn, ok := driverConn.(*stdlib.Conn)
		if !ok {
			return nil // non-pgx driver (e.g. SQLite in tests) -> trigger fallback
		}
		usedCopy = true
		pgxConn := pgxStdConn.Conn()
		if w.FastLoadSession {
			_, _ = pgxConn.Exec(ctx, "SET synchronous_commit = off")
		}
		ident := pgx.Identifier{schName, tblName}
		_, copyErr = pgxConn.CopyFrom(ctx, ident, cols, pgx.CopyFromRows(rows))
		return nil
	})
	if rawErr != nil {
		return rawErr
	}
	if usedCopy {
		if copyErr != nil {
			return fmt.Errorf("pgx CopyFrom %s.%s: %w", schName, tblName, copyErr)
		}
		return nil
	}

	fb := w.Fallback
	if fb == nil {
		fb = &SQLBatchWriter{
			DB:               w.DB,
			Engine:           conn.EnginePostgres,
			NormalizePGNames: w.NormalizePGNames,
			PreserveCase:     w.PreserveCase,
		}
	}
	return fb.WriteBatch(ctx, tbl, rows)
}

// FastLoadPrepSQL emits optional PostgreSQL UNLOGGED staging DDL before massive bulk loads.
func FastLoadPrepSQL(schemaName, tableName string, unlogged bool) string {
	qual := convert.QuotePGIdent(schemaName) + "." + convert.QuotePGIdent(tableName)
	if unlogged {
		return fmt.Sprintf("ALTER TABLE %s SET UNLOGGED;", qual)
	}
	return fmt.Sprintf("ALTER TABLE %s SET LOGGED;", qual)
}

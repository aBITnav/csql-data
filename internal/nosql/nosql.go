package nosql

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/pii"
)

// SourceFormat identifies the NoSQL export dialect.
type SourceFormat string

const (
	FormatAuto     SourceFormat = "auto"
	FormatMongo    SourceFormat = "mongo"    // MongoDB / AWS DocumentDB Extended JSON v2 ($oid, $date, $numberDecimal)
	FormatDynamoDB SourceFormat = "dynamodb" // AWS DynamoDB S3/CLI export JSON ({"Item": {"id":{"S":"..."}}} or flat {"id":{"S":"..."}})
	FormatNDJSON   SourceFormat = "ndjson"   // Firestore / generic JSON / NDJSON documents
)

// TargetMode selects how NoSQL documents are materialized in PostgreSQL.
type TargetMode string

const (
	ModeJSONB      TargetMode = "jsonb"      // (id TEXT PRIMARY KEY, doc JSONB NOT NULL, ...) + GIN jsonb_path_ops index
	ModeNormalized TargetMode = "normalized" // inferred typed relational columns + JSONB fallback for nested objects/arrays
)

// FieldSchema captures inferred PostgreSQL type, nullability & polymorphism for one top-level document field.
type FieldSchema struct {
	Name        string   `json:"name"`
	PGType      string   `json:"pgType"`
	SeenTypes   []string `json:"seenTypes"`
	PresentRows int      `json:"presentRows"`
	Polymorphic bool     `json:"polymorphic,omitempty"`
}

// ConvertOptions configures NoSQL -> PostgreSQL DDL inference and optional streaming DB import.
type ConvertOptions struct {
	Table         string
	SourceFormat  SourceFormat
	TargetMode    TargetMode
	TargetDialect convert.TargetDialect
	PromoteCols   []string // optional top-level fields promoted to indexed columns alongside JSONB doc
	MaskPII       bool
	Salt          string
}

// ConvertReport contains inferred schema, PostgreSQL DDL (with GIN index), and import stats.
type ConvertReport struct {
	Table          string        `json:"table"`
	DetectedFormat SourceFormat  `json:"detectedFormat"`
	TargetMode     TargetMode    `json:"targetMode"`
	DocumentsRead  int64         `json:"documentsRead"`
	RowsImported   int64         `json:"rowsImported"`
	PIIMasked      int64         `json:"piiMasked"`
	Fields         []FieldSchema `json:"fields"`
	DDL            string        `json:"ddl"`
}

// ParseDocuments reads MongoDB Extended JSON, AWS DynamoDB S3/CLI JSON, or generic NDJSON/JSON array
// streams into clean canonical Go maps (automatically unwrapping $oid/$date/$numberDecimal and DynamoDB S/N/M/L/BOOL).
func ParseDocuments(r io.Reader, format SourceFormat) ([]map[string]any, SourceFormat, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, format, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, format, nil
	}

	var rawDocs []map[string]any
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &rawDocs); err != nil {
			return nil, format, fmt.Errorf("parsing JSON array: %w", err)
		}
	} else {
		sc := bufio.NewScanner(strings.NewReader(trimmed))
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err != nil {
				return nil, format, fmt.Errorf("parsing NDJSON line: %w", err)
			}
			rawDocs = append(rawDocs, obj)
		}
		if err := sc.Err(); err != nil {
			return nil, format, err
		}
	}

	detected := format
	if detected == "" || detected == FormatAuto {
		detected = detectFormat(rawDocs)
	}

	out := make([]map[string]any, 0, len(rawDocs))
	for _, doc := range rawDocs {
		switch detected {
		case FormatDynamoDB:
			if inner, ok := doc["Item"].(map[string]any); ok {
				doc = inner
			}
			out = append(out, unwrapDynamoMap(doc))
		case FormatMongo:
			out = append(out, unwrapMongoMap(doc))
		default:
			out = append(out, doc)
		}
	}
	return out, detected, nil
}

// InferAndBuildDDL infers field schemas across canonical documents and generates production PostgreSQL/AlloyDB DDL.
func InferAndBuildDDL(docs []map[string]any, opts ConvertOptions) ([]FieldSchema, string) {
	if opts.Table == "" {
		opts.Table = "documents"
	}
	if opts.TargetMode == "" {
		opts.TargetMode = ModeJSONB
	}
	pgTable := convert.QuotePGIdent(convert.NormalizeIdent(opts.Table, false))

	type fieldAcc struct {
		types map[string]bool
		count int
	}
	acc := map[string]*fieldAcc{}
	for _, doc := range docs {
		for k, v := range doc {
			if acc[k] == nil {
				acc[k] = &fieldAcc{types: map[string]bool{}}
			}
			acc[k].count++
			if v != nil {
				acc[k].types[classifyJSONValue(v)] = true
			}
		}
	}

	var keys []string
	for k := range acc {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	fields := make([]FieldSchema, 0, len(keys))
	for _, k := range keys {
		a := acc[k]
		var seen []string
		for t := range a.types {
			seen = append(seen, t)
		}
		sort.Strings(seen)
		pgType := resolvePGType(seen)
		fields = append(fields, FieldSchema{
			Name:        k,
			PGType:      pgType,
			SeenTypes:   seen,
			PresentRows: a.count,
			Polymorphic: len(seen) > 1,
		})
	}

	var ddl strings.Builder
	ddl.WriteString("-- =============================================================================\n")
	fmt.Fprintf(&ddl, "-- NoSQL -> PostgreSQL (%s mode) DDL generated by csql-data nosql\n", strings.ToUpper(string(opts.TargetMode)))
	ddl.WriteString("-- =============================================================================\n\n")

	if opts.TargetMode == ModeNormalized {
		fmt.Fprintf(&ddl, "CREATE TABLE IF NOT EXISTS %s (\n", pgTable)
		var colLines []string
		hasID := false
		for _, f := range fields {
			pgCol := convert.QuotePGIdent(convert.NormalizeIdent(f.Name, false))
			if f.Name == "_id" || f.Name == "id" {
				hasID = true
				colLines = append(colLines, fmt.Sprintf("  %s %s PRIMARY KEY", pgCol, f.PGType))
			} else {
				colLines = append(colLines, fmt.Sprintf("  %s %s", pgCol, f.PGType))
			}
		}
		if !hasID {
			colLines = append([]string{"  _csql_doc_id TEXT PRIMARY KEY"}, colLines...)
		}
		ddl.WriteString(strings.Join(colLines, ",\n") + "\n);\n\n")
		for _, f := range fields {
			if f.PGType == "JSONB" {
				pgCol := convert.NormalizeIdent(f.Name, false)
				fmt.Fprintf(&ddl, "CREATE INDEX CONCURRENTLY IF NOT EXISTS %s ON %s USING GIN (%s jsonb_path_ops);\n",
					convert.QuotePGIdent(opts.Table+"_"+pgCol+"_gin_idx"), pgTable, convert.QuotePGIdent(pgCol))
			}
		}
	} else {
		fmt.Fprintf(&ddl, "CREATE TABLE IF NOT EXISTS %s (\n", pgTable)
		colLines := []string{"  id TEXT PRIMARY KEY"}
		for _, p := range opts.PromoteCols {
			pgCol := convert.QuotePGIdent(convert.NormalizeIdent(p, false))
			colLines = append(colLines, fmt.Sprintf("  %s TEXT", pgCol))
		}
		colLines = append(colLines, "  doc JSONB NOT NULL", "  migrated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP")
		ddl.WriteString(strings.Join(colLines, ",\n") + "\n);\n\n")
		fmt.Fprintf(&ddl, "-- Fast containment (@>) & path queries on full NoSQL documents:\nCREATE INDEX CONCURRENTLY IF NOT EXISTS %s ON %s USING GIN (doc jsonb_path_ops);\n",
			convert.QuotePGIdent(opts.Table+"_doc_gin_idx"), pgTable)
		for _, p := range opts.PromoteCols {
			pgCol := convert.NormalizeIdent(p, false)
			fmt.Fprintf(&ddl, "CREATE INDEX CONCURRENTLY IF NOT EXISTS %s ON %s (%s);\n",
				convert.QuotePGIdent(opts.Table+"_"+pgCol+"_idx"), pgTable, convert.QuotePGIdent(pgCol))
		}
	}

	if opts.TargetDialect == convert.DialectAlloyDB {
		fmt.Fprintf(&ddl, "\nSELECT google_columnar_engine.add('public.%s');\n", convert.NormalizeIdent(opts.Table, false))
	}
	return fields, ddl.String()
}

// Import streams parsed NoSQL documents (with optional recursive PII masking) into a live target SQL database.
func Import(ctx context.Context, r io.Reader, db *sql.DB, targetEng conn.Engine, opts ConvertOptions) (ConvertReport, error) {
	if opts.Table == "" {
		opts.Table = "documents"
	}
	if opts.TargetMode == "" {
		opts.TargetMode = ModeJSONB
	}
	if opts.Salt == "" {
		opts.Salt = "csql-nosql-v4"
	}

	docs, detected, err := ParseDocuments(r, opts.SourceFormat)
	if err != nil {
		return ConvertReport{}, err
	}
	fields, pgDDL := InferAndBuildDDL(docs, opts)
	rep := ConvertReport{
		Table:          opts.Table,
		DetectedFormat: detected,
		TargetMode:     opts.TargetMode,
		DocumentsRead:  int64(len(docs)),
		Fields:         fields,
		DDL:            pgDDL,
	}

	if db == nil {
		return rep, nil
	}

	// Create engine-compatible table for live import (JSONB mode stores canonical id + promoted cols + JSON doc)
	tblRef := quoteNoSQL(targetEng, opts.Table)
	jsonColType := "JSONB"
	if targetEng == conn.EngineSQLite {
		jsonColType = "TEXT"
	} else if targetEng == conn.EngineMySQL {
		jsonColType = "JSON"
	} else if targetEng == conn.EngineSQLServer {
		jsonColType = "NVARCHAR(MAX)"
	}

	var colDefs []string
	colDefs = append(colDefs, fmt.Sprintf("%s TEXT PRIMARY KEY", quoteNoSQL(targetEng, "id")))
	for _, p := range opts.PromoteCols {
		colDefs = append(colDefs, fmt.Sprintf("%s TEXT", quoteNoSQL(targetEng, p)))
	}
	colDefs = append(colDefs, fmt.Sprintf("%s %s NOT NULL", quoteNoSQL(targetEng, "doc"), jsonColType))
	colDefs = append(colDefs, fmt.Sprintf("%s TEXT NOT NULL", quoteNoSQL(targetEng, "migrated_at")))

	createSQL := fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s (%s)", tblRef, strings.Join(colDefs, ", "))
	if _, err := db.ExecContext(ctx, createSQL); err != nil {
		return rep, fmt.Errorf("creating target table %s: %w", opts.Table, err)
	}

	cols := []string{"id"}
	cols = append(cols, opts.PromoteCols...)
	cols = append(cols, "doc", "migrated_at")

	quotedCols := make([]string, len(cols))
	phs := make([]string, len(cols))
	for i, c := range cols {
		quotedCols[i] = quoteNoSQL(targetEng, c)
		if targetEng == conn.EnginePostgres {
			phs[i] = fmt.Sprintf("$%d", i+1)
		} else if targetEng == conn.EngineSQLServer {
			phs[i] = fmt.Sprintf("@p%d", i+1)
		} else {
			phs[i] = "?"
		}
	}
	insSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", tblRef, strings.Join(quotedCols, ", "), strings.Join(phs, ", "))
	nowStr := time.Now().UTC().Format(time.RFC3339)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return rep, err
	}
	stmt, err := tx.PrepareContext(ctx, insSQL)
	if err != nil {
		_ = tx.Rollback()
		return rep, err
	}

	for idx, doc := range docs {
		rawDocBytes, _ := json.Marshal(doc)
		docStr := string(rawDocBytes)
		if opts.MaskPII {
			if masked, cnt, changed := pii.MaskJSONString(docStr, opts.Salt); changed {
				docStr = masked
				rep.PIIMasked += cnt
				_ = json.Unmarshal([]byte(masked), &doc)
			}
		}

		idVal := extractDocID(doc, idx)
		args := make([]any, 0, len(cols))
		args = append(args, idVal)
		for _, p := range opts.PromoteCols {
			if v, ok := doc[p]; ok && v != nil {
				args = append(args, fmt.Sprintf("%v", v))
			} else {
				args = append(args, nil)
			}
		}
		args = append(args, docStr, nowStr)
		if _, err := stmt.ExecContext(ctx, args...); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return rep, fmt.Errorf("inserting doc %s: %w", idVal, err)
		}
		rep.RowsImported++
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		return rep, err
	}
	return rep, nil
}

func detectFormat(docs []map[string]any) SourceFormat {
	if len(docs) == 0 {
		return FormatNDJSON
	}
	sample := docs[0]
	if _, hasItem := sample["Item"].(map[string]any); hasItem {
		return FormatDynamoDB
	}
	dynamoHits := 0
	for _, v := range sample {
		if m, ok := v.(map[string]any); ok && len(m) == 1 {
			for mk := range m {
				switch mk {
				case "S", "N", "BOOL", "M", "L", "NULL", "SS", "NS", "B":
					dynamoHits++
				case "$oid", "$date", "$numberDecimal", "$numberLong", "$binary":
					return FormatMongo
				}
			}
		}
	}
	if dynamoHits >= 2 {
		return FormatDynamoDB
	}
	if _, hasMongoID := sample["_id"]; hasMongoID {
		return FormatMongo
	}
	return FormatNDJSON
}

func unwrapMongoMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = unwrapMongoVal(v)
	}
	return out
}

func unwrapMongoVal(v any) any {
	switch x := v.(type) {
	case map[string]any:
		if oid, ok := x["$oid"].(string); ok && len(x) == 1 {
			return oid
		}
		if dt, ok := x["$date"]; ok && len(x) == 1 {
			if s, ok := dt.(string); ok {
				return s
			}
			if dm, ok := dt.(map[string]any); ok {
				if msStr, ok := dm["$numberLong"].(string); ok {
					if ms, err := strconv.ParseInt(msStr, 10, 64); err == nil {
						return time.UnixMilli(ms).UTC().Format(time.RFC3339)
					}
				}
			}
		}
		if dec, ok := x["$numberDecimal"].(string); ok && len(x) == 1 {
			if f, err := strconv.ParseFloat(dec, 64); err == nil {
				return f
			}
			return dec
		}
		if lng, ok := x["$numberLong"].(string); ok && len(x) == 1 {
			if n, err := strconv.ParseInt(lng, 10, 64); err == nil {
				return n
			}
			return lng
		}
		return unwrapMongoMap(x)
	case []any:
		arr := make([]any, len(x))
		for i, item := range x {
			arr[i] = unwrapMongoVal(item)
		}
		return arr
	default:
		return v
	}
}

func unwrapDynamoMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = unwrapDynamoAttr(v)
	}
	return out
}

func unwrapDynamoAttr(v any) any {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 {
		return v
	}
	for tag, inner := range m {
		switch tag {
		case "S":
			return inner
		case "N":
			if s, ok := inner.(string); ok {
				if n, err := strconv.ParseInt(s, 10, 64); err == nil {
					return n
				}
				if f, err := strconv.ParseFloat(s, 64); err == nil {
					return f
				}
			}
			return inner
		case "BOOL":
			return inner
		case "NULL":
			return nil
		case "M":
			if sub, ok := inner.(map[string]any); ok {
				return unwrapDynamoMap(sub)
			}
		case "L":
			if list, ok := inner.([]any); ok {
				out := make([]any, len(list))
				for i, item := range list {
					out[i] = unwrapDynamoAttr(item)
				}
				return out
			}
		case "SS", "NS":
			return inner
		}
	}
	return v
}

func classifyJSONValue(v any) string {
	switch x := v.(type) {
	case bool:
		return "BOOLEAN"
	case int64:
		return "BIGINT"
	case float64:
		if x == float64(int64(x)) {
			return "BIGINT"
		}
		return "DOUBLE PRECISION"
	case map[string]any, []any:
		return "JSONB"
	case string:
		if _, err := time.Parse(time.RFC3339, x); err == nil {
			return "TIMESTAMPTZ"
		}
		return "TEXT"
	default:
		return "TEXT"
	}
}

func resolvePGType(seen []string) string {
	if len(seen) == 0 {
		return "TEXT"
	}
	if len(seen) == 1 {
		return seen[0]
	}
	// BIGINT + DOUBLE PRECISION -> DOUBLE PRECISION; any nested JSONB -> JSONB; else TEXT
	hasJSONB := false
	allNum := true
	for _, t := range seen {
		if t == "JSONB" {
			hasJSONB = true
		}
		if t != "BIGINT" && t != "DOUBLE PRECISION" {
			allNum = false
		}
	}
	if hasJSONB {
		return "JSONB"
	}
	if allNum {
		return "DOUBLE PRECISION"
	}
	return "TEXT"
}

func extractDocID(doc map[string]any, idx int) string {
	for _, k := range []string{"_id", "id", "pk", "PK"} {
		if v, ok := doc[k]; ok && v != nil {
			return fmt.Sprintf("%v", v)
		}
	}
	b, _ := json.Marshal(doc)
	sum := sha256.Sum256(append(b, byte(idx)))
	return "doc_" + hex.EncodeToString(sum[:8])
}

func quoteNoSQL(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}

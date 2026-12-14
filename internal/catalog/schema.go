package catalog

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"github.com/aBITnav/csql-data/internal/conn"
)

// DatabaseSchema is the canonical engine-agnostic representation of a relational database.
type DatabaseSchema struct {
	Engine   conn.Engine `json:"engine"`
	Database string      `json:"database,omitempty"`
	Tables   []Table     `json:"tables"`
	Views    []View      `json:"views,omitempty"`
	Routines []Routine   `json:"routines,omitempty"`
}

// Routine represents a stored procedure or user-defined function.
type Routine struct {
	Schema     string `json:"schema"`
	Name       string `json:"name"`
	Kind       string `json:"kind"` // PROCEDURE, FUNCTION
	Params     string `json:"params,omitempty"`
	ReturnType string `json:"returnType,omitempty"`
	Body       string `json:"body"`
}

// Table represents a relational table with columns, keys, indexes, and constraints.
type Table struct {
	Schema      string            `json:"schema"`
	Name        string            `json:"name"`
	Columns     []Column          `json:"columns"`
	PrimaryKey  []string          `json:"primaryKey,omitempty"`
	Indexes     []Index           `json:"indexes,omitempty"`
	ForeignKeys []ForeignKey      `json:"foreignKeys,omitempty"`
	Checks      []CheckConstraint `json:"checks,omitempty"`
	Comment     string            `json:"comment,omitempty"`
	ApproxRows  int64             `json:"approxRows,omitempty"`
}

// Column describes one column in canonical form.
type Column struct {
	Name            string   `json:"name"`
	RawType         string   `json:"rawType"` // engine-native full type e.g. "int unsigned", "nvarchar(255)", "enum('a','b')"
	DataType        string   `json:"dataType"`
	Length          int      `json:"length,omitempty"`
	Precision       int      `json:"precision,omitempty"`
	Scale           int      `json:"scale,omitempty"`
	Unsigned        bool     `json:"unsigned,omitempty"`
	Nullable        bool     `json:"nullable"`
	DefaultExpr     string   `json:"defaultExpr,omitempty"`
	AutoIncrement   bool     `json:"autoIncrement,omitempty"`
	IdentitySeed    int64    `json:"identitySeed,omitempty"`
	IdentityStep    int64    `json:"identityStep,omitempty"`
	OnUpdateNow     bool     `json:"onUpdateNow,omitempty"` // MySQL ON UPDATE CURRENT_TIMESTAMP
	EnumValues      []string `json:"enumValues,omitempty"`
	Comment         string   `json:"comment,omitempty"`
	GeneratedExpr   string   `json:"generatedExpr,omitempty"`
	GeneratedStored bool     `json:"generatedStored,omitempty"`
}

// Index represents a secondary or unique index.
type Index struct {
	Name             string         `json:"name"`
	Columns          []string       `json:"columns"`
	IncludeColumns   []string       `json:"includeColumns,omitempty"`   // SQL Server INCLUDE (...) covering columns
	PrefixLengths    map[string]int `json:"prefixLengths,omitempty"`    // MySQL prefix index lengths e.g. email(20)
	Unique           bool           `json:"unique,omitempty"`
	NullsNotDistinct bool           `json:"nullsNotDistinct,omitempty"` // SQL Server strict single-NULL unique index
	Method           string         `json:"method,omitempty"`           // btree, hash, gin, fulltext, spatial
	WhereExpr        string         `json:"whereExpr,omitempty"`        // Filtered / partial index predicate
}

// ForeignKey models a referential integrity constraint.
type ForeignKey struct {
	Name       string   `json:"name"`
	Columns    []string `json:"columns"`
	RefSchema  string   `json:"refSchema,omitempty"`
	RefTable   string   `json:"refTable"`
	RefColumns []string `json:"refColumns"`
	OnDelete   string   `json:"onDelete,omitempty"`
	OnUpdate   string   `json:"onUpdate,omitempty"`
}

// CheckConstraint models a table CHECK constraint.
type CheckConstraint struct {
	Name       string `json:"name"`
	Expression string `json:"expression"`
}

// View represents a SQL view definition.
type View struct {
	Schema     string `json:"schema"`
	Name       string `json:"name"`
	Definition string `json:"definition"`
}

// TopoSort orders tables in parent-before-child FK dependency order using Kahn's algorithm.
// Returns (orderedTables, hasCycle). When a cycle exists, remaining tables are appended deterministically.
func TopoSort(tables []Table) ([]Table, bool) {
	byKey := make(map[string]Table, len(tables))
	inDeg := make(map[string]int, len(tables))
	dependents := make(map[string][]string, len(tables))

	for _, t := range tables {
		k := strings.ToLower(t.Name)
		byKey[k] = t
		inDeg[k] = 0
	}

	for _, t := range tables {
		child := strings.ToLower(t.Name)
		seenParent := make(map[string]bool)
		for _, fk := range t.ForeignKeys {
			parent := strings.ToLower(fk.RefTable)
			if parent == "" || parent == child {
				continue
			}
			if _, ok := byKey[parent]; !ok || seenParent[parent] {
				continue
			}
			seenParent[parent] = true
			dependents[parent] = append(dependents[parent], child)
			inDeg[child]++
		}
	}

	var queue []string
	for k, deg := range inDeg {
		if deg == 0 {
			queue = append(queue, k)
		}
	}
	sort.Strings(queue)

	ordered := make([]Table, 0, len(tables))
	visited := make(map[string]bool, len(tables))
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		visited[cur] = true
		ordered = append(ordered, byKey[cur])

		nexts := append([]string(nil), dependents[cur]...)
		sort.Strings(nexts)
		for _, nxt := range nexts {
			inDeg[nxt]--
			if inDeg[nxt] == 0 {
				queue = append(queue, nxt)
				sort.Strings(queue)
			}
		}
	}

	hasCycle := len(ordered) < len(tables)
	if hasCycle {
		var rem []string
		for k := range byKey {
			if !visited[k] {
				rem = append(rem, k)
			}
		}
		sort.Strings(rem)
		for _, k := range rem {
			ordered = append(ordered, byKey[k])
		}
	}
	return ordered, hasCycle
}

// EstimateRowBytes estimates on-disk bytes per row (including heap tuple header & alignment).
func EstimateRowBytes(t Table) int64 {
	var total int64 = 28 // PG HeapTupleHeader (24B) + line pointer (4B)
	for _, c := range t.Columns {
		dt := strings.ToLower(c.DataType)
		switch {
		case strings.Contains(dt, "bool"), dt == "bit":
			total += 1
		case strings.Contains(dt, "tinyint"), strings.Contains(dt, "smallint"), dt == "int2":
			total += 2
		case strings.Contains(dt, "bigint"), dt == "int8", strings.Contains(dt, "double"), strings.Contains(dt, "timestamp"), strings.Contains(dt, "datetime"):
			total += 8
		case strings.Contains(dt, "int"), dt == "real", dt == "float", dt == "date":
			total += 4
		case strings.Contains(dt, "uuid"), strings.Contains(dt, "uniqueidentifier"):
			total += 16
		case strings.Contains(dt, "numeric"), strings.Contains(dt, "decimal"), strings.Contains(dt, "money"):
			total += 12
		case strings.Contains(dt, "json"):
			total += 128
		case strings.Contains(dt, "text"), strings.Contains(dt, "blob"), strings.Contains(dt, "bytea"), strings.Contains(dt, "binary"):
			total += 96
		case strings.Contains(dt, "char"):
			if c.Length > 0 && c.Length <= 64 {
				total += int64(c.Length/2 + 4)
			} else {
				total += 36
			}
		default:
			total += 24
		}
	}
	// Approximate 25% index storage overhead per secondary index
	if len(t.Indexes) > 0 {
		total += int64(len(t.Indexes)) * 24
	}
	return total
}

// Introspect queries live metadata from PostgreSQL, MySQL, or SQL Server into a canonical DatabaseSchema.
func Introspect(ctx context.Context, db *sql.DB, engine conn.Engine, database string) (DatabaseSchema, error) {
	switch engine {
	case conn.EnginePostgres:
		return introspectPostgres(ctx, db, database)
	case conn.EngineMySQL:
		return introspectMySQL(ctx, db, database)
	case conn.EngineSQLServer:
		return introspectSQLServer(ctx, db, database)
	case conn.EngineOracle:
		return introspectOracle(ctx, db, database)
	case conn.EngineSQLite:
		return introspectSQLite(ctx, db, database)
	default:
		return DatabaseSchema{}, fmt.Errorf("unsupported engine for introspection: %q", engine)
	}
}

func introspectSQLite(ctx context.Context, db *sql.DB, database string) (DatabaseSchema, error) {
	ds := DatabaseSchema{Engine: conn.EngineSQLite, Database: database}
	rows, err := db.QueryContext(ctx, `
		SELECT name FROM sqlite_master
		WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
		ORDER BY name
	`)
	if err != nil {
		return ds, fmt.Errorf("introspecting sqlite tables: %w", err)
	}
	var tblNames []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			tblNames = append(tblNames, name)
		}
	}
	rows.Close()

	for _, name := range tblNames {
		t := Table{Schema: "main", Name: name}
		// Columns via PRAGMA table_info
		cRows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info("%s")`, strings.ReplaceAll(name, `"`, `""`)))
		if err != nil {
			return ds, err
		}
		pkCols := map[int]string{}
		for cRows.Next() {
			var cid, notNull, pkOrder int
			var colName, colType string
			var dflt sql.NullString
			if err := cRows.Scan(&cid, &colName, &colType, &notNull, &dflt, &pkOrder); err == nil {
				baseType, _ := splitTypeArgs(colType)
				col := Column{
					Name:        colName,
					RawType:     colType,
					DataType:    strings.ToLower(strings.TrimSpace(baseType)),
					Nullable:    notNull == 0,
					DefaultExpr: dflt.String,
				}
				if pkOrder > 0 {
					pkCols[pkOrder] = colName
					if strings.EqualFold(col.DataType, "integer") || strings.EqualFold(col.DataType, "int") {
						col.AutoIncrement = true
					}
				}
				t.Columns = append(t.Columns, col)
			}
		}
		cRows.Close()
		for i := 1; i <= len(pkCols); i++ {
			if c, ok := pkCols[i]; ok {
				t.PrimaryKey = append(t.PrimaryKey, c)
			}
		}

		// Foreign keys via PRAGMA foreign_key_list
		fkRows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA foreign_key_list("%s")`, strings.ReplaceAll(name, `"`, `""`)))
		if err == nil {
			for fkRows.Next() {
				var id, seq int
				var refTbl, fromCol, toCol, onUpd, onDel, match string
				if err := fkRows.Scan(&id, &seq, &refTbl, &fromCol, &toCol, &onUpd, &onDel, &match); err == nil {
					fkName := fmt.Sprintf("fk_%s_%d", name, id)
					appendFK(&t, fkName, fromCol, "main", refTbl, toCol, onDel, onUpd)
				}
			}
			fkRows.Close()
		}

		// Indexes via PRAGMA index_list + index_info
		idxRows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA index_list("%s")`, strings.ReplaceAll(name, `"`, `""`)))
		if err == nil {
			for idxRows.Next() {
				var seq, uniq, partial int
				var idxName, origin string
				if err := idxRows.Scan(&seq, &idxName, &uniq, &origin, &partial); err == nil {
					if origin == "pk" {
						continue
					}
					iiRows, iErr := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA index_info("%s")`, strings.ReplaceAll(idxName, `"`, `""`)))
					if iErr == nil {
						for iiRows.Next() {
							var seqno, cid int
							var colName sql.NullString
							if err := iiRows.Scan(&seqno, &cid, &colName); err == nil && colName.Valid {
								appendIndex(&t, idxName, colName.String, uniq == 1, "btree")
							}
						}
						iiRows.Close()
					}
				}
			}
			idxRows.Close()
		}

		ds.Tables = append(ds.Tables, t)
	}
	return ds, nil
}

func introspectPostgres(ctx context.Context, db *sql.DB, database string) (DatabaseSchema, error) {
	ds := DatabaseSchema{Engine: conn.EnginePostgres, Database: database}
	tblMap := map[string]*Table{}

	rows, err := db.QueryContext(ctx, `
		SELECT table_schema, table_name, column_name, data_type,
		       COALESCE(character_maximum_length, 0),
		       COALESCE(numeric_precision, 0),
		       COALESCE(numeric_scale, 0),
		       is_nullable,
		       COALESCE(column_default, ''),
		       is_identity
		FROM information_schema.columns
		WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
		ORDER BY table_schema, table_name, ordinal_position
	`)
	if err != nil {
		return ds, fmt.Errorf("introspecting postgres columns: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var sch, tbl, col, dt, nullable, def, isIdent string
		var length, prec, scale int
		if err := rows.Scan(&sch, &tbl, &col, &dt, &length, &prec, &scale, &nullable, &def, &isIdent); err != nil {
			return ds, err
		}
		key := sch + "." + tbl
		t, ok := tblMap[key]
		if !ok {
			t = &Table{Schema: sch, Name: tbl}
			tblMap[key] = t
		}
		t.Columns = append(t.Columns, Column{
			Name:          col,
			RawType:       dt,
			DataType:      dt,
			Length:        length,
			Precision:     prec,
			Scale:         scale,
			Nullable:      strings.EqualFold(nullable, "YES"),
			DefaultExpr:   def,
			AutoIncrement: strings.EqualFold(isIdent, "YES") || strings.HasPrefix(strings.ToLower(def), "nextval("),
		})
	}
	if err := rows.Err(); err != nil {
		return ds, err
	}

	// Primary keys & foreign keys
	fkRows, err := db.QueryContext(ctx, `
		SELECT tc.table_schema, tc.table_name, tc.constraint_name, tc.constraint_type,
		       kcu.column_name, COALESCE(ccu.table_schema, ''), COALESCE(ccu.table_name, ''), COALESCE(ccu.column_name, '')
		FROM information_schema.table_constraints tc
		JOIN information_schema.key_column_usage kcu
		  ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
		LEFT JOIN information_schema.constraint_column_usage ccu
		  ON ccu.constraint_name = tc.constraint_name AND ccu.table_schema = tc.table_schema AND tc.constraint_type = 'FOREIGN KEY'
		WHERE tc.table_schema NOT IN ('pg_catalog', 'information_schema')
		  AND tc.constraint_type IN ('PRIMARY KEY', 'FOREIGN KEY')
		ORDER BY tc.table_schema, tc.table_name, kcu.ordinal_position
	`)
	if err == nil {
		defer fkRows.Close()
		fkMap := map[string]*ForeignKey{}
		for fkRows.Next() {
			var sch, tbl, cname, ctype, col, rsch, rtbl, rcol string
			if err := fkRows.Scan(&sch, &tbl, &cname, &ctype, &col, &rsch, &rtbl, &rcol); err == nil {
				t, ok := tblMap[sch+"."+tbl]
				if !ok {
					continue
				}
				if ctype == "PRIMARY KEY" {
					t.PrimaryKey = append(t.PrimaryKey, col)
				} else if ctype == "FOREIGN KEY" && rtbl != "" {
					fkKey := sch + "." + tbl + "." + cname
					fk, exists := fkMap[fkKey]
					if !exists {
						fk = &ForeignKey{Name: cname, RefSchema: rsch, RefTable: rtbl}
						fkMap[fkKey] = fk
						t.ForeignKeys = append(t.ForeignKeys, *fk)
					}
					for i := range t.ForeignKeys {
						if t.ForeignKeys[i].Name == cname {
							t.ForeignKeys[i].Columns = append(t.ForeignKeys[i].Columns, col)
							t.ForeignKeys[i].RefColumns = append(t.ForeignKeys[i].RefColumns, rcol)
						}
					}
				}
			}
		}
	}

	ds.Tables = sortedTables(tblMap)
	return ds, nil
}

func introspectMySQL(ctx context.Context, db *sql.DB, database string) (DatabaseSchema, error) {
	ds := DatabaseSchema{Engine: conn.EngineMySQL, Database: database}
	tblMap := map[string]*Table{}

	rows, err := db.QueryContext(ctx, `
		SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, DATA_TYPE,
		       COALESCE(CHARACTER_MAXIMUM_LENGTH, 0),
		       COALESCE(NUMERIC_PRECISION, 0),
		       COALESCE(NUMERIC_SCALE, 0),
		       IS_NULLABLE, COALESCE(COLUMN_DEFAULT, ''), COALESCE(EXTRA, ''), COALESCE(COLUMN_KEY, '')
		FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = COALESCE(NULLIF(?, ''), DATABASE())
		ORDER BY TABLE_NAME, ORDINAL_POSITION
	`, database)
	if err != nil {
		return ds, fmt.Errorf("introspecting mysql columns: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var sch, tbl, col, colType, dt, nullable, def, extra, colKey string
		var length, prec, scale int
		if err := rows.Scan(&sch, &tbl, &col, &colType, &dt, &length, &prec, &scale, &nullable, &def, &extra, &colKey); err != nil {
			return ds, err
		}
		key := sch + "." + tbl
		t, ok := tblMap[key]
		if !ok {
			t = &Table{Schema: sch, Name: tbl}
			tblMap[key] = t
		}
		lowerExtra := strings.ToLower(extra)
		c := Column{
			Name:          col,
			RawType:       colType,
			DataType:      strings.ToLower(dt),
			Length:        length,
			Precision:     prec,
			Scale:         scale,
			Unsigned:      strings.Contains(strings.ToLower(colType), "unsigned"),
			Nullable:      strings.EqualFold(nullable, "YES"),
			DefaultExpr:   def,
			AutoIncrement: strings.Contains(lowerExtra, "auto_increment"),
			OnUpdateNow:   strings.Contains(lowerExtra, "on update current_timestamp"),
		}
		if strings.EqualFold(dt, "enum") {
			c.EnumValues = ParseEnumValues(colType)
		}
		t.Columns = append(t.Columns, c)
		if colKey == "PRI" {
			t.PrimaryKey = append(t.PrimaryKey, col)
		}
	}
	if err := rows.Err(); err != nil {
		return ds, err
	}

	// Foreign keys
	fkRows, err := db.QueryContext(ctx, `
		SELECT kcu.TABLE_SCHEMA, kcu.TABLE_NAME, kcu.CONSTRAINT_NAME, kcu.COLUMN_NAME,
		       kcu.REFERENCED_TABLE_SCHEMA, kcu.REFERENCED_TABLE_NAME, kcu.REFERENCED_COLUMN_NAME,
		       COALESCE(rc.DELETE_RULE, ''), COALESCE(rc.UPDATE_RULE, '')
		FROM information_schema.KEY_COLUMN_USAGE kcu
		LEFT JOIN information_schema.REFERENTIAL_CONSTRAINTS rc
		  ON rc.CONSTRAINT_SCHEMA = kcu.TABLE_SCHEMA AND rc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME
		WHERE kcu.TABLE_SCHEMA = COALESCE(NULLIF(?, ''), DATABASE())
		  AND kcu.REFERENCED_TABLE_NAME IS NOT NULL
		ORDER BY kcu.TABLE_NAME, kcu.ORDINAL_POSITION
	`, database)
	if err == nil {
		defer fkRows.Close()
		for fkRows.Next() {
			var sch, tbl, cname, col, rsch, rtbl, rcol, delRule, updRule string
			if err := fkRows.Scan(&sch, &tbl, &cname, &col, &rsch, &rtbl, &rcol, &delRule, &updRule); err == nil {
				if t, ok := tblMap[sch+"."+tbl]; ok {
					appendFK(t, cname, col, rsch, rtbl, rcol, delRule, updRule)
				}
			}
		}
	}

	// Secondary indexes
	idxRows, err := db.QueryContext(ctx, `
		SELECT TABLE_SCHEMA, TABLE_NAME, INDEX_NAME, NON_UNIQUE, COLUMN_NAME, INDEX_TYPE
		FROM information_schema.STATISTICS
		WHERE TABLE_SCHEMA = COALESCE(NULLIF(?, ''), DATABASE())
		  AND INDEX_NAME <> 'PRIMARY'
		ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX
	`, database)
	if err == nil {
		defer idxRows.Close()
		for idxRows.Next() {
			var sch, tbl, idxName, col, method string
			var nonUnique int
			if err := idxRows.Scan(&sch, &tbl, &idxName, &nonUnique, &col, &method); err == nil {
				if t, ok := tblMap[sch+"."+tbl]; ok {
					appendIndex(t, idxName, col, nonUnique == 0, strings.ToLower(method))
				}
			}
		}
	}

	ds.Tables = sortedTables(tblMap)
	return ds, nil
}

func introspectSQLServer(ctx context.Context, db *sql.DB, database string) (DatabaseSchema, error) {
	ds := DatabaseSchema{Engine: conn.EngineSQLServer, Database: database}
	tblMap := map[string]*Table{}

	rows, err := db.QueryContext(ctx, `
		SELECT s.name, t.name, c.name, ty.name,
		       c.max_length, c.precision, c.scale, c.is_nullable,
		       COALESCE(dc.definition, ''), c.is_identity,
		       COALESCE(CAST(ic.seed_value AS bigint), 1),
		       COALESCE(CAST(ic.increment_value AS bigint), 1)
		FROM sys.tables t
		JOIN sys.schemas s ON t.schema_id = s.schema_id
		JOIN sys.columns c ON t.object_id = c.object_id
		JOIN sys.types ty ON c.user_type_id = ty.user_type_id
		LEFT JOIN sys.default_constraints dc ON c.default_object_id = dc.object_id
		LEFT JOIN sys.identity_columns ic ON ic.object_id = t.object_id AND ic.column_id = c.column_id
		WHERE t.is_ms_shipped = 0
		ORDER BY s.name, t.name, c.column_id
	`)
	if err != nil {
		return ds, fmt.Errorf("introspecting sqlserver columns: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var sch, tbl, col, dt, def string
		var maxLen, prec, scale int
		var nullable, isIdent bool
		var seed, step int64
		if err := rows.Scan(&sch, &tbl, &col, &dt, &maxLen, &prec, &scale, &nullable, &def, &isIdent, &seed, &step); err != nil {
			return ds, err
		}
		key := sch + "." + tbl
		t, ok := tblMap[key]
		if !ok {
			t = &Table{Schema: sch, Name: tbl}
			tblMap[key] = t
		}
		charLen := maxLen
		if strings.HasPrefix(strings.ToLower(dt), "n") && maxLen > 0 {
			charLen = maxLen / 2 // NVARCHAR stores UTF-16 bytes
		}
		rawType := dt
		if maxLen == -1 && (strings.Contains(strings.ToLower(dt), "char") || strings.Contains(strings.ToLower(dt), "binary")) {
			rawType = dt + "(max)"
			charLen = -1
		} else if charLen > 0 && strings.Contains(strings.ToLower(dt), "char") {
			rawType = fmt.Sprintf("%s(%d)", dt, charLen)
		} else if (strings.EqualFold(dt, "decimal") || strings.EqualFold(dt, "numeric")) && prec > 0 {
			rawType = fmt.Sprintf("%s(%d,%d)", dt, prec, scale)
		}
		t.Columns = append(t.Columns, Column{
			Name:          col,
			RawType:       rawType,
			DataType:      strings.ToLower(dt),
			Length:        charLen,
			Precision:     prec,
			Scale:         scale,
			Nullable:      nullable,
			DefaultExpr:   def,
			AutoIncrement: isIdent,
			IdentitySeed:  seed,
			IdentityStep:  step,
		})
	}
	if err := rows.Err(); err != nil {
		return ds, err
	}

	// Primary keys & secondary indexes
	idxRows, err := db.QueryContext(ctx, `
		SELECT s.name, t.name, i.name, i.is_primary_key, i.is_unique, c.name
		FROM sys.indexes i
		JOIN sys.tables t ON i.object_id = t.object_id
		JOIN sys.schemas s ON t.schema_id = s.schema_id
		JOIN sys.index_columns ic ON i.object_id = ic.object_id AND i.index_id = ic.index_id
		JOIN sys.columns c ON ic.object_id = c.object_id AND ic.column_id = c.column_id
		WHERE t.is_ms_shipped = 0 AND i.name IS NOT NULL AND ic.is_included_column = 0
		ORDER BY s.name, t.name, i.index_id, ic.key_ordinal
	`)
	if err == nil {
		defer idxRows.Close()
		for idxRows.Next() {
			var sch, tbl, idxName, col string
			var isPK, isUniq bool
			if err := idxRows.Scan(&sch, &tbl, &idxName, &isPK, &isUniq, &col); err == nil {
				t, ok := tblMap[sch+"."+tbl]
				if !ok {
					continue
				}
				if isPK {
					t.PrimaryKey = append(t.PrimaryKey, col)
				} else {
					appendIndex(t, idxName, col, isUniq, "btree")
				}
			}
		}
	}

	// Foreign keys
	fkRows, err := db.QueryContext(ctx, `
		SELECT ps.name, pt.name, fk.name, pc.name, rs.name, rt.name, rc.name,
		       fk.delete_referential_action_desc, fk.update_referential_action_desc
		FROM sys.foreign_keys fk
		JOIN sys.foreign_key_columns fkc ON fk.object_id = fkc.constraint_object_id
		JOIN sys.tables pt ON fkc.parent_object_id = pt.object_id
		JOIN sys.schemas ps ON pt.schema_id = ps.schema_id
		JOIN sys.columns pc ON fkc.parent_object_id = pc.object_id AND fkc.parent_column_id = pc.column_id
		JOIN sys.tables rt ON fkc.referenced_object_id = rt.object_id
		JOIN sys.schemas rs ON rt.schema_id = rs.schema_id
		JOIN sys.columns rc ON fkc.referenced_object_id = rc.object_id AND fkc.referenced_column_id = rc.column_id
		ORDER BY ps.name, pt.name, fk.name, fkc.constraint_column_id
	`)
	if err == nil {
		defer fkRows.Close()
		for fkRows.Next() {
			var ps, pt, cname, pc, rs, rt, rc, delRule, updRule string
			if err := fkRows.Scan(&ps, &pt, &cname, &pc, &rs, &rt, &rc, &delRule, &updRule); err == nil {
				if t, ok := tblMap[ps+"."+pt]; ok {
					appendFK(t, cname, pc, rs, rt, rc, strings.ReplaceAll(delRule, "_", " "), strings.ReplaceAll(updRule, "_", " "))
				}
			}
		}
	}

	ds.Tables = sortedTables(tblMap)
	return ds, nil
}

func appendFK(t *Table, name, col, refSch, refTbl, refCol, onDel, onUpd string) {
	for i := range t.ForeignKeys {
		if t.ForeignKeys[i].Name == name {
			t.ForeignKeys[i].Columns = append(t.ForeignKeys[i].Columns, col)
			t.ForeignKeys[i].RefColumns = append(t.ForeignKeys[i].RefColumns, refCol)
			return
		}
	}
	t.ForeignKeys = append(t.ForeignKeys, ForeignKey{
		Name:       name,
		Columns:    []string{col},
		RefSchema:  refSch,
		RefTable:   refTbl,
		RefColumns: []string{refCol},
		OnDelete:   onDel,
		OnUpdate:   onUpd,
	})
}

func appendIndex(t *Table, name, col string, unique bool, method string) {
	for i := range t.Indexes {
		if t.Indexes[i].Name == name {
			t.Indexes[i].Columns = append(t.Indexes[i].Columns, col)
			return
		}
	}
	t.Indexes = append(t.Indexes, Index{
		Name:    name,
		Columns: []string{col},
		Unique:  unique,
		Method:  method,
	})
}

func sortedTables(m map[string]*Table) []Table {
	out := make([]Table, 0, len(m))
	for _, t := range m {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

package convert

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
)

// ToPostgres converts a canonical MySQL or SQL Server DatabaseSchema into production-ready
// 2-phase PostgreSQL DDL (Pre-Data, Post-Data, Sequences, Views) plus a detailed Assessment.
func ToPostgres(ds catalog.DatabaseSchema, opts Options) Result {
	if opts.TargetSchema == "" {
		opts.TargetSchema = "public"
	}
	if opts.TargetDialect == "" {
		opts.TargetDialect = DialectPostgres
	}
	isSpanner := opts.TargetDialect == DialectSpannerPG
	isAlloyDB := opts.TargetDialect == DialectAlloyDB
	if isSpanner {
		opts.FKNotValid = false
		opts.PreserveMSSQLUniqueNull = false
	}

	sortedTables, hasCycle := catalog.TopoSort(ds.Tables)
	assess := Assessment{
		SourceEngine: ds.Engine,
		TargetEngine: conn.EnginePostgres,
		TotalTables:  len(sortedTables),
		TotalViews:   len(ds.Views),
		HasFKCycle:   hasCycle,
	}

	var pre, post, seqs, views, routines strings.Builder
	fmt.Fprintf(&pre, "-- =============================================================================\n")
	fmt.Fprintf(&pre, "-- Pre-Data %s DDL (Converted from %s by csql-data)\n", strings.ToUpper(string(opts.TargetDialect)), strings.ToUpper(string(ds.Engine)))
	fmt.Fprintf(&pre, "-- =============================================================================\n")
	if opts.CaseInsensitiveText {
		pre.WriteString("CREATE EXTENSION IF NOT EXISTS citext;\n")
	}
	pre.WriteString("SET client_encoding = 'UTF8';\n")
	pre.WriteString("SET standard_conforming_strings = on;\n\n")

	// Track resolved PG column types across tables so referencing Foreign Keys automatically
	// align with promoted parent Primary Keys (e.g. INT UNSIGNED -> BIGINT)!
	resolvedColTypes := make(map[string]string) // "table.col" (lowercase normalized) -> PG type

	// Pre-compute parent PK target types first so even forward-referenced FKs align deterministically.
	var dummyBuf strings.Builder
	for _, tbl := range sortedTables {
		pgTbl := NormalizeIdent(tbl.Name, opts.PreserveSourceCase)
		for _, col := range tbl.Columns {
			pgCol := NormalizeIdent(col.Name, opts.PreserveSourceCase)
			mt, _, _ := mapColumnType(ds.Engine, opts.TargetSchema, pgTbl, pgCol, col, opts, &dummyBuf)
			resolvedColTypes[strings.ToLower(pgTbl+"."+pgCol)] = mt
		}
	}

	fmt.Fprintf(&post, "-- =============================================================================\n")
	fmt.Fprintf(&post, "-- Post-Data PostgreSQL DDL (PKs, Indexes, FKs & Triggers — apply AFTER bulk load)\n")
	fmt.Fprintf(&post, "-- =============================================================================\n")
	post.WriteString("SET lock_timeout = '5s';\n\n")

	fmt.Fprintf(&seqs, "-- =============================================================================\n")
	fmt.Fprintf(&seqs, "-- Sequence Alignment (run AFTER data load to advance IDENTITY sequences)\n")
	fmt.Fprintf(&seqs, "-- =============================================================================\n\n")

	createdSchemas := map[string]bool{"public": true}
	needOnUpdateTriggerFn := false

	resolveSchema := func(srcSchema string) string {
		clean := NormalizeIdent(srcSchema, opts.PreserveSourceCase)
		if clean == "" ||
			(ds.Engine == conn.EngineSQLServer && strings.EqualFold(clean, "dbo") && !opts.PreserveDBOSchema) ||
			(ds.Engine == conn.EngineSQLite && strings.EqualFold(clean, "main")) ||
			ds.Engine == conn.EngineMySQL {
			return opts.TargetSchema
		}
		if !createdSchemas[clean] {
			createdSchemas[clean] = true
			fmt.Fprintf(&pre, "CREATE SCHEMA IF NOT EXISTS %s;\n", QuotePGIdent(clean))
		}
		return clean
	}

	for _, tbl := range sortedTables {
		pgSchema := resolveSchema(tbl.Schema)
		pgTable := NormalizeIdent(tbl.Name, opts.PreserveSourceCase)
		qualTable := fmt.Sprintf("%s.%s", QuotePGIdent(pgSchema), QuotePGIdent(pgTable))
		assess.LoadOrder = append(assess.LoadOrder, pgSchema+"."+pgTable)

		// Flag heap tables without a Primary Key (critical for 1TB keyset sharding & logical replication!)
		if len(tbl.PrimaryKey) == 0 {
			assess.Findings = append(assess.Findings, Finding{
				Object:      pgTable,
				Category:    "KEY",
				Status:      StatusCaveat,
				Source:      "Heap table (no PRIMARY KEY)",
				Target:      "Table without PK",
				Message:     "Table has no PRIMARY KEY — prevents fast keyset range sharding for 1TB+ loads and blocks PostgreSQL logical replication UPDATE/DELETE",
				Remediation: fmt.Sprintf("Consider adding a surrogate PK: `ALTER TABLE %s ADD COLUMN _csql_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY;`", qualTable),
			})
			assess.WithCaveats++
		}

		// Map local FK columns -> parent normalized "table.col" so child FK column types align with promoted parent PKs!
		fkParentCol := make(map[string]string)
		for _, fk := range tbl.ForeignKeys {
			refTbl := NormalizeIdent(fk.RefTable, opts.PreserveSourceCase)
			for idx, sc := range fk.Columns {
				if idx < len(fk.RefColumns) {
					rc := NormalizeIdent(fk.RefColumns[idx], opts.PreserveSourceCase)
					fkParentCol[strings.ToLower(NormalizeIdent(sc, opts.PreserveSourceCase))] = strings.ToLower(refTbl + "." + rc)
				}
			}
		}

		var colLines []string
		var checkLines []string
		var tableTriggers []string

		for _, col := range tbl.Columns {
			assess.TotalColumns++
			pgCol := NormalizeIdent(col.Name, opts.PreserveSourceCase)
			qCol := QuotePGIdent(pgCol)

			mappedType, colChecks, finding := mapColumnType(ds.Engine, pgSchema, pgTable, pgCol, col, opts, &pre)

			// Automatic FK Type Alignment: if parent PK was promoted (e.g. INT UNSIGNED -> BIGINT), promote child FK too!
			if parentKey, isFK := fkParentCol[strings.ToLower(pgCol)]; isFK {
				if parentPGType, ok := resolvedColTypes[parentKey]; ok && parentPGType != "" && !strings.EqualFold(mappedType, parentPGType) {
					if isPromotableIntFamily(mappedType, parentPGType) {
						oldType := mappedType
						mappedType = parentPGType
						assess.Findings = append(assess.Findings, Finding{
							Object:   pgTable + "." + pgCol,
							Category: "KEY",
							Status:   StatusAuto,
							Source:   oldType,
							Target:   parentPGType,
							Message:  fmt.Sprintf("Auto-aligned FK column type from %s to %s to match promoted parent key %s", oldType, parentPGType, parentKey),
						})
						assess.AutoConverted++
					}
				}
			}

			if finding != nil {
				assess.Findings = append(assess.Findings, *finding)
				switch finding.Status {
				case StatusAuto:
					assess.AutoConverted++
				case StatusCaveat:
					assess.WithCaveats++
				case StatusManual:
					assess.ManualReview++
				}
			} else {
				assess.AutoConverted++
			}

			// Cloud Spanner PG-interface type & sequence adaptations
			if isSpanner {
				if strings.HasPrefix(mappedType, "NUMERIC(") {
					mappedType = "NUMERIC"
				} else if mappedType == "TEXT" || strings.HasPrefix(mappedType, "CHAR(") {
					mappedType = "VARCHAR"
				} else if mappedType == "INTEGER" || mappedType == "SMALLINT" {
					mappedType = "BIGINT"
				} else if mappedType == "TIMESTAMP" {
					mappedType = "TIMESTAMPTZ"
				}
			}

			line := fmt.Sprintf("  %s %s", qCol, mappedType)
			if col.GeneratedExpr != "" {
				pgExpr := translateExpression(ds.Engine, col.GeneratedExpr)
				line += fmt.Sprintf(" GENERATED ALWAYS AS (%s) STORED", pgExpr)
				if !col.GeneratedStored {
					assess.Findings = append(assess.Findings, Finding{
						Object:   pgTable + "." + pgCol,
						Category: "COLUMN",
						Status:   StatusCaveat,
						Source:   "VIRTUAL generated column",
						Target:   "GENERATED ALWAYS AS (...) STORED",
						Message:  "PostgreSQL materializes generated columns as STORED (adds storage overhead compared to VIRTUAL)",
					})
					assess.WithCaveats++
				}
			} else if col.AutoIncrement {
				if isSpanner {
					seqName := fmt.Sprintf("seq_%s_%s", pgTable, pgCol)
					fmt.Fprintf(&pre, "CREATE SEQUENCE IF NOT EXISTS %s.%s OPTIONS (sequence_kind = 'bit_reversed_positive');\n",
						QuotePGIdent(pgSchema), QuotePGIdent(seqName))
					line += fmt.Sprintf(" DEFAULT nextval('%s.%s')", pgSchema, seqName)
					assess.Findings = append(assess.Findings, Finding{
						Object:   pgTable + "." + pgCol,
						Category: "KEY",
						Status:   StatusAuto,
						Source:   "AUTO_INCREMENT / IDENTITY",
						Target:   "Cloud Spanner bit_reversed_positive sequence",
						Message:  "Replaced sequential identity with hot-spot-free Cloud Spanner bit-reversed sequence",
					})
					assess.AutoConverted++
				} else {
					seed := col.IdentitySeed
					step := col.IdentityStep
					if seed == 0 {
						seed = 1
					}
					if step == 0 {
						step = 1
					}
					if seed != 1 || step != 1 {
						line += fmt.Sprintf(" GENERATED BY DEFAULT AS IDENTITY (START WITH %d INCREMENT BY %d)", seed, step)
					} else {
						line += " GENERATED BY DEFAULT AS IDENTITY"
					}
					fmt.Fprintf(&seqs, "SELECT setval(pg_get_serial_sequence('%s.%s', '%s'), COALESCE((SELECT MAX(%s) FROM %s), 1), true);\n",
						pgSchema, pgTable, pgCol, qCol, qualTable)
				}
			} else if col.DefaultExpr != "" {
				pgDef, defFinding := translateDefault(ds.Engine, mappedType, pgTable+"."+pgCol, col.DefaultExpr)
				if pgDef != "" {
					line += " DEFAULT " + pgDef
				}
				if defFinding != nil {
					assess.Findings = append(assess.Findings, *defFinding)
					if defFinding.Status == StatusManual {
						assess.ManualReview++
					} else {
						assess.WithCaveats++
					}
				}
			}
			if !col.Nullable {
				line += " NOT NULL"
			}
			colLines = append(colLines, line)
			checkLines = append(checkLines, colChecks...)

			if col.OnUpdateNow {
				needOnUpdateTriggerFn = true
				trigName := fmt.Sprintf("trg_%s_%s_updated", pgTable, pgCol)
				tableTriggers = append(tableTriggers,
					fmt.Sprintf("CREATE TRIGGER %s BEFORE UPDATE ON %s FOR EACH ROW EXECUTE FUNCTION %s.csql_set_updated_at('%s');",
						QuotePGIdent(trigName), qualTable, QuotePGIdent(opts.TargetSchema), pgCol))
				assess.Findings = append(assess.Findings, Finding{
					Object:   pgTable + "." + pgCol,
					Category: "TRIGGER",
					Status:   StatusAuto,
					Source:   "ON UPDATE CURRENT_TIMESTAMP",
					Target:   "BEFORE UPDATE trigger",
					Message:  "Translated MySQL ON UPDATE CURRENT_TIMESTAMP into an automatic PostgreSQL BEFORE UPDATE trigger",
				})
				assess.AutoConverted++
			}
		}

		for _, chk := range tbl.Checks {
			expr := translateExpression(ds.Engine, chk.Expression)
			if chk.Name != "" {
				checkLines = append(checkLines, fmt.Sprintf("  CONSTRAINT %s CHECK (%s)", QuotePGIdent(NormalizeIdent(chk.Name, opts.PreserveSourceCase)), expr))
			} else {
				checkLines = append(checkLines, fmt.Sprintf("  CHECK (%s)", expr))
			}
		}

		allDefs := append(colLines, checkLines...)
		fmt.Fprintf(&pre, "CREATE TABLE IF NOT EXISTS %s (\n%s\n);\n\n", qualTable, strings.Join(allDefs, ",\n"))

		// Post-Data: Primary Key
		if len(tbl.PrimaryKey) > 0 {
			pkCols := quoteIdentSlice(tbl.PrimaryKey, opts.PreserveSourceCase)
			pkName := QuotePGIdent(fmt.Sprintf("pk_%s", pgTable))
			fmt.Fprintf(&post, "ALTER TABLE %s ADD CONSTRAINT %s PRIMARY KEY (%s);\n", qualTable, pkName, strings.Join(pkCols, ", "))
		}

		// Post-Data: Secondary & Unique Indexes (supports INCLUDE, WHERE, prefix indexes, NULLS NOT DISTINCT, FULLTEXT, SPATIAL)
		for _, idx := range tbl.Indexes {
			assess.TotalIndexes++
			idxName := QuotePGIdent(NormalizeIdent(fmt.Sprintf("%s_%s", pgTable, idx.Name), opts.PreserveSourceCase))
			idxCols := make([]string, len(idx.Columns))
			hasPrefix := false
			for ci, c := range idx.Columns {
				normC := NormalizeIdent(c, opts.PreserveSourceCase)
				if plen, ok := idx.PrefixLengths[strings.ToLower(c)]; ok && plen > 0 {
					idxCols[ci] = fmt.Sprintf("(LEFT(%s, %d))", QuotePGIdent(normC), plen)
					hasPrefix = true
				} else {
					idxCols[ci] = QuotePGIdent(normC)
				}
			}
			uniq := ""
			if idx.Unique {
				uniq = "UNIQUE "
			}
			conc := ""
			if opts.IndexesConcurrently {
				conc = "CONCURRENTLY "
			}
			incClause := ""
			if len(idx.IncludeColumns) > 0 {
				incClause = fmt.Sprintf(" INCLUDE (%s)", strings.Join(quoteIdentSlice(idx.IncludeColumns, opts.PreserveSourceCase), ", "))
			}
			nullsClause := ""
			if idx.Unique && idx.NullsNotDistinct && opts.PreserveMSSQLUniqueNull {
				nullsClause = " NULLS NOT DISTINCT"
				assess.Findings = append(assess.Findings, Finding{
					Object:   pgTable + "." + idx.Name,
					Category: "KEY",
					Status:   StatusAuto,
					Source:   "SQL Server UNIQUE (single NULL)",
					Target:   "PG 15+ UNIQUE NULLS NOT DISTINCT",
					Message:  "Preserved SQL Server single-NULL uniqueness semantics using PostgreSQL 15+ NULLS NOT DISTINCT",
				})
				assess.AutoConverted++
			}
			whereClause := ""
			if strings.TrimSpace(idx.WhereExpr) != "" {
				whereClause = " WHERE " + translateExpression(ds.Engine, idx.WhereExpr)
			}

			if idx.Method == "fulltext" {
				vecExpr := fmt.Sprintf("to_tsvector('english', %s)", strings.Join(idxCols, " || ' ' || "))
				fmt.Fprintf(&post, "CREATE INDEX %s%s ON %s USING GIN ((%s));\n", conc, idxName, qualTable, vecExpr)
				assess.Findings = append(assess.Findings, Finding{
					Object:      pgTable + "." + idx.Name,
					Category:    "INDEX",
					Status:      StatusCaveat,
					Source:      "FULLTEXT KEY",
					Target:      "GIN to_tsvector('english', ...)",
					Message:     "Converted MySQL FULLTEXT index to PostgreSQL GIN tsvector index",
					Remediation: "Rewrite MATCH(...) AGAINST(...) queries to use @@ plainto_tsquery('english', ...)",
				})
				assess.WithCaveats++
			} else if idx.Method == "spatial" {
				fmt.Fprintf(&post, "CREATE INDEX %s%s ON %s USING GIST (%s);\n", conc, idxName, qualTable, strings.Join(idxCols, ", "))
				assess.Findings = append(assess.Findings, Finding{
					Object:      pgTable + "." + idx.Name,
					Category:    "INDEX",
					Status:      StatusCaveat,
					Source:      "SPATIAL KEY",
					Target:      "GIST (PostGIS)",
					Message:     "Converted MySQL SPATIAL index to PostgreSQL GiST index",
					Remediation: "Ensure PostGIS extension is installed before applying post-data DDL",
				})
				assess.WithCaveats++
			} else {
				fmt.Fprintf(&post, "CREATE %sINDEX %s%s ON %s (%s)%s%s%s;\n",
					uniq, conc, idxName, qualTable, strings.Join(idxCols, ", "), incClause, nullsClause, whereClause)
				if hasPrefix {
					assess.Findings = append(assess.Findings, Finding{
						Object:   pgTable + "." + idx.Name,
						Category: "INDEX",
						Status:   StatusCaveat,
						Source:   "MySQL prefix index col(N)",
						Target:   "Functional index LEFT(col, N)",
						Message:  "Translated MySQL prefix length index to PostgreSQL expression index LEFT(col, N)",
					})
					assess.WithCaveats++
				} else {
					assess.AutoConverted++
				}
			}
		}

		// Post-Data: Foreign Keys
		for _, fk := range tbl.ForeignKeys {
			assess.TotalForeignKeys++
			fkName := QuotePGIdent(NormalizeIdent(fk.Name, opts.PreserveSourceCase))
			srcCols := quoteIdentSlice(fk.Columns, opts.PreserveSourceCase)
			refCols := quoteIdentSlice(fk.RefColumns, opts.PreserveSourceCase)
			refSch := resolveSchema(fk.RefSchema)
			refTbl := NormalizeIdent(fk.RefTable, opts.PreserveSourceCase)
			qualRef := fmt.Sprintf("%s.%s", QuotePGIdent(refSch), QuotePGIdent(refTbl))

			actions := ""
			if fk.OnDelete != "" && !strings.EqualFold(fk.OnDelete, "NO ACTION") {
				actions += " ON DELETE " + strings.ToUpper(fk.OnDelete)
			}
			if fk.OnUpdate != "" && !strings.EqualFold(fk.OnUpdate, "NO ACTION") {
				actions += " ON UPDATE " + strings.ToUpper(fk.OnUpdate)
			}

			if opts.FKNotValid {
				fmt.Fprintf(&post, "ALTER TABLE %s ADD CONSTRAINT %s FOREIGN KEY (%s) REFERENCES %s (%s)%s NOT VALID;\n",
					qualTable, fkName, strings.Join(srcCols, ", "), qualRef, strings.Join(refCols, ", "), actions)
				fmt.Fprintf(&post, "ALTER TABLE %s VALIDATE CONSTRAINT %s;\n", qualTable, fkName)
			} else {
				fmt.Fprintf(&post, "ALTER TABLE %s ADD CONSTRAINT %s FOREIGN KEY (%s) REFERENCES %s (%s)%s;\n",
					qualTable, fkName, strings.Join(srcCols, ", "), qualRef, strings.Join(refCols, ", "), actions)
			}
			assess.AutoConverted++
		}

		for _, tr := range tableTriggers {
			if isSpanner {
				fmt.Fprintf(&post, "-- Spanner PG does not support triggers; move ON UPDATE timestamp logic to application/change streams:\n-- %s\n", tr)
			} else {
				fmt.Fprintln(&post, tr)
			}
		}
		if isAlloyDB {
			fmt.Fprintf(&post, "-- AlloyDB columnar engine acceleration hint for analytical scans:\nSELECT google_columnar_engine.add('%s.%s');\n", pgSchema, pgTable)
		}
		if len(tbl.PrimaryKey) > 0 || len(tbl.Indexes) > 0 || len(tbl.ForeignKeys) > 0 || len(tableTriggers) > 0 || isAlloyDB {
			post.WriteByte('\n')
		}
	}

	if needOnUpdateTriggerFn && !isSpanner {
		fn := fmt.Sprintf(`CREATE OR REPLACE FUNCTION %s.csql_set_updated_at() RETURNS trigger AS $$
BEGIN
  NEW := jsonb_populate_record(NEW, jsonb_build_object(TG_ARGV[0], CURRENT_TIMESTAMP));
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

`, QuotePGIdent(opts.TargetSchema))
		post.WriteString("-- Shared trigger function for MySQL ON UPDATE CURRENT_TIMESTAMP columns\n")
		post.WriteString(fn)
	}

	// Views translation
	if len(ds.Views) > 0 {
		fmt.Fprintf(&views, "-- =============================================================================\n")
		fmt.Fprintf(&views, "-- Translated Views (review complex dialect expressions before applying)\n")
		fmt.Fprintf(&views, "-- =============================================================================\n\n")
		for _, v := range ds.Views {
			pgSch := resolveSchema(v.Schema)
			pgName := NormalizeIdent(v.Name, opts.PreserveSourceCase)
			translated := translateSQLQuery(ds.Engine, v.Definition, opts.PreserveSourceCase)
			fmt.Fprintf(&views, "CREATE OR REPLACE VIEW %s.%s AS\n%s;\n\n", QuotePGIdent(pgSch), QuotePGIdent(pgName), translated)
			assess.Findings = append(assess.Findings, Finding{
				Object:      pgName,
				Category:    "VIEW",
				Status:      StatusCaveat,
				Source:      strings.ToUpper(string(ds.Engine)) + " VIEW",
				Target:      "PostgreSQL VIEW",
				Message:     "View SQL translated automatically (TOP/ISNULL/IFNULL/LEN/CHARINDEX/backticks/brackets); validate semantics against target data",
				Remediation: "Test `SELECT * FROM " + pgSch + "." + pgName + " LIMIT 5;` after loading data",
			})
			assess.WithCaveats++
		}
	}

	// Routines (stored procedures & functions -> PL/pgSQL)
	if opts.ConvertRoutines && len(ds.Routines) > 0 {
		fmt.Fprintf(&routines, "-- =============================================================================\n")
		fmt.Fprintf(&routines, "-- Transpiled Stored Procedures & Functions (PL/pgSQL — review before prod)\n")
		fmt.Fprintf(&routines, "-- =============================================================================\n\n")
		for _, rt := range ds.Routines {
			pgSch := resolveSchema(rt.Schema)
			plSQL, rf := TranspileRoutine(ds.Engine, pgSch, rt, opts.PreserveSourceCase)
			routines.WriteString(plSQL + "\n")
			assess.Findings = append(assess.Findings, rf)
			assess.WithCaveats++
		}
	}

	// Compute readiness score (0..100)
	totalUnits := assess.AutoConverted + assess.WithCaveats + assess.ManualReview
	if totalUnits == 0 {
		assess.ReadinessScore = 100
	} else {
		weighted := float64(assess.AutoConverted)*1.0 + float64(assess.WithCaveats)*0.75 + float64(assess.ManualReview)*0.15
		assess.ReadinessScore = int(math.Round((weighted / float64(totalUnits)) * 100))
	}

	return Result{
		Assessment:   assess,
		PreDataSQL:   pre.String(),
		PostDataSQL:  post.String(),
		SequencesSQL: seqs.String(),
		ViewsSQL:     views.String(),
		RoutinesSQL:  routines.String(),
	}
}

func mapColumnType(engine conn.Engine, pgSchema, pgTable, pgCol string, col catalog.Column, opts Options, pre *strings.Builder) (string, []string, *Finding) {
	switch engine {
	case conn.EngineSQLServer:
		return mapSQLServerType(pgTable, pgCol, col, opts)
	case conn.EngineOracle:
		return mapOracleType(pgTable, pgCol, col, opts)
	case conn.EngineSQLite:
		return mapSQLiteType(col)
	default:
		return mapMySQLType(pgSchema, pgTable, pgCol, col, opts, pre)
	}
}

func mapSQLiteType(col catalog.Column) (string, []string, *Finding) {
	dt := strings.ToLower(col.DataType)
	switch {
	case strings.Contains(dt, "int"):
		if col.AutoIncrement {
			return "BIGINT", nil, nil
		}
		return "BIGINT", nil, nil
	case strings.Contains(dt, "real"), strings.Contains(dt, "floa"), strings.Contains(dt, "doub"):
		return "DOUBLE PRECISION", nil, nil
	case strings.Contains(dt, "blob"):
		return "BYTEA", nil, nil
	case strings.Contains(dt, "bool"):
		return "BOOLEAN", nil, nil
	case strings.Contains(dt, "dec"), strings.Contains(dt, "num"):
		return "NUMERIC", nil, nil
	case strings.Contains(dt, "time"), strings.Contains(dt, "date"):
		return "TIMESTAMPTZ", nil, nil
	default:
		return "TEXT", nil, nil
	}
}

func isPromotableIntFamily(childPG, parentPG string) bool {
	rank := map[string]int{
		"SMALLINT": 1, "INTEGER": 2, "BIGINT": 3, "NUMERIC(20,0)": 4,
	}
	cr, ok1 := rank[strings.ToUpper(childPG)]
	pr, ok2 := rank[strings.ToUpper(parentPG)]
	return ok1 && ok2 && pr > cr
}

func mapMySQLType(pgSchema, pgTable, pgCol string, col catalog.Column, opts Options, pre *strings.Builder) (string, []string, *Finding) {
	dt := strings.ToLower(col.DataType)
	qCol := QuotePGIdent(pgCol)
	obj := pgTable + "." + pgCol
	var checks []string

	switch dt {
	case "tinyint":
		if opts.TinyInt1AsBool && col.Length == 1 && !col.Unsigned {
			return "BOOLEAN", nil, nil
		}
		if col.Unsigned {
			checks = append(checks, fmt.Sprintf("  CHECK (%s >= 0 AND %s <= 255)", qCol, qCol))
		}
		return "SMALLINT", checks, nil

	case "smallint":
		if col.Unsigned {
			checks = append(checks, fmt.Sprintf("  CHECK (%s >= 0)", qCol))
			return "INTEGER", checks, &Finding{
				Object: obj, Category: "TYPE", Status: StatusAuto, Source: col.RawType, Target: "INTEGER + CHECK (>=0)",
				Message: "Promoted UNSIGNED SMALLINT to INTEGER to preserve full unsigned range (0..65535)",
			}
		}
		return "SMALLINT", nil, nil

	case "mediumint", "int", "integer":
		if col.Unsigned {
			checks = append(checks, fmt.Sprintf("  CHECK (%s >= 0)", qCol))
			return "BIGINT", checks, &Finding{
				Object: obj, Category: "TYPE", Status: StatusAuto, Source: col.RawType, Target: "BIGINT + CHECK (>=0)",
				Message: "Promoted UNSIGNED INT to BIGINT to preserve full unsigned range (0..4,294,967,295)",
			}
		}
		return "INTEGER", nil, nil

	case "bigint":
		if col.Unsigned {
			checks = append(checks, fmt.Sprintf("  CHECK (%s >= 0)", qCol))
			if col.AutoIncrement {
				// Identity columns in PG must be smallint/int/bigint (cannot be numeric)
				return "BIGINT", checks, &Finding{
					Object: obj, Category: "TYPE", Status: StatusCaveat, Source: col.RawType, Target: "BIGINT + CHECK (>=0)",
					Message:     "Mapped BIGINT UNSIGNED AUTO_INCREMENT to signed BIGINT IDENTITY (supports up to 9.22e18)",
					Remediation: "Verify max existing ID fits within signed 64-bit BIGINT (< 9223372036854775807)",
				}
			}
			return "NUMERIC(20,0)", checks, &Finding{
				Object: obj, Category: "TYPE", Status: StatusAuto, Source: col.RawType, Target: "NUMERIC(20,0) + CHECK (>=0)",
				Message: "Promoted BIGINT UNSIGNED to NUMERIC(20,0) to prevent 64-bit signed overflow",
			}
		}
		return "BIGINT", nil, nil

	case "bit":
		if col.Length <= 1 {
			return "BOOLEAN", nil, nil
		}
		return fmt.Sprintf("BIT(%d)", col.Length), nil, nil

	case "bool", "boolean":
		return "BOOLEAN", nil, nil

	case "float":
		return "REAL", nil, nil

	case "double", "double precision":
		return "DOUBLE PRECISION", nil, nil

	case "decimal", "numeric":
		if col.Precision > 0 {
			return fmt.Sprintf("NUMERIC(%d,%d)", col.Precision, col.Scale), nil, nil
		}
		return "NUMERIC", nil, nil

	case "varchar":
		if opts.CaseInsensitiveText {
			return "CITEXT", nil, nil
		}
		if col.Length > 0 {
			return fmt.Sprintf("VARCHAR(%d)", col.Length), nil, nil
		}
		return "TEXT", nil, nil

	case "char":
		if col.Length > 0 {
			return fmt.Sprintf("CHAR(%d)", col.Length), nil, nil
		}
		return "CHAR(1)", nil, nil

	case "tinytext", "text", "mediumtext", "longtext":
		if opts.CaseInsensitiveText {
			return "CITEXT", nil, nil
		}
		return "TEXT", nil, nil

	case "json":
		if opts.JSONAsJSONB {
			return "JSONB", nil, nil
		}
		return "JSON", nil, nil

	case "binary":
		if opts.Binary16AsUUID && col.Length == 16 {
			return "UUID", nil, &Finding{
				Object: obj, Category: "TYPE", Status: StatusAuto, Source: "BINARY(16)", Target: "UUID",
				Message: "Converted MySQL BINARY(16) UUID storage column to native PostgreSQL UUID",
			}
		}
		return "BYTEA", nil, nil

	case "blob", "tinyblob", "mediumblob", "longblob", "varbinary":
		return "BYTEA", nil, nil

	case "date":
		return "DATE", nil, nil

	case "time":
		return "TIME", nil, nil

	case "datetime":
		return "TIMESTAMP", nil, nil

	case "timestamp":
		return "TIMESTAMPTZ", nil, nil

	case "year":
		return "SMALLINT", nil, nil

	case "enum":
		if len(col.EnumValues) == 0 {
			return "TEXT", nil, nil
		}
		quotedVals := make([]string, len(col.EnumValues))
		for i, v := range col.EnumValues {
			quotedVals[i] = "'" + strings.ReplaceAll(v, "'", "''") + "'"
		}
		if opts.EnumAsNativeType {
			enumName := fmt.Sprintf("%s_%s_enum", pgTable, pgCol)
			qualEnum := fmt.Sprintf("%s.%s", QuotePGIdent(pgSchema), QuotePGIdent(enumName))
			fmt.Fprintf(pre, "DO $$ BEGIN CREATE TYPE %s AS ENUM (%s); EXCEPTION WHEN duplicate_object THEN NULL; END $$;\n",
				qualEnum, strings.Join(quotedVals, ", "))
			return qualEnum, nil, nil
		}
		checks = append(checks, fmt.Sprintf("  CHECK (%s IN (%s))", qCol, strings.Join(quotedVals, ", ")))
		return "TEXT", checks, nil

	case "set":
		return "TEXT[]", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusCaveat, Source: col.RawType, Target: "TEXT[]",
			Message:     "Converted MySQL SET column to PostgreSQL TEXT[] array",
			Remediation: "Update FIND_IN_SET(val, col) queries to use `val = ANY(col)`",
		}

	case "point", "geometry", "polygon", "linestring":
		return "GEOMETRY", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusManual, Source: col.RawType, Target: "GEOMETRY (PostGIS)",
			Message:     "Spatial column requires the PostGIS extension on PostgreSQL",
			Remediation: "Run `CREATE EXTENSION IF NOT EXISTS postgis;` on target Cloud SQL PostgreSQL before loading",
		}

	default:
		return "TEXT", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusManual, Source: col.RawType, Target: "TEXT (fallback)",
			Message:     fmt.Sprintf("Unrecognized MySQL type %q fell back to TEXT", col.RawType),
			Remediation: "Review and adjust target PostgreSQL data type in 01_pre_data.sql",
		}
	}
}

func mapSQLServerType(pgTable, pgCol string, col catalog.Column, opts Options) (string, []string, *Finding) {
	dt := strings.ToLower(col.DataType)
	qCol := QuotePGIdent(pgCol)
	obj := pgTable + "." + pgCol
	var checks []string

	switch dt {
	case "bit":
		return "BOOLEAN", nil, nil

	case "tinyint":
		// SQL Server TINYINT is unsigned 0..255!
		checks = append(checks, fmt.Sprintf("  CHECK (%s >= 0 AND %s <= 255)", qCol, qCol))
		return "SMALLINT", checks, &Finding{
			Object: obj, Category: "TYPE", Status: StatusAuto, Source: col.RawType, Target: "SMALLINT + CHECK (0..255)",
			Message: "Mapped unsigned SQL Server TINYINT (0..255) to SMALLINT with range check",
		}

	case "smallint":
		return "SMALLINT", nil, nil

	case "int":
		return "INTEGER", nil, nil

	case "bigint":
		return "BIGINT", nil, nil

	case "decimal", "numeric":
		if col.Precision > 0 {
			return fmt.Sprintf("NUMERIC(%d,%d)", col.Precision, col.Scale), nil, nil
		}
		return "NUMERIC", nil, nil

	case "money":
		return "NUMERIC(19,4)", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusAuto, Source: "MONEY", Target: "NUMERIC(19,4)",
			Message: "Mapped SQL Server MONEY to locale-independent NUMERIC(19,4) (recommended over PG money type)",
		}

	case "smallmoney":
		return "NUMERIC(10,4)", nil, nil

	case "real":
		return "REAL", nil, nil

	case "float":
		return "DOUBLE PRECISION", nil, nil

	case "uniqueidentifier":
		return "UUID", nil, nil

	case "nvarchar", "varchar":
		if opts.CaseInsensitiveText {
			return "CITEXT", nil, nil
		}
		if col.Length <= 0 || col.Length == -1 || strings.Contains(strings.ToLower(col.RawType), "(max)") {
			return "TEXT", nil, nil
		}
		return fmt.Sprintf("VARCHAR(%d)", col.Length), nil, nil

	case "nchar", "char":
		if col.Length > 0 {
			return fmt.Sprintf("CHAR(%d)", col.Length), nil, nil
		}
		return "CHAR(1)", nil, nil

	case "ntext", "text", "sysname":
		return "TEXT", nil, nil

	case "date":
		return "DATE", nil, nil

	case "time":
		return "TIME", nil, nil

	case "datetime", "datetime2", "smalldatetime":
		return "TIMESTAMP", nil, nil

	case "datetimeoffset":
		return "TIMESTAMPTZ", nil, nil

	case "binary", "varbinary", "image":
		return "BYTEA", nil, nil

	case "rowversion", "timestamp":
		return "BYTEA", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusCaveat, Source: col.RawType, Target: "BYTEA",
			Message:     "SQL Server ROWVERSION/TIMESTAMP is an auto-incrementing 8-byte binary concurrency token, not a date/time",
			Remediation: "If used for optimistic concurrency, switch application logic to PG system column `xmin` or a trigger-incremented BIGINT version column",
		}

	case "xml":
		return "XML", nil, nil

	case "geography", "geometry":
		return strings.ToUpper(dt), nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusManual, Source: col.RawType, Target: strings.ToUpper(dt) + " (PostGIS)",
			Message:     "Spatial column requires the PostGIS extension on PostgreSQL",
			Remediation: "Run `CREATE EXTENSION IF NOT EXISTS postgis;` on target Cloud SQL PostgreSQL",
		}

	case "hierarchyid":
		return "TEXT", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusManual, Source: "HIERARCHYID", Target: "TEXT (or ltree)",
			Message:     "SQL Server HIERARCHYID has no built-in PG equivalent",
			Remediation: "Consider enabling PostgreSQL `ltree` extension (`CREATE EXTENSION ltree;`) for hierarchical path queries",
		}

	case "sql_variant":
		return "JSONB", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusManual, Source: "SQL_VARIANT", Target: "JSONB",
			Message:     "SQL Server SQL_VARIANT stores heterogeneous dynamic types",
			Remediation: "Serialize variant values as typed JSONB objects and verify application reads",
		}

	default:
		return "TEXT", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusManual, Source: col.RawType, Target: "TEXT (fallback)",
			Message:     fmt.Sprintf("Unrecognized SQL Server type %q fell back to TEXT", col.RawType),
			Remediation: "Review and adjust target PostgreSQL data type in 01_pre_data.sql",
		}
	}
}

func translateDefault(engine conn.Engine, pgType, obj, rawDef string) (string, *Finding) {
	d := strings.TrimSpace(rawDef)
	// Strip outer redundant T-SQL parentheses like `((0))` or `(GETUTCDATE())`
	for strings.HasPrefix(d, "(") && strings.HasSuffix(d, ")") {
		inner := strings.TrimSpace(d[1 : len(d)-1])
		if isBalancedParens(inner) {
			d = inner
		} else {
			break
		}
	}
	u := strings.ToUpper(d)

	if u == "NULL" {
		return "NULL", nil
	}
	if pgType == "BOOLEAN" {
		switch u {
		case "0", "'0'", "B'0'", "FALSE":
			return "FALSE", nil
		case "1", "'1'", "B'1'", "TRUE":
			return "TRUE", nil
		}
	}
	if strings.HasPrefix(u, "N'") && strings.HasSuffix(d, "'") {
		return d[1:], nil // Strip SQL Server N'...' Unicode prefix
	}

	switch u {
	case "CURRENT_TIMESTAMP", "CURRENT_TIMESTAMP()", "NOW()", "GETDATE()", "SYSDATETIME()", "SYSDATE", "SYSTIMESTAMP":
		return "CURRENT_TIMESTAMP", nil
	case "GETUTCDATE()", "SYSUTCDATETIME()":
		return "(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')", nil
	case "NEWID()", "NEWSEQUENTIALID()", "UUID()", "SYS_GUID()":
		return "gen_random_uuid()", nil
	case "SUSER_SNAME()", "SYSTEM_USER", "USER":
		return "CURRENT_USER", nil
	}

	if strings.Contains(d, "0000-00-00") {
		return "NULL", &Finding{
			Object: obj, Category: "DEFAULT", Status: StatusCaveat, Source: rawDef, Target: "NULL",
			Message:     "Replaced invalid MySQL zero-date default (`0000-00-00`) with NULL (PostgreSQL rejects zero dates)",
			Remediation: "Confirm NULL or epoch ('1970-01-01') semantics in application code",
		}
	}

	if engine == conn.EngineMySQL && strings.HasPrefix(strings.ToLower(d), "b'") {
		return "B" + d[1:], nil
	}
	return d, nil
}

var (
	reTSQLTop       = regexp.MustCompile(`(?i)\bSELECT\s+TOP\s*\(?\s*(\d+)\s*\)?\s+`)
	reTSQLIsNull    = regexp.MustCompile(`(?i)\bISNULL\s*\(`)
	reMySQLIfNull   = regexp.MustCompile(`(?i)\bIFNULL\s*\(`)
	reTSQLLen       = regexp.MustCompile(`(?i)\bLEN\s*\(`)
	reTSQLNLiteral  = regexp.MustCompile(`\bN'([^']*)'`)
	reTSQLGetDate   = regexp.MustCompile(`(?i)\b(?:GETDATE|SYSDATETIME)\s*\(\s*\)`)
	reTSQLGetUTC    = regexp.MustCompile(`(?i)\b(?:GETUTCDATE|SYSUTCDATETIME)\s*\(\s*\)`)
	reTSQLNewID     = regexp.MustCompile(`(?i)\bNEWID\s*\(\s*\)`)
	reTSQLCharIndex = regexp.MustCompile(`(?i)\bCHARINDEX\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)`)
	reMySQLGroupCat = regexp.MustCompile(`(?i)\bGROUP_CONCAT\s*\(\s*([^)]+?)\s*\)`)
	reMySQLLimit2   = regexp.MustCompile(`(?i)\bLIMIT\s+(\d+)\s*,\s*(\d+)\b`)
	reBacktickIdent = regexp.MustCompile("`([^`]+)`")
	reBracketIdent  = regexp.MustCompile(`\[([^\]]+)\]`)
)

// TranslateQuery rewrites common MySQL or T-SQL query idioms into PostgreSQL-compatible SQL.
func TranslateQuery(engine conn.Engine, sqlText string, preserveCase bool) string {
	return translateSQLQuery(engine, sqlText, preserveCase)
}

// translateSQLQuery rewrites common MySQL / T-SQL dialect idioms in views and queries into PostgreSQL SQL.
func translateSQLQuery(engine conn.Engine, sqlText string, preserveCase bool) string {
	out := strings.TrimSpace(sqlText)
	if engine == conn.EngineSQLServer {
		// Handle SELECT TOP (N) -> SELECT ... LIMIT N
		if m := reTSQLTop.FindStringSubmatch(out); m != nil {
			n := m[1]
			out = reTSQLTop.ReplaceAllString(out, "SELECT ")
			out = strings.TrimRight(out, "; \t\n") + " LIMIT " + n
		}
		out = reTSQLIsNull.ReplaceAllString(out, "COALESCE(")
		out = reTSQLLen.ReplaceAllString(out, "LENGTH(")
		out = reTSQLNLiteral.ReplaceAllString(out, "'$1'")
		out = reTSQLGetDate.ReplaceAllString(out, "CURRENT_TIMESTAMP")
		out = reTSQLGetUTC.ReplaceAllString(out, "(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')")
		out = reTSQLNewID.ReplaceAllString(out, "gen_random_uuid()")
		out = reTSQLCharIndex.ReplaceAllString(out, "STRPOS($2, $1)")
		out = reBracketIdent.ReplaceAllStringFunc(out, func(m string) string {
			inner := m[1 : len(m)-1]
			if strings.EqualFold(inner, "dbo") {
				return "public"
			}
			return QuotePGIdent(NormalizeIdent(inner, preserveCase))
		})
	} else if engine == conn.EngineOracle {
		out = translateOracleSQL(out)
	} else {
		out = reMySQLIfNull.ReplaceAllString(out, "COALESCE(")
		out = reMySQLGroupCat.ReplaceAllString(out, "STRING_AGG(($1)::text, ',')")
		out = reMySQLLimit2.ReplaceAllString(out, "LIMIT $2 OFFSET $1")
		out = reBacktickIdent.ReplaceAllStringFunc(out, func(m string) string {
			inner := m[1 : len(m)-1]
			return QuotePGIdent(NormalizeIdent(inner, preserveCase))
		})
	}
	return out
}

func translateExpression(engine conn.Engine, expr string) string {
	return translateSQLQuery(engine, expr, false)
}

// SanitizeValue normalizes source MySQL/SQL Server cell values for strict PostgreSQL ingestion:
//   - Strips invalid NUL bytes (`\x00`) that cause PostgreSQL UTF8 encoding errors.
//   - Converts MySQL zero-dates (`0000-00-00` / `0000-00-00 00:00:00`) to NULL.
//   - Converts numeric `0`/`1` into booleans when targeting PostgreSQL BOOLEAN columns.
func SanitizeValue(engine conn.Engine, col catalog.Column, val any, opts Options) any {
	if val == nil {
		return nil
	}

	// Normalize byte slices to strings for non-binary columns so Postgres UTF-8 checks pass cleanly
	isBinary := false
	dt := strings.ToLower(col.DataType)
	if strings.Contains(dt, "blob") || strings.Contains(dt, "binary") || dt == "image" || dt == "rowversion" {
		isBinary = true
	}

	if b, ok := val.([]byte); ok {
		if isBinary {
			return b
		}
		val = string(b)
	}

	isBoolTarget := (engine == conn.EngineSQLServer && dt == "bit") ||
		(engine == conn.EngineMySQL && ((opts.TinyInt1AsBool && dt == "tinyint" && col.Length == 1) || dt == "bool" || dt == "boolean" || (dt == "bit" && col.Length <= 1)))

	if isBoolTarget {
		switch v := val.(type) {
		case bool:
			return v
		case int64:
			return v != 0
		case int:
			return v != 0
		case uint64:
			return v != 0
		case string:
			lv := strings.ToLower(strings.TrimSpace(v))
			if lv == "1" || lv == "true" || lv == "t" || lv == "\x01" {
				return true
			}
			if lv == "0" || lv == "false" || lv == "f" || lv == "\x00" {
				return false
			}
		}
	}

	if s, ok := val.(string); ok {
		if engine == conn.EngineMySQL && (strings.HasPrefix(s, "0000-00-00") || s == "0000-00-00 00:00:00") {
			return nil
		}
		if strings.ContainsRune(s, '\x00') {
			s = strings.ReplaceAll(s, "\x00", "")
		}
		// Ensure valid numeric string for unsigned bigint promoted to NUMERIC
		if dt == "int" || dt == "bigint" {
			if _, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
				return strings.TrimSpace(s)
			}
		}
		return s
	}

	return val
}

func quoteIdentSlice(cols []string, preserveCase bool) []string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = QuotePGIdent(NormalizeIdent(c, preserveCase))
	}
	return out
}

func isBalancedParens(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

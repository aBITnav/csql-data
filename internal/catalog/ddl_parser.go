package catalog

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/aBITnav/csql-data/internal/conn"
)

var (
	reCreateTable  = regexp.MustCompile(`(?is)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)\s*\(`)
	reCreateIndex  = regexp.MustCompile(`(?is)\bCREATE\s+(UNIQUE\s+)?(?:CLUSTERED\s+|NONCLUSTERED\s+)?INDEX\s+([^\s]+)\s+ON\s+([^\s(]+)\s*\(([^)]+)\)(?:\s+INCLUDE\s*\(([^)]+)\))?(?:\s+WHERE\s+(.+))?`)
	reCreateView   = regexp.MustCompile(`(?is)\bCREATE\s+(?:OR\s+REPLACE\s+|OR\s+ALTER\s+)?VIEW\s+([^\s]+)\s+AS\s+(.+)`)
	reCreateProc   = regexp.MustCompile(`(?is)\bCREATE\s+(?:OR\s+REPLACE\s+|OR\s+ALTER\s+)?(PROCEDURE|PROC|FUNCTION)\s+([^\s(]+)\s*(?:\(([^)]*)\)|([^A-Z]*?))?\s*(?:(?:RETURNS|RETURN)\s+([^\s]+)\s*)?(?:(?:AS|IS)\s+)?(BEGIN\b.+)$`)
	reIdentity     = regexp.MustCompile(`(?i)\bIDENTITY\s*(?:\(\s*(-?\d+)\s*,\s*(-?\d+)\s*\))?`)
	reGeneratedCol = regexp.MustCompile(`(?is)\bGENERATED\s+ALWAYS\s+AS\s*\((.+)\)\s*(STORED|VIRTUAL)?`)
	reDefault      = regexp.MustCompile(`(?i)\bDEFAULT\s+(\((?:[^()]+|\([^()]*\))*\)|'[^']*'|b'[01]+'|[^\s,]+)`)
	reFKInline    = regexp.MustCompile(`(?i)^(?:CONSTRAINT\s+([^\s]+)\s+)?FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+([^\s(]+)\s*\(([^)]+)\)(.*)`)
	rePKConstraint = regexp.MustCompile(`(?i)^(?:CONSTRAINT\s+([^\s]+)\s+)?PRIMARY\s+KEY\s*(?:CLUSTERED|NONCLUSTERED)?\s*\(([^)]+)\)`)
	reUniqueKey    = regexp.MustCompile(`(?i)^(?:CONSTRAINT\s+([^\s]+)\s+)?UNIQUE\s*(?:KEY|INDEX)?\s*(?:([^\s(]+)\s*)?\(((?:[^()]|\([^)]*\))+)\)`)
	reMySQLKey     = regexp.MustCompile(`(?i)^(?:(FULLTEXT|SPATIAL)\s+)?(?:KEY|INDEX)\s+([^\s(]+)\s*\(((?:[^()]|\([^)]*\))+)\)`)
	reCheck       = regexp.MustCompile(`(?i)^(?:CONSTRAINT\s+([^\s]+)\s+)?CHECK\s*\((.+)\)$`)
	reOnDelete    = regexp.MustCompile(`(?i)\bON\s+DELETE\s+(CASCADE|SET\s+NULL|SET\s+DEFAULT|RESTRICT|NO\s+ACTION)`)
	reOnUpdate    = regexp.MustCompile(`(?i)\bON\s+UPDATE\s+(CASCADE|SET\s+NULL|SET\s+DEFAULT|RESTRICT|NO\s+ACTION)`)
)

// ParseDDL parses offline MySQL or SQL Server SQL schema dumps into a canonical DatabaseSchema.
func ParseDDL(sqlText string, engine conn.Engine) (DatabaseSchema, error) {
	ds := DatabaseSchema{Engine: engine}
	stmts := splitDDLStatements(sqlText, engine)
	tblIdx := map[string]int{}

	for _, stmt := range stmts {
		s := strings.TrimSpace(stmt)
		if s == "" {
			continue
		}

		// CREATE TABLE
		if loc := reCreateTable.FindStringSubmatchIndex(s); loc != nil {
			rawName := s[loc[2]:loc[3]]
			bodyStart := loc[1]
			body, ok := extractBalancedBody(s, bodyStart-1)
			if !ok {
				continue
			}
			sch, tblName := splitSchemaTable(rawName, engine)
			tbl := Table{Schema: sch, Name: tblName}
			parseTableBody(&tbl, body, engine)
			tblIdx[strings.ToLower(tbl.Name)] = len(ds.Tables)
			ds.Tables = append(ds.Tables, tbl)
			continue
		}

		// Standalone CREATE [UNIQUE] INDEX ... [INCLUDE (...)] [WHERE ...]
		if m := reCreateIndex.FindStringSubmatch(s); m != nil {
			unique := strings.TrimSpace(m[1]) != ""
			idxName := cleanIdent(m[2])
			_, tblName := splitSchemaTable(m[3], engine)
			cols, prefixes := parseIdentListWithPrefix(m[4])
			var includeCols []string
			if strings.TrimSpace(m[5]) != "" {
				includeCols = parseIdentList(m[5])
			}
			whereExpr := strings.TrimSpace(m[6])
			// Strip trailing SQL Server storage options like `WITH (...) ON [PRIMARY]`
			if wIdx := strings.Index(strings.ToUpper(whereExpr), " WITH "); wIdx > 0 {
				whereExpr = strings.TrimSpace(whereExpr[:wIdx])
			}
			if onIdx := strings.Index(strings.ToUpper(whereExpr), " ON "); onIdx > 0 {
				whereExpr = strings.TrimSpace(whereExpr[:onIdx])
			}
			if pos, ok := tblIdx[strings.ToLower(tblName)]; ok {
				ds.Tables[pos].Indexes = append(ds.Tables[pos].Indexes, Index{
					Name:             idxName,
					Columns:          cols,
					IncludeColumns:   includeCols,
					PrefixLengths:    prefixes,
					Unique:           unique,
					NullsNotDistinct: unique && engine == conn.EngineSQLServer && whereExpr == "",
					Method:           "btree",
					WhereExpr:        whereExpr,
				})
			}
			continue
		}

		// CREATE PROCEDURE / FUNCTION
		if m := reCreateProc.FindStringSubmatch(s); m != nil {
			kind := strings.ToUpper(m[1])
			if kind == "PROC" {
				kind = "PROCEDURE"
			}
			sch, rName := splitSchemaTable(m[2], engine)
			params := strings.TrimSpace(m[3])
			if params == "" {
				params = strings.TrimSpace(m[4])
			}
			ds.Routines = append(ds.Routines, Routine{
				Schema:     sch,
				Name:       rName,
				Kind:       kind,
				Params:     params,
				ReturnType: strings.TrimSpace(m[5]),
				Body:       strings.TrimSpace(m[6]),
			})
			continue
		}

		// CREATE VIEW
		if m := reCreateView.FindStringSubmatch(s); m != nil {
			sch, vName := splitSchemaTable(m[1], engine)
			ds.Views = append(ds.Views, View{
				Schema:     sch,
				Name:       vName,
				Definition: strings.TrimSpace(m[2]),
			})
		}
	}

	if len(ds.Tables) == 0 && len(ds.Views) == 0 && len(ds.Routines) == 0 {
		return ds, fmt.Errorf("no CREATE TABLE, VIEW, or PROCEDURE statements found in %s DDL", engine)
	}
	return ds, nil
}

func parseTableBody(tbl *Table, body string, engine conn.Engine) {
	parts := splitTopLevelCSV(body)
	for _, rawPart := range parts {
		item := strings.TrimSpace(rawPart)
		if item == "" {
			continue
		}

		// PRIMARY KEY (...)
		if m := rePKConstraint.FindStringSubmatch(item); m != nil {
			tbl.PrimaryKey = parseIdentList(m[2])
			continue
		}

		// FOREIGN KEY (...) REFERENCES ...
		if m := reFKInline.FindStringSubmatch(item); m != nil {
			refSch, refTbl := splitSchemaTable(m[3], engine)
			fk := ForeignKey{
				Name:       cleanIdent(m[1]),
				Columns:    parseIdentList(m[2]),
				RefSchema:  refSch,
				RefTable:   refTbl,
				RefColumns: parseIdentList(m[4]),
			}
			if fk.Name == "" && len(fk.Columns) > 0 {
				fk.Name = fmt.Sprintf("fk_%s_%s", tbl.Name, fk.Columns[0])
			}
			if dm := reOnDelete.FindStringSubmatch(m[5]); dm != nil {
				fk.OnDelete = strings.ToUpper(dm[1])
			}
			if um := reOnUpdate.FindStringSubmatch(m[5]); um != nil {
				fk.OnUpdate = strings.ToUpper(um[1])
			}
			tbl.ForeignKeys = append(tbl.ForeignKeys, fk)
			continue
		}

		// UNIQUE KEY / CONSTRAINT ... UNIQUE (...)
		if m := reUniqueKey.FindStringSubmatch(item); m != nil {
			name := cleanIdent(m[1])
			if name == "" {
				name = cleanIdent(m[2])
			}
			cols, prefixes := parseIdentListWithPrefix(m[3])
			if name == "" && len(cols) > 0 {
				name = fmt.Sprintf("uq_%s_%s", tbl.Name, strings.Join(cols, "_"))
			}
			tbl.Indexes = append(tbl.Indexes, Index{
				Name:             name,
				Columns:          cols,
				PrefixLengths:    prefixes,
				Unique:           true,
				NullsNotDistinct: engine == conn.EngineSQLServer,
				Method:           "btree",
			})
			continue
		}

		// MySQL inline KEY / INDEX / FULLTEXT KEY / SPATIAL KEY
		if m := reMySQLKey.FindStringSubmatch(item); m != nil {
			method := "btree"
			if strings.EqualFold(m[1], "FULLTEXT") {
				method = "fulltext"
			} else if strings.EqualFold(m[1], "SPATIAL") {
				method = "spatial"
			}
			cols, prefixes := parseIdentListWithPrefix(m[3])
			tbl.Indexes = append(tbl.Indexes, Index{
				Name:          cleanIdent(m[2]),
				Columns:       cols,
				PrefixLengths: prefixes,
				Method:        method,
			})
			continue
		}

		// CHECK (...)
		if m := reCheck.FindStringSubmatch(item); m != nil {
			tbl.Checks = append(tbl.Checks, CheckConstraint{
				Name:       cleanIdent(m[1]),
				Expression: strings.TrimSpace(m[2]),
			})
			continue
		}

		// Otherwise: Column definition
		col, isInlinePK := parseColumnDef(item, engine)
		if col.Name != "" {
			tbl.Columns = append(tbl.Columns, col)
			if isInlinePK {
				tbl.PrimaryKey = append(tbl.PrimaryKey, col.Name)
			}
		}
	}
}

func parseColumnDef(def string, _ conn.Engine) (Column, bool) {
	colName, rest := readLeadingIdent(def)
	if colName == "" || rest == "" {
		return Column{}, false
	}

	rawType, tail := readTypeToken(rest)
	col := Column{
		Name:     colName,
		RawType:  rawType,
		Nullable: true,
	}

	// Parse base DataType + Length / Precision / Scale / EnumValues
	baseType, args := splitTypeArgs(rawType)
	col.DataType = strings.ToLower(baseType)
	if col.DataType == "enum" || col.DataType == "set" {
		col.EnumValues = ParseEnumValues(rawType)
	} else if args != "" {
		if strings.EqualFold(args, "max") {
			col.Length = -1
		} else if parts := strings.Split(args, ","); len(parts) == 2 {
			col.Precision, _ = strconv.Atoi(strings.TrimSpace(parts[0]))
			col.Scale, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
		} else {
			// Handle Oracle `VARCHAR2(255 CHAR)` or `VARCHAR2(100 BYTE)`
			argFields := strings.Fields(strings.TrimSpace(args))
			if len(argFields) > 0 {
				if n, err := strconv.Atoi(argFields[0]); err == nil {
					col.Length = n
					col.Precision = n
				}
			}
		}
	}

	upperTail := strings.ToUpper(tail)
	if strings.Contains(upperTail, "UNSIGNED") {
		col.Unsigned = true
		col.RawType += " UNSIGNED"
	}
	if strings.Contains(upperTail, "NOT NULL") {
		col.Nullable = false
	}
	if strings.Contains(upperTail, "AUTO_INCREMENT") {
		col.AutoIncrement = true
		col.IdentitySeed = 1
		col.IdentityStep = 1
	}
	if im := reIdentity.FindStringSubmatch(tail); im != nil {
		col.AutoIncrement = true
		col.IdentitySeed = 1
		col.IdentityStep = 1
		if im[1] != "" {
			col.IdentitySeed, _ = strconv.ParseInt(im[1], 10, 64)
		}
		if im[2] != "" {
			col.IdentityStep, _ = strconv.ParseInt(im[2], 10, 64)
		}
	}
	if strings.Contains(upperTail, "ON UPDATE CURRENT_TIMESTAMP") {
		col.OnUpdateNow = true
	}
	if gm := reGeneratedCol.FindStringSubmatch(tail); gm != nil {
		col.GeneratedExpr = strings.TrimSpace(gm[1])
		col.GeneratedStored = !strings.EqualFold(strings.TrimSpace(gm[2]), "VIRTUAL")
	}
	if dm := reDefault.FindStringSubmatch(tail); dm != nil {
		col.DefaultExpr = strings.TrimSpace(dm[1])
	}

	isPK := strings.Contains(upperTail, "PRIMARY KEY")
	if isPK {
		col.Nullable = false
	}
	return col, isPK
}

// ParseEnumValues extracts literal values from `enum('a','b','c')`.
func ParseEnumValues(rawType string) []string {
	start := strings.IndexByte(rawType, '(')
	end := strings.LastIndexByte(rawType, ')')
	if start < 0 || end <= start {
		return nil
	}
	parts := splitTopLevelCSV(rawType[start+1 : end])
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		v := strings.TrimSpace(p)
		v = strings.Trim(v, "'\"")
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func splitDDLStatements(sqlText string, engine conn.Engine) []string {
	// For SQL Server scripts separated by standalone `GO` batches, each batch is already an atomic DDL unit
	// (preserving internal semicolons inside CREATE PROCEDURE ... BEGIN ... END).
	if engine == conn.EngineSQLServer {
		reGO := regexp.MustCompile(`(?im)^\s*GO\s*$`)
		if reGO.MatchString(sqlText) {
			rawBatches := reGO.Split(sqlText, -1)
			var out []string
			for _, b := range rawBatches {
				if s := strings.TrimSpace(b); s != "" {
					out = append(out, s)
				}
			}
			return out
		}
	}
	if engine == conn.EngineOracle {
		reSlash := regexp.MustCompile(`(?m)^\s*/\s*$`)
		if reSlash.MatchString(sqlText) {
			rawBatches := reSlash.Split(sqlText, -1)
			var out []string
			for _, b := range rawBatches {
				if s := strings.TrimSpace(b); s != "" {
					out = append(out, s)
				}
			}
			return out
		}
	}

	var stmts []string
	var cur strings.Builder
	inSingle := false
	inLineComment := false
	inBlockComment := false

	for i := 0; i < len(sqlText); i++ {
		c := sqlText[i]
		next := byte(0)
		if i+1 < len(sqlText) {
			next = sqlText[i+1]
		}
		if inLineComment {
			if c == '\n' {
				inLineComment = false
				cur.WriteByte('\n')
			}
			continue
		}
		if inBlockComment {
			if c == '*' && next == '/' {
				inBlockComment = false
				i++
				cur.WriteByte(' ')
			}
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				if next == '\'' {
					cur.WriteByte(next)
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if (c == '-' && next == '-') || c == '#' {
			inLineComment = true
			continue
		}
		if c == '/' && next == '*' {
			inBlockComment = true
			i++
			continue
		}
		if c == '\'' {
			inSingle = true
			cur.WriteByte(c)
			continue
		}
		if c == ';' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				stmts = append(stmts, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		stmts = append(stmts, s)
	}
	return stmts
}

func extractBalancedBody(s string, openIdx int) (string, bool) {
	depth := 0
	inSingle := false
	for i := openIdx; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[openIdx+1 : i], true
			}
		}
	}
	return "", false
}

func splitTopLevelCSV(body string) []string {
	var parts []string
	var cur strings.Builder
	depth := 0
	inSingle := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				if i+1 < len(body) && body[i+1] == '\'' {
					cur.WriteByte(body[i+1])
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '(':
			depth++
			cur.WriteByte(c)
		case ')':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(c)
		case ',':
			if depth == 0 {
				parts = append(parts, cur.String())
				cur.Reset()
			} else {
				cur.WriteByte(c)
			}
		default:
			cur.WriteByte(c)
		}
	}
	if strings.TrimSpace(cur.String()) != "" {
		parts = append(parts, cur.String())
	}
	return parts
}

func readLeadingIdent(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if s[0] == '`' || s[0] == '"' || s[0] == '[' {
		endCh := s[0]
		if endCh == '[' {
			endCh = ']'
		}
		if idx := strings.IndexByte(s[1:], endCh); idx >= 0 {
			return s[1 : idx+1], strings.TrimSpace(s[idx+2:])
		}
	}
	i := 0
	for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' {
		i++
	}
	return cleanIdent(s[:i]), strings.TrimSpace(s[i:])
}

func readTypeToken(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	// Support bracketed T-SQL types like [nvarchar](255) or [datetime2](7)
	i := 0
	if s[0] == '[' {
		if end := strings.IndexByte(s, ']'); end > 0 {
			i = end + 1
		}
	}
	for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '(' {
		i++
	}
	// Consume optional parenthesized args e.g. decimal(18, 2) or enum('a','b')
	if i < len(s) && s[i] == '(' {
		depth := 0
		inSingle := false
		for ; i < len(s); i++ {
			c := s[i]
			if inSingle {
				if c == '\'' {
					inSingle = false
				}
				continue
			}
			if c == '\'' {
				inSingle = true
			} else if c == '(' {
				depth++
			} else if c == ')' {
				depth--
				if depth == 0 {
					i++
					break
				}
			}
		}
	}
	raw := strings.ReplaceAll(strings.ReplaceAll(s[:i], "[", ""), "]", "")
	return strings.TrimSpace(raw), strings.TrimSpace(s[i:])
}

func splitTypeArgs(rawType string) (string, string) {
	idx := strings.IndexByte(rawType, '(')
	if idx < 0 {
		return strings.TrimSpace(rawType), ""
	}
	end := strings.LastIndexByte(rawType, ')')
	if end <= idx {
		return strings.TrimSpace(rawType[:idx]), ""
	}
	return strings.TrimSpace(rawType[:idx]), strings.TrimSpace(rawType[idx+1 : end])
}

func splitSchemaTable(raw string, engine conn.Engine) (string, string) {
	parts := strings.Split(raw, ".")
	if len(parts) >= 2 {
		return cleanIdent(parts[len(parts)-2]), cleanIdent(parts[len(parts)-1])
	}
	defSch := "public"
	if engine == conn.EngineSQLServer {
		defSch = "dbo"
	}
	return defSch, cleanIdent(raw)
}

func parseIdentList(raw string) []string {
	cols, _ := parseIdentListWithPrefix(raw)
	return cols
}

func parseIdentListWithPrefix(raw string) ([]string, map[string]int) {
	parts := splitTopLevelCSV(raw)
	out := make([]string, 0, len(parts))
	var prefixes map[string]int
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		prefixLen := 0
		if idx := strings.IndexByte(tok, '('); idx > 0 {
			if end := strings.IndexByte(tok[idx:], ')'); end > 1 {
				if n, err := strconv.Atoi(strings.TrimSpace(tok[idx+1 : idx+end])); err == nil && n > 0 {
					prefixLen = n
				}
			}
			tok = tok[:idx]
		}
		fields := strings.Fields(tok)
		if len(fields) > 0 {
			name := cleanIdent(fields[0])
			out = append(out, name)
			if prefixLen > 0 {
				if prefixes == nil {
					prefixes = make(map[string]int)
				}
				prefixes[strings.ToLower(name)] = prefixLen
			}
		}
	}
	return out, prefixes
}

func cleanIdent(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "`\"[]")
	return s
}

package convert

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
)

var (
	reTSQLDeclare   = regexp.MustCompile(`(?im)^\s*DECLARE\s+@([a-zA-Z0-9_]+)\s+([a-zA-Z0-9_(),"'\s]+?)(?:\s*=\s*(.+?))?\s*;?\s*$`)
	reTSQLSet       = regexp.MustCompile(`(?im)^\s*SET\s+@([a-zA-Z0-9_]+)\s*=\s*(.+?)\s*;?\s*$`)
	reTSQLVarRef    = regexp.MustCompile(`@([a-zA-Z_][a-zA-Z0-9_]*)`)
	reTSQLTryStart  = regexp.MustCompile(`(?i)\bBEGIN\s+TRY\b`)
	reTSQLTryCatch  = regexp.MustCompile(`(?is)\bEND\s+TRY\s+BEGIN\s+CATCH\b`)
	reTSQLCatchEnd  = regexp.MustCompile(`(?i)\bEND\s+CATCH\b`)
	reTSQLRaiserror = regexp.MustCompile(`(?i)\bRAISERROR\s*\(\s*('[^']+')[^)]*\)`)
	reTSQLThrow     = regexp.MustCompile(`(?i)\bTHROW\s+\d+\s*,\s*('[^']+')\s*,\s*\d+\s*;?`)
	reMySQLSignal   = regexp.MustCompile(`(?i)\bSIGNAL\s+SQLSTATE\s+'[^']+'\s+SET\s+MESSAGE_TEXT\s*=\s*('[^']+')`)
	reIfBegin       = regexp.MustCompile(`(?im)^\s*IF\s+(.+?)\s+BEGIN\s*$`)
	reElseBegin     = regexp.MustCompile(`(?im)^\s*END\s+ELSE\s+BEGIN\s*$`)
)

// TranspileRoutine converts a MySQL or T-SQL stored procedure / function into idiomatic PL/pgSQL.
func TranspileRoutine(engine conn.Engine, pgSchema string, r catalog.Routine, preserveCase bool) (string, Finding) {
	pgName := NormalizeIdent(r.Name, preserveCase)
	qual := fmt.Sprintf("%s.%s", QuotePGIdent(pgSchema), QuotePGIdent(pgName))

	pgParams := translateRoutineParams(engine, r.Params, preserveCase)
	decls, body := transpileRoutineBody(engine, r.Body, preserveCase)

	var b strings.Builder
	kind := strings.ToUpper(r.Kind)
	if kind == "FUNCTION" {
		retType := mapSimpleRoutineType(r.ReturnType)
		fmt.Fprintf(&b, "CREATE OR REPLACE FUNCTION %s(%s)\nRETURNS %s\nLANGUAGE plpgsql AS $$\n", qual, pgParams, retType)
	} else {
		fmt.Fprintf(&b, "CREATE OR REPLACE PROCEDURE %s(%s)\nLANGUAGE plpgsql AS $$\n", qual, pgParams)
	}
	if len(decls) > 0 {
		b.WriteString("DECLARE\n")
		for _, d := range decls {
			fmt.Fprintf(&b, "  %s\n", d)
		}
	}
	b.WriteString("BEGIN\n")
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if strings.TrimSpace(line) != "" {
			fmt.Fprintf(&b, "  %s\n", line)
		}
	}
	b.WriteString("END;\n$$;\n")

	finding := Finding{
		Object:      pgName,
		Category:    "ROUTINE",
		Status:      StatusCaveat,
		Source:      strings.ToUpper(string(engine)) + " " + kind,
		Target:      "PL/pgSQL " + kind,
		Message:     "Transpiled routine declarations, variables, TRY/CATCH, and error signals to PL/pgSQL",
		Remediation: "Execute `05_routines.sql` in a staging branch and unit-test edge cases / result sets before production cutover",
	}
	return b.String(), finding
}

func translateRoutineParams(engine conn.Engine, rawParams string, preserveCase bool) string {
	rawParams = strings.TrimSpace(rawParams)
	if rawParams == "" {
		return ""
	}
	parts := strings.Split(rawParams, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		toks := strings.Fields(strings.TrimSpace(p))
		if len(toks) < 2 {
			continue
		}
		mode := ""
		idx := 0
		u0 := strings.ToUpper(toks[0])
		if u0 == "IN" || u0 == "OUT" || u0 == "INOUT" {
			mode = u0 + " "
			idx = 1
		}
		if idx+1 >= len(toks) {
			continue
		}
		name := strings.TrimPrefix(toks[idx], "@")
		name = "p_" + NormalizeIdent(name, preserveCase)
		pgType := mapSimpleRoutineType(toks[idx+1])
		// SQL Server trailing OUTPUT parameter
		if strings.EqualFold(toks[len(toks)-1], "OUTPUT") {
			mode = "OUT "
		}
		_ = engine
		out = append(out, fmt.Sprintf("%s%s %s", mode, name, pgType))
	}
	return strings.Join(out, ", ")
}

func transpileRoutineBody(engine conn.Engine, rawBody string, preserveCase bool) ([]string, string) {
	body := strings.TrimSpace(rawBody)
	// Strip outer BEGIN ... END wrapper
	if strings.HasPrefix(strings.ToUpper(body), "BEGIN") {
		body = strings.TrimSpace(body[5:])
	}
	upperEnd := strings.ToUpper(strings.TrimRight(body, "; \t\n"))
	if strings.HasSuffix(upperEnd, "END") {
		body = strings.TrimSpace(body[:len(upperEnd)-3])
	}

	var decls []string
	var keptLines []string

	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.EqualFold(trimmed, "SET NOCOUNT ON;") || strings.EqualFold(trimmed, "SET NOCOUNT ON") {
			continue
		}
		if m := reTSQLDeclare.FindStringSubmatch(trimmed); m != nil {
			vName := "v_" + NormalizeIdent(m[1], preserveCase)
			pgType := mapSimpleRoutineType(strings.TrimSpace(m[2]))
			if strings.TrimSpace(m[3]) != "" {
				expr := translateSQLQuery(engine, strings.TrimSpace(m[3]), preserveCase)
				decls = append(decls, fmt.Sprintf("%s %s := %s;", vName, pgType, expr))
			} else {
				decls = append(decls, fmt.Sprintf("%s %s;", vName, pgType))
			}
			continue
		}
		if m := reTSQLSet.FindStringSubmatch(trimmed); m != nil {
			vName := "v_" + NormalizeIdent(m[1], preserveCase)
			expr := translateSQLQuery(engine, strings.TrimSpace(m[2]), preserveCase)
			keptLines = append(keptLines, fmt.Sprintf("%s := %s;", vName, expr))
			continue
		}
		keptLines = append(keptLines, trimmed)
	}

	out := strings.Join(keptLines, "\n")
	out = reTSQLTryStart.ReplaceAllString(out, "BEGIN")
	out = reTSQLTryCatch.ReplaceAllString(out, "EXCEPTION WHEN OTHERS THEN")
	out = reTSQLCatchEnd.ReplaceAllString(out, "END;")
	out = reTSQLRaiserror.ReplaceAllString(out, "RAISE EXCEPTION $1;")
	out = reTSQLThrow.ReplaceAllString(out, "RAISE EXCEPTION $1;")
	out = reMySQLSignal.ReplaceAllString(out, "RAISE EXCEPTION $1;")
	out = reIfBegin.ReplaceAllString(out, "IF $1 THEN")
	out = reElseBegin.ReplaceAllString(out, "ELSE")

	out = translateSQLQuery(engine, out, preserveCase)
	if engine == conn.EngineOracle {
		out = translateOracleSQL(out)
	}
	// Rewrite remaining @var references to v_var
	out = reTSQLVarRef.ReplaceAllStringFunc(out, func(m string) string {
		return "v_" + NormalizeIdent(m[1:], preserveCase)
	})

	return decls, out
}

func mapSimpleRoutineType(raw string) string {
	dt := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "[]`\""))
	switch {
	case strings.HasPrefix(dt, "varchar2"), strings.HasPrefix(dt, "nvarchar2"), dt == "clob", dt == "nclob":
		return "TEXT"
	case strings.HasPrefix(dt, "number"):
		return "NUMERIC"
	case strings.HasPrefix(dt, "nvarchar"), strings.HasPrefix(dt, "varchar"), dt == "text", dt == "ntext":
		return "TEXT"
	case strings.HasPrefix(dt, "bigint"):
		return "BIGINT"
	case strings.HasPrefix(dt, "int"):
		return "INTEGER"
	case dt == "bit", dt == "bool", dt == "boolean":
		return "BOOLEAN"
	case dt == "money":
		return "NUMERIC(19,4)"
	case strings.HasPrefix(dt, "decimal"), strings.HasPrefix(dt, "numeric"):
		return "NUMERIC"
	case dt == "uniqueidentifier", dt == "uuid":
		return "UUID"
	case strings.HasPrefix(dt, "datetimeoffset"), dt == "timestamptz":
		return "TIMESTAMPTZ"
	case strings.HasPrefix(dt, "datetime"), dt == "timestamp":
		return "TIMESTAMP"
	default:
		if dt == "" {
			return "VOID"
		}
		return strings.ToUpper(dt)
	}
}

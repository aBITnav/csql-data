package convert

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
)

var (
	reOracleNVL      = regexp.MustCompile(`(?i)\bNVL\s*\(`)
	reOracleSysdate  = regexp.MustCompile(`(?i)\bSYSDATE\b`)
	reOracleSysGUID  = regexp.MustCompile(`(?i)\bSYS_GUID\s*\(\s*\)`)
	reOracleFromDual = regexp.MustCompile(`(?i)\s*\bFROM\s+DUAL\b`)
	reOracleRaiseApp = regexp.MustCompile(`(?i)\bRAISE_APPLICATION_ERROR\s*\(\s*-?\d+\s*,\s*('[^']+')\s*\)`)
	reOracleDBMSOut  = regexp.MustCompile(`(?i)\bDBMS_OUTPUT\.PUT_LINE\s*\(([^)]+)\)`)
)

// mapOracleType converts Oracle SQL data types (NUMBER, VARCHAR2, CLOB, BLOB, DATE, XMLTYPE, RAW, etc.)
// into idiomatic PostgreSQL types with precise caveats and remediation advice.
func mapOracleType(pgTable, pgCol string, col catalog.Column, opts Options) (string, []string, *Finding) {
	dt := strings.ToLower(strings.TrimSpace(col.DataType))
	rawLow := strings.ToLower(strings.TrimSpace(col.RawType))
	obj := pgTable + "." + pgCol

	switch {
	case dt == "number" || strings.HasPrefix(rawLow, "number"):
		// NUMBER(p, 0) -> SMALLINT / INTEGER / BIGINT; NUMBER(p, s) -> NUMERIC(p, s); bare NUMBER -> NUMERIC
		if col.Precision > 0 && col.Scale == 0 {
			switch {
			case col.Precision <= 4:
				return "SMALLINT", nil, nil
			case col.Precision <= 9:
				return "INTEGER", nil, nil
			case col.Precision <= 18:
				return "BIGINT", nil, nil
			default:
				return fmt.Sprintf("NUMERIC(%d,0)", col.Precision), nil, nil
			}
		}
		if col.Precision > 0 && col.Scale > 0 {
			return fmt.Sprintf("NUMERIC(%d,%d)", col.Precision, col.Scale), nil, nil
		}
		return "NUMERIC", nil, nil

	case dt == "varchar2" || dt == "nvarchar2" || dt == "varchar":
		if opts.CaseInsensitiveText {
			return "CITEXT", nil, nil
		}
		if col.Length > 0 {
			return fmt.Sprintf("VARCHAR(%d)", col.Length), nil, nil
		}
		return "TEXT", nil, nil

	case dt == "char" || dt == "nchar":
		if col.Length > 0 {
			return fmt.Sprintf("CHAR(%d)", col.Length), nil, nil
		}
		return "CHAR(1)", nil, nil

	case dt == "clob" || dt == "nclob" || dt == "long":
		return "TEXT", nil, nil

	case dt == "blob" || dt == "raw" || strings.Contains(rawLow, "long raw") || dt == "bfile":
		if col.Length == 16 && opts.Binary16AsUUID {
			return "UUID", nil, &Finding{
				Object: obj, Category: "TYPE", Status: StatusAuto, Source: col.RawType, Target: "UUID",
				Message: "Mapped Oracle RAW(16) (SYS_GUID pattern) to native PostgreSQL UUID",
			}
		}
		return "BYTEA", nil, nil

	case dt == "date":
		// CRITICAL Oracle edge case: Oracle DATE includes hours/minutes/seconds!
		return "TIMESTAMP(0) WITHOUT TIME ZONE", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusCaveat, Source: "DATE", Target: "TIMESTAMP(0) WITHOUT TIME ZONE",
			Message:     "Oracle DATE stores time-of-day (HH:MI:SS); mapped to TIMESTAMP(0) instead of PostgreSQL DATE to prevent silent time truncation",
			Remediation: "Downgrade to PostgreSQL DATE only if this column stores calendar dates with 00:00:00 time.",
		}

	case strings.Contains(rawLow, "timestamp") && strings.Contains(rawLow, "time zone"):
		return "TIMESTAMPTZ", nil, nil

	case strings.HasPrefix(dt, "timestamp"):
		return "TIMESTAMP WITHOUT TIME ZONE", nil, nil

	case dt == "binary_float" || dt == "float":
		return "REAL", nil, nil

	case dt == "binary_double":
		return "DOUBLE PRECISION", nil, nil

	case dt == "xmltype":
		return "XML", nil, nil

	case dt == "rowid" || dt == "urowid":
		return "TEXT", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusCaveat, Source: col.RawType, Target: "TEXT",
			Message:     "Oracle ROWID physical addresses have no direct PostgreSQL equivalent; stored as TEXT",
			Remediation: "Replace application ROWID lookups with logical PRIMARY KEY queries.",
		}

	default:
		return "TEXT", nil, &Finding{
			Object: obj, Category: "TYPE", Status: StatusManual, Source: col.RawType, Target: "TEXT",
			Message:     fmt.Sprintf("Unmapped Oracle type %q defaulted to TEXT", col.RawType),
			Remediation: "Review column type and cast appropriately in 01_pre_data.sql.",
		}
	}
}

// translateOracleSQL rewrites Oracle SQL & PL/SQL expressions into PostgreSQL equivalents.
func translateOracleSQL(sqlText string) string {
	out := sqlText
	out = reOracleNVL.ReplaceAllString(out, "COALESCE(")
	out = reOracleSysGUID.ReplaceAllString(out, "gen_random_uuid()")
	out = reOracleSysdate.ReplaceAllString(out, "CURRENT_TIMESTAMP")
	out = reOracleFromDual.ReplaceAllString(out, "")
	out = reOracleRaiseApp.ReplaceAllString(out, "RAISE EXCEPTION $1")
	out = reOracleDBMSOut.ReplaceAllString(out, "RAISE NOTICE '%', $1")
	return out
}

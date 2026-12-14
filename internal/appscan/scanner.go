package appscan

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Finding describes one non-PostgreSQL SQL dialect idiom found in application source code.
type Finding struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	RuleID      string `json:"ruleId"`
	Dialect     string `json:"dialect"` // mysql, sqlserver, oracle
	Severity    string `json:"severity"` // HIGH, MEDIUM, LOW
	Snippet     string `json:"snippet"`
	Suggestion  string `json:"suggestion"`
	Replacement string `json:"replacement,omitempty"`
}

// Report summarizes all SQL dialect findings across an application repository.
type Report struct {
	RootDir        string    `json:"rootDir"`
	FilesScanned   int       `json:"filesScanned"`
	FindingsCount  int       `json:"findingsCount"`
	HighCount      int       `json:"highCount"`
	MediumCount    int       `json:"mediumCount"`
	Findings       []Finding `json:"findings"`
	SuggestedPatch string    `json:"suggestedPatch,omitempty"`
}

type rule struct {
	ID         string
	Dialect    string
	Severity   string
	Pattern    *regexp.Regexp
	Suggestion string
	Replace    func(string) string
}

var dialectRules = []rule{
	{
		ID:         "MYSQL_IFNULL",
		Dialect:    "mysql",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bIFNULL\s*\(`),
		Suggestion: "Replace MySQL IFNULL(a, b) with ANSI PostgreSQL COALESCE(a, b).",
		Replace:    func(s string) string { return regexp.MustCompile(`(?i)\bIFNULL\s*\(`).ReplaceAllString(s, "COALESCE(") },
	},
	{
		ID:         "MSSQL_ISNULL",
		Dialect:    "sqlserver",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bISNULL\s*\([^)]+,`),
		Suggestion: "Replace T-SQL ISNULL(a, b) with ANSI PostgreSQL COALESCE(a, b).",
		Replace:    func(s string) string { return regexp.MustCompile(`(?i)\bISNULL\s*\(`).ReplaceAllString(s, "COALESCE(") },
	},
	{
		ID:         "ORACLE_NVL",
		Dialect:    "oracle",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bNVL\s*\(`),
		Suggestion: "Replace Oracle NVL(a, b) with ANSI PostgreSQL COALESCE(a, b).",
		Replace:    func(s string) string { return regexp.MustCompile(`(?i)\bNVL\s*\(`).ReplaceAllString(s, "COALESCE(") },
	},
	{
		ID:         "MYSQL_LIMIT_OFFSET_COMMA",
		Dialect:    "mysql",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bLIMIT\s+(\d+)\s*,\s*(\d+)\b`),
		Suggestion: "PostgreSQL rejects `LIMIT offset, count`; rewrite as `LIMIT count OFFSET offset`.",
		Replace: func(s string) string {
			re := regexp.MustCompile(`(?i)\bLIMIT\s+(\d+)\s*,\s*(\d+)\b`)
			return re.ReplaceAllString(s, "LIMIT $2 OFFSET $1")
		},
	},
	{
		ID:         "MSSQL_SELECT_TOP",
		Dialect:    "sqlserver",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bSELECT\s+TOP\s+\(?(\d+)\)?\b`),
		Suggestion: "PostgreSQL uses trailing `LIMIT N` instead of T-SQL `SELECT TOP N`.",
	},
	{
		ID:         "MSSQL_GETDATE",
		Dialect:    "sqlserver",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\b(?:GETDATE|GETUTCDATE|SYSDATETIME)\s*\(\s*\)`),
		Suggestion: "Replace T-SQL GETDATE()/GETUTCDATE() with PostgreSQL CURRENT_TIMESTAMP.",
		Replace:    func(s string) string { return regexp.MustCompile(`(?i)\b(?:GETDATE|GETUTCDATE|SYSDATETIME)\s*\(\s*\)`).ReplaceAllString(s, "CURRENT_TIMESTAMP") },
	},
	{
		ID:         "ORACLE_SYSDATE",
		Dialect:    "oracle",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bSYSDATE\b`),
		Suggestion: "Replace Oracle SYSDATE with PostgreSQL CURRENT_TIMESTAMP.",
		Replace:    func(s string) string { return regexp.MustCompile(`(?i)\bSYSDATE\b`).ReplaceAllString(s, "CURRENT_TIMESTAMP") },
	},
	{
		ID:         "MYSQL_ON_DUPLICATE_KEY",
		Dialect:    "mysql",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bON\s+DUPLICATE\s+KEY\s+UPDATE\b`),
		Suggestion: "Rewrite MySQL `ON DUPLICATE KEY UPDATE` as PostgreSQL `ON CONFLICT (...) DO UPDATE SET ...`.",
	},
	{
		ID:         "MYSQL_REPLACE_INTO",
		Dialect:    "mysql",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bREPLACE\s+INTO\b`),
		Suggestion: "Rewrite MySQL `REPLACE INTO` as PostgreSQL `INSERT INTO ... ON CONFLICT (...) DO UPDATE SET ...`.",
	},
	{
		ID:         "MYSQL_GROUP_CONCAT",
		Dialect:    "mysql",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bGROUP_CONCAT\s*\(`),
		Suggestion: "Replace MySQL `GROUP_CONCAT(col)` with PostgreSQL `STRING_AGG(col::text, ',')`.",
	},
	{
		ID:         "MYSQL_DATE_ADD",
		Dialect:    "mysql",
		Severity:   "MEDIUM",
		Pattern:    regexp.MustCompile(`(?i)\bDATE_ADD\s*\(`),
		Suggestion: "Replace MySQL `DATE_ADD(ts, INTERVAL N UNIT)` with PostgreSQL `ts + INTERVAL 'N unit'`.",
	},
	{
		ID:         "MSSQL_NOLOCK_HINT",
		Dialect:    "sqlserver",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bWITH\s*\(\s*NOLOCK\s*\)`),
		Suggestion: "Remove SQL Server `WITH (NOLOCK)`; PostgreSQL MVCC reads never block writers.",
		Replace:    func(s string) string { return regexp.MustCompile(`(?i)\s*\bWITH\s*\(\s*NOLOCK\s*\)`).ReplaceAllString(s, "") },
	},
	{
		ID:         "ORACLE_FROM_DUAL",
		Dialect:    "oracle",
		Severity:   "MEDIUM",
		Pattern:    regexp.MustCompile(`(?i)\bFROM\s+DUAL\b`),
		Suggestion: "Remove Oracle `FROM DUAL`; PostgreSQL allows SELECT without a FROM clause.",
		Replace:    func(s string) string { return regexp.MustCompile(`(?i)\s*\bFROM\s+DUAL\b`).ReplaceAllString(s, "") },
	},
	{
		ID:         "ORACLE_ROWNUM",
		Dialect:    "oracle",
		Severity:   "HIGH",
		Pattern:    regexp.MustCompile(`(?i)\bROWNUM\s*<=?\s*\d+`),
		Suggestion: "Replace Oracle `WHERE ROWNUM <= N` with PostgreSQL `LIMIT N`.",
	},
	{
		ID:         "MYSQL_SHOW_TABLES",
		Dialect:    "mysql",
		Severity:   "MEDIUM",
		Pattern:    regexp.MustCompile(`(?i)\bSHOW\s+(?:TABLES|DATABASES|CREATE\s+TABLE)\b`),
		Suggestion: "Query `information_schema.tables` or `pg_catalog.pg_tables` in PostgreSQL.",
	},
	{
		ID:         "MYSQL_AUTO_INCREMENT",
		Dialect:    "mysql",
		Severity:   "MEDIUM",
		Pattern:    regexp.MustCompile(`(?i)\bAUTO_INCREMENT\b`),
		Suggestion: "Replace MySQL `AUTO_INCREMENT` with PostgreSQL `GENERATED BY DEFAULT AS IDENTITY`.",
		Replace:    func(s string) string { return regexp.MustCompile(`(?i)\bAUTO_INCREMENT\b`).ReplaceAllString(s, "GENERATED BY DEFAULT AS IDENTITY") },
	},
	{
		ID:         "MSSQL_IDENTITY",
		Dialect:    "sqlserver",
		Severity:   "MEDIUM",
		Pattern:    regexp.MustCompile(`(?i)\bIDENTITY\s*\(\s*\d+\s*,\s*\d+\s*\)`),
		Suggestion: "Replace T-SQL `IDENTITY(1,1)` with PostgreSQL `GENERATED BY DEFAULT AS IDENTITY`.",
		Replace:    func(s string) string { return regexp.MustCompile(`(?i)\bIDENTITY\s*\(\s*\d+\s*,\s*\d+\s*\)`).ReplaceAllString(s, "GENERATED BY DEFAULT AS IDENTITY") },
	},
	{
		ID:         "MYSQL_SQL_BACKTICKS",
		Dialect:    "mysql",
		Severity:   "MEDIUM",
		Pattern:    regexp.MustCompile("(?i)\\b(?:SELECT|FROM|JOIN|UPDATE|INSERT\\s+INTO)\\s+`[a-zA-Z0-9_]+`"),
		Suggestion: "PostgreSQL uses double quotes (`\"ident\"`) rather than MySQL backticks (`` `ident` ``).",
	},
}

var allowedExts = map[string]bool{
	".go": true, ".py": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true,
	".java": true, ".kt": true, ".rb": true, ".php": true, ".sql": true, ".cs": true, ".rs": true,
}

var ignoredDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	"target": true, ".venv": true, "__pycache__": true, ".next": true,
}

// ScanDir walks rootDir for non-PostgreSQL SQL idioms in application code and optionally builds a unified patch preview.
func ScanDir(rootDir string, emitPatch bool) (Report, error) {
	rep := Report{RootDir: rootDir}
	var patchBuf strings.Builder

	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if ignoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !allowedExts[strings.ToLower(filepath.Ext(d.Name()))] {
			return nil
		}

		f, openErr := os.Open(path)
		if openErr != nil {
			return nil
		}
		defer f.Close()

		rep.FilesScanned++
		relPath, _ := filepath.Rel(rootDir, path)
		if relPath == "" {
			relPath = path
		}

		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		lineNum := 0
		for sc.Scan() {
			lineNum++
			line := sc.Text()
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			for _, rl := range dialectRules {
				if rl.Pattern.MatchString(line) {
					fnd := Finding{
						File:       relPath,
						Line:       lineNum,
						RuleID:     rl.ID,
						Dialect:    rl.Dialect,
						Severity:   rl.Severity,
						Snippet:    truncate(trimmed, 160),
						Suggestion: rl.Suggestion,
					}
					if rl.Replace != nil {
						rewritten := rl.Replace(line)
						if rewritten != line {
							fnd.Replacement = strings.TrimSpace(rewritten)
							if emitPatch {
								fmt.Fprintf(&patchBuf, "--- a/%s:%d (%s)\n- %s\n+ %s\n\n", relPath, lineNum, rl.ID, trimmed, fnd.Replacement)
							}
						}
					}
					rep.Findings = append(rep.Findings, fnd)
					rep.FindingsCount++
					if rl.Severity == "HIGH" {
						rep.HighCount++
					} else if rl.Severity == "MEDIUM" {
						rep.MediumCount++
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return rep, err
	}
	if emitPatch {
		rep.SuggestedPatch = patchBuf.String()
	}
	return rep, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

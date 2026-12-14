package convert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aBITnav/csql-data/internal/conn"
)

// Status classifies how cleanly a schema object translates to PostgreSQL.
type Status string

const (
	StatusAuto   Status = "AUTO_CONVERTED"
	StatusCaveat Status = "CONVERTED_WITH_CAVEAT"
	StatusManual Status = "MANUAL_REVIEW"
)

// Finding documents a specific translation decision, caveat, or manual-review item.
type Finding struct {
	Object      string `json:"object"`
	Category    string `json:"category"` // TYPE, DEFAULT, INDEX, VIEW, TRIGGER, CONSTRAINT
	Status      Status `json:"status"`
	Source      string `json:"source,omitempty"`
	Target      string `json:"target,omitempty"`
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
}

// Assessment is an AWS SCT / DMS-style migration readiness report.
type Assessment struct {
	SourceEngine     conn.Engine `json:"sourceEngine"`
	TargetEngine     conn.Engine `json:"targetEngine"`
	ReadinessScore   int         `json:"readinessScore"` // 0..100
	TotalTables      int         `json:"totalTables"`
	TotalColumns     int         `json:"totalColumns"`
	TotalIndexes     int         `json:"totalIndexes"`
	TotalForeignKeys int         `json:"totalForeignKeys"`
	TotalViews       int         `json:"totalViews"`
	AutoConverted    int         `json:"autoConverted"`
	WithCaveats      int         `json:"withCaveats"`
	ManualReview     int         `json:"manualReview"`
	HasFKCycle       bool        `json:"hasFkCycle"`
	LoadOrder        []string    `json:"loadOrder"`
	Findings         []Finding   `json:"findings,omitempty"`
}

// TargetDialect selects target PostgreSQL-compatible Google Cloud engine adaptations.
type TargetDialect string

const (
	DialectPostgres  TargetDialect = "postgres"   // Cloud SQL for PostgreSQL / standard PG 15+
	DialectAlloyDB   TargetDialect = "alloydb"    // AlloyDB for PostgreSQL (adds columnar engine hints)
	DialectSpannerPG TargetDialect = "spanner-pg" // Cloud Spanner PostgreSQL interface (bit-reversed sequences, no triggers/NOT VALID)
)

// ParseTargetDialect validates a target dialect flag.
func ParseTargetDialect(raw string) (TargetDialect, error) {
	switch TargetDialect(strings.ToLower(strings.TrimSpace(raw))) {
	case "", DialectPostgres, "cloudsql", "pg":
		return DialectPostgres, nil
	case DialectAlloyDB:
		return DialectAlloyDB, nil
	case DialectSpannerPG, "spanner":
		return DialectSpannerPG, nil
	default:
		return "", fmt.Errorf("unsupported --target-dialect %q (supported: postgres, alloydb, spanner-pg)", raw)
	}
}

// Options configures MySQL / SQL Server / SQLite -> PostgreSQL DDL & data conversion.
type Options struct {
	TargetDialect           TargetDialect
	TargetSchema            string // defaults to "public"
	PreserveSourceCase      bool   // if false, normalizes identifiers to idiomatic PG snake_case/lowercase
	PreserveDBOSchema       bool   // if false, maps SQL Server `dbo` -> TargetSchema ("public")
	TinyInt1AsBool          bool   // MySQL tinyint(1) -> BOOLEAN (default true)
	JSONAsJSONB             bool   // MySQL JSON -> JSONB (default true)
	EnumAsNativeType        bool   // MySQL ENUM -> CREATE TYPE ... AS ENUM (else TEXT + CHECK)
	IndexesConcurrently     bool   // emit CREATE INDEX CONCURRENTLY in post-data DDL
	FKNotValid              bool   // emit ADD CONSTRAINT ... FOREIGN KEY ... NOT VALID + VALIDATE
	PreserveMSSQLUniqueNull bool   // emit PG15+ UNIQUE NULLS NOT DISTINCT for SQL Server unique constraints
	Binary16AsUUID          bool   // MySQL BINARY(16) -> UUID (common Hibernate/UUID storage pattern)
	CaseInsensitiveText     bool   // map string columns to CITEXT for MySQL/MSSQL CI collation parity
	ConvertRoutines         bool   // transpile stored procedures/functions to PL/pgSQL (05_routines.sql)
}

// DefaultOptions returns production-recommended PostgreSQL target settings.
func DefaultOptions() Options {
	return Options{
		TargetDialect:           DialectPostgres,
		TargetSchema:            "public",
		TinyInt1AsBool:          true,
		JSONAsJSONB:             true,
		EnumAsNativeType:        true,
		FKNotValid:              true,
		PreserveMSSQLUniqueNull: true,
		ConvertRoutines:         true,
	}
}

// Result contains the complete 2-phase PostgreSQL DDL artifacts and readiness assessment.
type Result struct {
	Assessment   Assessment `json:"assessment"`
	PreDataSQL   string     `json:"preDataSql"`
	PostDataSQL  string     `json:"postDataSql"`
	SequencesSQL string     `json:"sequencesSql"`
	ViewsSQL     string     `json:"viewsSql,omitempty"`
	RoutinesSQL  string     `json:"routinesSql,omitempty"`
}

// WriteArtifacts writes structured migration SQL files and JSON/Markdown assessment reports to outDir.
func (r Result) WriteArtifacts(outDir string) ([]string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	var written []string
	writeOne := func(name, content string) error {
		if strings.TrimSpace(content) == "" {
			return nil
		}
		p := filepath.Join(outDir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return err
		}
		written = append(written, p)
		return nil
	}

	if err := writeOne("01_pre_data.sql", r.PreDataSQL); err != nil {
		return nil, err
	}
	if err := writeOne("02_post_data.sql", r.PostDataSQL); err != nil {
		return nil, err
	}
	if err := writeOne("03_sequences.sql", r.SequencesSQL); err != nil {
		return nil, err
	}
	if err := writeOne("04_views.sql", r.ViewsSQL); err != nil {
		return nil, err
	}
	if err := writeOne("05_routines.sql", r.RoutinesSQL); err != nil {
		return nil, err
	}

	rawJSON, err := json.MarshalIndent(r.Assessment, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeOne("assessment.json", string(rawJSON)+"\n"); err != nil {
		return nil, err
	}
	if err := writeOne("assessment.md", RenderAssessmentMarkdown(r.Assessment)); err != nil {
		return nil, err
	}
	return written, nil
}

// RenderAssessmentMarkdown produces a readable migration readiness report for engineering review.
func RenderAssessmentMarkdown(a Assessment) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Migration Assessment: %s → PostgreSQL\n\n", strings.ToUpper(string(a.SourceEngine)))
	fmt.Fprintf(&b, "- **Readiness Score:** **%d / 100**\n", a.ReadinessScore)
	fmt.Fprintf(&b, "- **Scope:** %d tables, %d columns, %d indexes, %d foreign keys, %d views\n",
		a.TotalTables, a.TotalColumns, a.TotalIndexes, a.TotalForeignKeys, a.TotalViews)
	fmt.Fprintf(&b, "- **Breakdown:** %d Auto-Converted | %d Caveats | %d Manual Review\n",
		a.AutoConverted, a.WithCaveats, a.ManualReview)
	if len(a.LoadOrder) > 0 {
		fmt.Fprintf(&b, "- **FK Topological Load Order:** `%s`\n", strings.Join(a.LoadOrder, "` → `"))
	}
	if a.HasFKCycle {
		b.WriteString("- **Warning:** Circular foreign-key cycle detected — FK constraints will be applied in `02_post_data.sql` after data load.\n")
	}

	if len(a.Findings) > 0 {
		b.WriteString("\n## Translation Findings & Action Items\n\n")
		b.WriteString("| Status | Object | Category | Source → Target | Notes & Remediation |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
		for _, f := range a.Findings {
			mapStr := ""
			if f.Source != "" || f.Target != "" {
				mapStr = fmt.Sprintf("`%s` → `%s`", f.Source, f.Target)
			}
			notes := f.Message
			if f.Remediation != "" {
				notes += " **Action:** " + f.Remediation
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s | %s |\n", f.Status, f.Object, f.Category, mapStr, notes)
		}
	}
	return b.String()
}

var pgReserved = map[string]bool{
	"all": true, "analyse": true, "analyze": true, "and": true, "any": true, "array": true,
	"as": true, "asc": true, "asymmetric": true, "authorization": true, "binary": true,
	"both": true, "case": true, "cast": true, "check": true, "collate": true, "column": true,
	"constraint": true, "create": true, "cross": true, "current_date": true, "current_role": true,
	"current_time": true, "current_timestamp": true, "current_user": true, "default": true,
	"deferrable": true, "desc": true, "distinct": true, "do": true, "else": true, "end": true,
	"except": true, "false": true, "for": true, "foreign": true, "from": true, "full": true,
	"grant": true, "group": true, "having": true, "in": true, "inner": true, "intersect": true,
	"into": true, "is": true, "join": true, "leading": true, "left": true, "like": true,
	"limit": true, "localtime": true, "localtimestamp": true, "natural": true, "not": true,
	"null": true, "offset": true, "on": true, "only": true, "or": true, "order": true,
	"outer": true, "overlaps": true, "placing": true, "primary": true, "references": true,
	"returning": true, "right": true, "select": true, "session_user": true, "similar": true,
	"some": true, "symmetric": true, "table": true, "then": true, "to": true, "trailing": true,
	"true": true, "union": true, "unique": true, "user": true, "using": true, "variadic": true,
	"when": true, "where": true, "window": true, "with": true,
}

// SafePGName enforces PostgreSQL's 63-byte NAMEDATALEN limit by deterministically hashing
// any identifier longer than 63 bytes to prevent silent truncation collisions.
func SafePGName(ident string) (string, bool) {
	if len(ident) <= 63 {
		return ident, false
	}
	sum := sha256.Sum256([]byte(ident))
	suffix := "_" + hex.EncodeToString(sum[:4]) // 9 bytes
	return ident[:63-len(suffix)] + suffix, true
}

// NormalizeIdent converts a MySQL/SQL Server identifier into a safe PostgreSQL identifier.
func NormalizeIdent(name string, preserveCase bool) string {
	clean := strings.TrimSpace(strings.Trim(name, "`\"[]"))
	if !preserveCase {
		clean = toSnakeLower(clean)
	}
	safe, _ := SafePGName(clean)
	return safe
}

// QuotePGIdent quotes a PostgreSQL identifier when it is reserved, mixed-case, or contains special chars.
func QuotePGIdent(ident string) string {
	if ident == "" {
		return `""`
	}
	needsQuote := pgReserved[strings.ToLower(ident)]
	if !needsQuote {
		for i, r := range ident {
			if i == 0 && !(r >= 'a' && r <= 'z' || r == '_') {
				needsQuote = true
				break
			}
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
				needsQuote = true
				break
			}
		}
	}
	if !needsQuote {
		return ident
	}
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

func toSnakeLower(s string) string {
	if s == "" {
		return ""
	}
	// If already lowercase/snake_case, keep as-is
	if s == strings.ToLower(s) {
		return s
	}
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				prev := rune(s[i-1])
				nextLower := i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z'
				if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') || (prev >= 'A' && prev <= 'Z' && nextLower) {
					b.WriteByte('_')
				}
			}
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

package roles

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
)

// Options configures MySQL / SQL Server / Oracle -> PostgreSQL role & Cloud SQL IAM migration.
type Options struct {
	SourceEngine     conn.Engine
	TargetSchema     string // default "public"
	CloudSQLInstance string // optional instance name for emitting `gcloud sql users create` IAM commands
	IAMDomain        string // optional domain e.g. "my-proj.iam" or "company.com" to map logins -> Cloud SQL IAM users
}

// SecurityFinding highlights overly broad privileges discovered in source grants.
type SecurityFinding struct {
	Principal   string `json:"principal"`
	Severity    string `json:"severity"` // HIGH, MEDIUM
	Privilege   string `json:"privilege"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

// Result holds generated PostgreSQL role/grant SQL, optional Cloud SQL IAM commands, and security findings.
type Result struct {
	SourceEngine    conn.Engine       `json:"sourceEngine"`
	UsersDetected   []string          `json:"usersDetected"`
	GrantsConverted int               `json:"grantsConverted"`
	SQL             string            `json:"sql"`
	IAMCommands     []string          `json:"iamCommands,omitempty"`
	SecurityFindings []SecurityFinding `json:"securityFindings,omitempty"`
}

var (
	reMySQLGrant = regexp.MustCompile(`(?i)^\s*GRANT\s+(.+?)\s+ON\s+([^\s]+)\s+TO\s+['"` + "`" + `]?([^'"` + "`" + `@\s]+)['"` + "`" + `]?(?:@['"` + "`" + `]?([^'"` + "`" + `\s;]+)['"` + "`" + `]?)?`)
	reMSSQLRole  = regexp.MustCompile(`(?i)^\s*ALTER\s+ROLE\s+\[?([a-zA-Z0-9_]+)\]?\s+ADD\s+MEMBER\s+\[?([a-zA-Z0-9_\\.\-]+)\]?`)
	reMSSQLGrant = regexp.MustCompile(`(?i)^\s*GRANT\s+(.+?)\s+ON\s+(?:OBJECT::|SCHEMA::)?([^\s]+)\s+TO\s+\[?([a-zA-Z0-9_\\.\-]+)\]?`)
	reOracleGrant = regexp.MustCompile(`(?i)^\s*GRANT\s+(.+?)(?:\s+ON\s+([^\s]+))?\s+TO\s+"?([a-zA-Z0-9_]+)"?`)
)

// ConvertGrants parses MySQL `SHOW GRANTS`, SQL Server T-SQL `GRANT`/`ALTER ROLE`, or Oracle `GRANT`
// scripts and produces idempotent PostgreSQL RBAC SQL, Cloud SQL IAM commands, and least-privilege findings.
func ConvertGrants(rawScript string, opts Options) Result {
	if opts.TargetSchema == "" {
		opts.TargetSchema = "public"
	}
	res := Result{SourceEngine: opts.SourceEngine}

	userSet := make(map[string]bool)
	var grantStmts []string

	addUser := func(rawUser string) string {
		u := strings.ToLower(strings.Trim(strings.TrimSpace(rawUser), "`\"'[]"))
		// Strip Windows domain prefix (DOMAIN\user -> user)
		if idx := strings.LastIndexByte(u, '\\'); idx >= 0 {
			u = u[idx+1:]
		}
		if u == "" || u == "root" || u == "sa" || u == "sys" || u == "system" {
			return ""
		}
		userSet[u] = true
		return u
	}

	lines := strings.Split(rawScript, "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rawLine), ";"))
		if line == "" || strings.HasPrefix(line, "--") || strings.HasPrefix(line, "#") {
			continue
		}

		// 1. SQL Server `ALTER ROLE db_datareader ADD MEMBER [app_ro]`
		if m := reMSSQLRole.FindStringSubmatch(line); len(m) == 3 {
			roleName := strings.ToLower(m[1])
			u := addUser(m[2])
			if u == "" {
				continue
			}
			pgUser := convert.QuotePGIdent(u)
			pgSchema := convert.QuotePGIdent(opts.TargetSchema)
			switch roleName {
			case "db_datareader":
				grantStmts = append(grantStmts,
					fmt.Sprintf("GRANT USAGE ON SCHEMA %s TO %s;", pgSchema, pgUser),
					fmt.Sprintf("GRANT SELECT ON ALL TABLES IN SCHEMA %s TO %s;", pgSchema, pgUser),
					fmt.Sprintf("ALTER DEFAULT PRIVILEGES IN SCHEMA %s GRANT SELECT ON TABLES TO %s;", pgSchema, pgUser),
				)
				res.GrantsConverted++
			case "db_datawriter":
				grantStmts = append(grantStmts,
					fmt.Sprintf("GRANT USAGE ON SCHEMA %s TO %s;", pgSchema, pgUser),
					fmt.Sprintf("GRANT INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %s TO %s;", pgSchema, pgUser),
					fmt.Sprintf("ALTER DEFAULT PRIVILEGES IN SCHEMA %s GRANT INSERT, UPDATE, DELETE ON TABLES TO %s;", pgSchema, pgUser),
				)
				res.GrantsConverted++
			case "db_owner", "sysadmin", "db_ddladmin":
				grantStmts = append(grantStmts,
					fmt.Sprintf("GRANT ALL PRIVILEGES ON SCHEMA %s TO %s;", pgSchema, pgUser),
					fmt.Sprintf("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA %s TO %s;", pgSchema, pgUser),
					fmt.Sprintf("GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %s TO %s;", pgSchema, pgUser),
				)
				res.GrantsConverted++
				res.SecurityFindings = append(res.SecurityFindings, SecurityFinding{
					Principal:   u,
					Severity:    "HIGH",
					Privilege:   roleName,
					Message:     fmt.Sprintf("Principal %q holds broad SQL Server role %q.", u, roleName),
					Remediation: "Split into separate read-only and app-write roles before production Cloud SQL cutover.",
				})
			}
			continue
		}

		// 2. MySQL `GRANT privs ON db.tbl TO 'user'@'host'`
		if opts.SourceEngine == conn.EngineMySQL || strings.Contains(line, "@") {
			if m := reMySQLGrant.FindStringSubmatch(line); len(m) >= 4 {
				privs := strings.ToUpper(strings.TrimSpace(m[1]))
				target := strings.TrimSpace(m[2])
				host := ""
				if len(m) >= 5 {
					host = strings.TrimSpace(m[4])
				}
				u := addUser(m[3])
				if u == "" {
					continue
				}
				if host == "%" {
					res.SecurityFindings = append(res.SecurityFindings, SecurityFinding{
						Principal:   u,
						Severity:    "MEDIUM",
						Privilege:   "HOST='%'",
						Message:     fmt.Sprintf("MySQL user %q allows connections from any host ('%%').", u),
						Remediation: "Use Cloud SQL Private IP + Cloud SQL Auth Proxy or IAM Authentication instead of wildcard host grants.",
					})
				}
				if strings.Contains(privs, "SUPER") || strings.Contains(privs, "ALL PRIVILEGES") {
					res.SecurityFindings = append(res.SecurityFindings, SecurityFinding{
						Principal:   u,
						Severity:    "HIGH",
						Privilege:   privs,
						Message:     fmt.Sprintf("MySQL user %q has superuser/ALL PRIVILEGES (%s); Cloud SQL does not allow native SUPERUSER.", u, privs),
						Remediation: "Scope down to least-privilege DML (SELECT, INSERT, UPDATE, DELETE) or `cloudsqlsuperuser` for admin roles only.",
					})
				}
				pgPrivs := mapPrivsToPG(privs)
				if pgPrivs != "" {
					grantStmts = append(grantStmts, buildPGGrant(pgPrivs, target, opts.TargetSchema, u)...)
					res.GrantsConverted++
				}
				continue
			}
		}

		// 3. SQL Server explicit `GRANT ... ON ... TO ...`
		if m := reMSSQLGrant.FindStringSubmatch(line); len(m) == 4 {
			privs := strings.ToUpper(strings.TrimSpace(m[1]))
			target := strings.TrimSpace(m[2])
			u := addUser(m[3])
			if u == "" {
				continue
			}
			pgPrivs := mapPrivsToPG(privs)
			if pgPrivs != "" {
				grantStmts = append(grantStmts, buildPGGrant(pgPrivs, target, opts.TargetSchema, u)...)
				res.GrantsConverted++
			}
			continue
		}

		// 4. Oracle `GRANT CONNECT, RESOURCE TO app_user` or `GRANT SELECT ON hr.emp TO ro_user`
		if m := reOracleGrant.FindStringSubmatch(line); len(m) == 4 {
			privs := strings.ToUpper(strings.TrimSpace(m[1]))
			target := strings.TrimSpace(m[2])
			u := addUser(m[3])
			if u == "" {
				continue
			}
			if strings.Contains(privs, "DBA") {
				res.SecurityFindings = append(res.SecurityFindings, SecurityFinding{
					Principal:   u,
					Severity:    "HIGH",
					Privilege:   "DBA",
					Message:     fmt.Sprintf("Oracle user %q holds DBA role; Cloud SQL maps admin privileges to `cloudsqlsuperuser`.", u),
					Remediation: "Grant `cloudsqlsuperuser` only to break-glass DBAs, not application accounts.",
				})
			}
			pgPrivs := mapPrivsToPG(privs)
			if pgPrivs != "" {
				if target == "" {
					target = "*.*"
				}
				grantStmts = append(grantStmts, buildPGGrant(pgPrivs, target, opts.TargetSchema, u)...)
				res.GrantsConverted++
			}
		}
	}

	var users []string
	for u := range userSet {
		users = append(users, u)
	}
	sort.Strings(users)
	res.UsersDetected = users

	var sqlBuf strings.Builder
	sqlBuf.WriteString("-- =============================================================================\n")
	fmt.Fprintf(&sqlBuf, "-- PostgreSQL Roles, Grants & Default Privileges (Migrated from %s by csql-data)\n", strings.ToUpper(string(opts.SourceEngine)))
	sqlBuf.WriteString("-- =============================================================================\n\n")

	for _, u := range users {
		qUser := convert.QuotePGIdent(u)
		fmt.Fprintf(&sqlBuf, "DO $$\nBEGIN\n  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%s') THEN\n    CREATE ROLE %s WITH LOGIN PASSWORD 'CHANGE_ME_BEFORE_CUTOVER';\n  END IF;\nEND $$;\n\n", u, qUser)
		if opts.IAMDomain != "" {
			iamUser := fmt.Sprintf("%s@%s", u, strings.TrimPrefix(opts.IAMDomain, "@"))
			inst := opts.CloudSQLInstance
			if inst == "" {
				inst = "<INSTANCE_NAME>"
			}
			res.IAMCommands = append(res.IAMCommands,
				fmt.Sprintf("gcloud sql users create %q --instance=%s --type=CLOUD_IAM_SERVICE_ACCOUNT", iamUser, inst))
			fmt.Fprintf(&sqlBuf, "-- Cloud SQL IAM binding for %s:\n-- GRANT %s TO %s;\n\n", iamUser, qUser, convert.QuotePGIdent(iamUser))
		}
	}

	seenStmt := make(map[string]bool)
	for _, st := range grantStmts {
		if seenStmt[st] {
			continue
		}
		seenStmt[st] = true
		sqlBuf.WriteString(st + "\n")
	}

	res.SQL = sqlBuf.String()
	return res
}

func mapPrivsToPG(raw string) string {
	if strings.Contains(raw, "ALL") || strings.Contains(raw, "CONTROL") || strings.Contains(raw, "DBA") {
		return "ALL PRIVILEGES"
	}
	if strings.Contains(raw, "USAGE") && !strings.Contains(raw, "SELECT") && !strings.Contains(raw, "INSERT") {
		return ""
	}
	var out []string
	for _, token := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"} {
		if strings.Contains(raw, token) {
			out = append(out, token)
		}
	}
	if strings.Contains(raw, "RESOURCE") || strings.Contains(raw, "CONNECT") {
		if len(out) == 0 {
			out = append(out, "SELECT", "INSERT", "UPDATE", "DELETE")
		}
	}
	return strings.Join(out, ", ")
}

func buildPGGrant(pgPrivs, rawTarget, targetSchema, user string) []string {
	pgUser := convert.QuotePGIdent(user)
	pgSchema := convert.QuotePGIdent(targetSchema)
	cleanTarget := strings.NewReplacer("`", "", "[", "", "]", "", "\"", "").Replace(rawTarget)

	// Wildcard db.* or *.*
	if cleanTarget == "*.*" || strings.HasSuffix(cleanTarget, ".*") || strings.EqualFold(cleanTarget, "dbo") {
		return []string{
			fmt.Sprintf("GRANT USAGE ON SCHEMA %s TO %s;", pgSchema, pgUser),
			fmt.Sprintf("GRANT %s ON ALL TABLES IN SCHEMA %s TO %s;", pgPrivs, pgSchema, pgUser),
			fmt.Sprintf("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %s TO %s;", pgSchema, pgUser),
			fmt.Sprintf("ALTER DEFAULT PRIVILEGES IN SCHEMA %s GRANT %s ON TABLES TO %s;", pgSchema, pgPrivs, pgUser),
		}
	}

	// Specific table (e.g. app.orders or dbo.orders)
	tbl := cleanTarget
	if parts := strings.Split(cleanTarget, "."); len(parts) == 2 {
		tbl = parts[1]
	}
	qTbl := convert.QuotePGIdent(convert.NormalizeIdent(tbl, false))
	return []string{
		fmt.Sprintf("GRANT USAGE ON SCHEMA %s TO %s;", pgSchema, pgUser),
		fmt.Sprintf("GRANT %s ON TABLE %s.%s TO %s;", pgPrivs, pgSchema, qTbl, pgUser),
	}
}

package conn

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"cloud.google.com/go/cloudsqlconn"
	"cloud.google.com/go/cloudsqlconn/mysql/mysql"
	"cloud.google.com/go/cloudsqlconn/postgres/pgxv5"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
	_ "github.com/sijms/go-ora/v2"
	_ "modernc.org/sqlite"
)

// Engine identifies a supported relational database engine.
type Engine string

const (
	EnginePostgres  Engine = "postgres"
	EngineMySQL     Engine = "mysql"
	EngineSQLServer Engine = "sqlserver"
	EngineOracle    Engine = "oracle"
	EngineSQLite    Engine = "sqlite"
)

// ParseEngine normalizes user-supplied engine names.
func ParseEngine(raw string) (Engine, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "postgres", "postgresql", "pg":
		return EnginePostgres, nil
	case "mysql", "mariadb":
		return EngineMySQL, nil
	case "sqlserver", "mssql", "tsql", "sql-server":
		return EngineSQLServer, nil
	case "oracle", "ora", "oracledb", "plsql":
		return EngineOracle, nil
	case "sqlite", "sqlite3":
		return EngineSQLite, nil
	default:
		return "", fmt.Errorf("unsupported database engine %q (supported: postgres, mysql, sqlserver, oracle, sqlite)", raw)
	}
}

// Target describes a parsed database target (either standard DSN or `cloudsql://project:region:instance/db`).
type Target struct {
	Raw            string `json:"raw"`
	Engine         Engine `json:"engine"`
	IsCloudSQL     bool   `json:"isCloudSql"`
	ConnectionName string `json:"connectionName,omitempty"`
	Database       string `json:"database,omitempty"`
	User           string `json:"user,omitempty"`
	Password       string `json:"-"`
	IAMAuth        bool   `json:"iamAuth,omitempty"`
	IPType         string `json:"ipType,omitempty"` // auto, public, private, psc
}

// ParseTarget parses either a standard URI (`postgres://`, `mysql://`, `sqlserver://`)
// or a Cloud SQL URI (`cloudsql://[user[:pass]@]project:region:instance/dbname?engine=postgres&iam=true&ip=private`).
func ParseTarget(raw string, engineHint string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, errors.New("database target URI cannot be empty")
	}

	// Handle `cloudsql://[user[:pass]@]project:region:instance[/db][?query]` directly because
	// Cloud SQL connection names contain two colons which standard url.Parse rejects as invalid port.
	if strings.HasPrefix(strings.ToLower(s), "cloudsql://") {
		return parseCloudSQLURI(s, engineHint)
	}

	u, err := url.Parse(s)
	if err != nil {
		return Target{}, fmt.Errorf("invalid database URI: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "postgres", "postgresql":
		t := Target{
			Raw:      s,
			Engine:   EnginePostgres,
			Database: strings.TrimPrefix(u.Path, "/"),
		}
		if u.User != nil {
			t.User = u.User.Username()
			t.Password, _ = u.User.Password()
		}
		return t, nil

	case "mysql":
		t := Target{
			Raw:      s,
			Engine:   EngineMySQL,
			Database: strings.TrimPrefix(u.Path, "/"),
		}
		if u.User != nil {
			t.User = u.User.Username()
			t.Password, _ = u.User.Password()
		}
		return t, nil

	case "sqlserver", "mssql":
		t := Target{
			Raw:      s,
			Engine:   EngineSQLServer,
			Database: u.Query().Get("database"),
		}
		if t.Database == "" {
			t.Database = strings.TrimPrefix(u.Path, "/")
		}
		if u.User != nil {
			t.User = u.User.Username()
			t.Password, _ = u.User.Password()
		}
		return t, nil

	case "rds":
		eng := EnginePostgres
		if hint := u.Query().Get("engine"); hint != "" {
			if parsed, err := ParseEngine(hint); err == nil {
				eng = parsed
			}
		} else if engineHint != "" {
			if parsed, err := ParseEngine(engineHint); err == nil {
				eng = parsed
			}
		}
		t := Target{Raw: s, Engine: eng, Database: strings.TrimPrefix(u.Path, "/"), IAMAuth: true}
		if u.User != nil {
			t.User = u.User.Username()
		}
		return t, nil

	case "azuresql":
		eng := EngineSQLServer
		if hint := u.Query().Get("engine"); hint != "" {
			if parsed, err := ParseEngine(hint); err == nil {
				eng = parsed
			}
		} else if engineHint != "" {
			if parsed, err := ParseEngine(engineHint); err == nil {
				eng = parsed
			}
		}
		dbName := u.Query().Get("database")
		if dbName == "" {
			dbName = strings.TrimPrefix(u.Path, "/")
		}
		t := Target{Raw: s, Engine: eng, Database: dbName, IAMAuth: true}
		if u.User != nil {
			t.User = u.User.Username()
		}
		return t, nil

	case "oracle", "oracledb":
		t := Target{
			Raw:      s,
			Engine:   EngineOracle,
			Database: strings.TrimPrefix(u.Path, "/"),
		}
		if u.User != nil {
			t.User = u.User.Username()
			t.Password, _ = u.User.Password()
		}
		return t, nil

	case "sqlite", "sqlite3":
		dbPath := strings.TrimPrefix(s, u.Scheme+"://")
		if dbPath == "" {
			dbPath = ":memory:"
		}
		return Target{
			Raw:      dbPath,
			Engine:   EngineSQLite,
			Database: dbPath,
		}, nil

	default:
		if engineHint != "" {
			eng, err := ParseEngine(engineHint)
			if err != nil {
				return Target{}, err
			}
			return Target{Raw: s, Engine: eng}, nil
		}
		return Target{}, fmt.Errorf("unsupported URI scheme %q (use postgres://, mysql://, sqlserver://, sqlite://, or cloudsql://)", u.Scheme)
	}
}

func parseCloudSQLURI(raw, engineHint string) (Target, error) {
	rest := raw[len("cloudsql://"):]
	var rawQuery string
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		rawQuery = rest[idx+1:]
		rest = rest[:idx]
	}
	var dbName string
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		dbName = strings.TrimPrefix(rest[idx+1:], "/")
		rest = rest[:idx]
	}

	var user, pass string
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		cred := rest[:at]
		rest = rest[at+1:]
		if colon := strings.IndexByte(cred, ':'); colon >= 0 {
			user, _ = url.QueryUnescape(cred[:colon])
			pass, _ = url.QueryUnescape(cred[colon+1:])
		} else {
			user, _ = url.QueryUnescape(cred)
		}
	}

	cn := rest
	parts := strings.Split(cn, ":")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Target{}, fmt.Errorf("invalid cloudsql:// connection name %q (expected project:region:instance)", cn)
	}

	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return Target{}, fmt.Errorf("invalid cloudsql:// query params: %w", err)
	}
	engRaw := q.Get("engine")
	if engRaw == "" {
		engRaw = engineHint
	}
	if engRaw == "" {
		engRaw = "postgres"
	}
	eng, err := ParseEngine(engRaw)
	if err != nil {
		return Target{}, err
	}

	ipType := strings.ToLower(q.Get("ip"))
	if ipType == "" {
		ipType = "auto"
	}

	return Target{
		Raw:            raw,
		Engine:         eng,
		IsCloudSQL:     true,
		ConnectionName: cn,
		Database:       dbName,
		User:           user,
		Password:       pass,
		IAMAuth:        strings.EqualFold(q.Get("iam"), "true") || q.Get("iam") == "1",
		IPType:         ipType,
	}, nil
}

// Handle bundles an open *sql.DB, its parsed Target, and a clean Shutdown hook (for embedded Cloud SQL dialers).
type Handle struct {
	DB      *sql.DB
	Target  Target
	cleanup func() error
}

// Close releases the database pool and any embedded Cloud SQL connector resources.
func (h *Handle) Close() error {
	var errs []error
	if h.DB != nil {
		if err := h.DB.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if h.cleanup != nil {
		if err := h.cleanup(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Open connects to either a standard database DSN or a Cloud SQL instance over mTLS 1.3 + optional IAM AuthN.
func Open(ctx context.Context, rawURI, engineHint string, maxConns int) (*Handle, error) {
	t, err := ParseTarget(rawURI, engineHint)
	if err != nil {
		return nil, err
	}
	if maxConns <= 0 {
		maxConns = 16
	}

	var (
		db      *sql.DB
		cleanup func() error
	)

	if t.IsCloudSQL {
		var opts []cloudsqlconn.Option
		if t.IAMAuth {
			opts = append(opts, cloudsqlconn.WithIAMAuthN())
		}
		switch t.IPType {
		case "private":
			opts = append(opts, cloudsqlconn.WithDefaultDialOptions(cloudsqlconn.WithPrivateIP()))
		case "public":
			opts = append(opts, cloudsqlconn.WithDefaultDialOptions(cloudsqlconn.WithPublicIP()))
		case "psc":
			opts = append(opts, cloudsqlconn.WithDefaultDialOptions(cloudsqlconn.WithPSC()))
		}

		switch t.Engine {
		case EnginePostgres:
			driverName := fmt.Sprintf("cloudsql-pg-%d", time.Now().UnixNano())
			cleanup, err = pgxv5.RegisterDriver(driverName, opts...)
			if err != nil {
				return nil, fmt.Errorf("registering Cloud SQL Postgres driver: %w", err)
			}
			dbName := t.Database
			if dbName == "" {
				dbName = "postgres"
			}
			dsn := fmt.Sprintf("host=%s user=%s dbname=%s sslmode=disable", t.ConnectionName, t.User, dbName)
			if t.Password != "" {
				dsn += fmt.Sprintf(" password=%s", t.Password)
			}
			db, err = sql.Open(driverName, dsn)

		case EngineMySQL:
			driverName := fmt.Sprintf("cloudsql-mysql-%d", time.Now().UnixNano())
			cleanup, err = mysql.RegisterDriver(driverName, opts...)
			if err != nil {
				return nil, fmt.Errorf("registering Cloud SQL MySQL driver: %w", err)
			}
			auth := t.User
			if t.Password != "" {
				auth += ":" + t.Password
			}
			dsn := fmt.Sprintf("%s@%s(%s)/%s?parseTime=true", auth, driverName, t.ConnectionName, t.Database)
			if t.IAMAuth {
				dsn += "&allowCleartextPasswords=true"
			}
			db, err = sql.Open("mysql", dsn)

		case EngineSQLServer:
			// Use an ephemeral loopback listener forwarding through cloudsqlconn.Dialer for go-mssqldb.
			dialer, dErr := cloudsqlconn.NewDialer(ctx, opts...)
			if dErr != nil {
				return nil, fmt.Errorf("creating Cloud SQL dialer for SQL Server: %w", dErr)
			}
			ln, lErr := net.Listen("tcp", "127.0.0.1:0")
			if lErr != nil {
				_ = dialer.Close()
				return nil, lErr
			}
			go forwardLoop(ctx, ln, dialer, t.ConnectionName)
			cleanup = func() error {
				_ = ln.Close()
				return dialer.Close()
			}
			u := &url.URL{
				Scheme: "sqlserver",
				Host:   ln.Addr().String(),
				User:   url.UserPassword(t.User, t.Password),
			}
			q := u.Query()
			if t.Database != "" {
				q.Set("database", t.Database)
			}
			q.Set("encrypt", "disable")
			u.RawQuery = q.Encode()
			db, err = sql.Open("sqlserver", u.String())
		}
	} else {
		resolvedRaw, authErr := resolveMultiCloudAuth(ctx, t)
		if authErr != nil {
			return nil, fmt.Errorf("resolving cloud auth for %s: %w", t.Engine, authErr)
		}
		switch t.Engine {
		case EnginePostgres:
			db, err = sql.Open("pgx", resolvedRaw)
		case EngineMySQL:
			dsn := normalizeMySQLDSN(resolvedRaw)
			db, err = sql.Open("mysql", dsn)
		case EngineSQLServer:
			db, err = sql.Open("sqlserver", resolvedRaw)
		case EngineOracle:
			db, err = sql.Open("oracle", resolvedRaw)
		case EngineSQLite:
			db, err = sql.Open("sqlite", t.Raw)
			if err == nil {
				maxConns = 1 // SQLite single-writer lock safety
				_, _ = db.ExecContext(ctx, "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
			}
		}
	}

	if err != nil {
		if cleanup != nil {
			_ = cleanup()
		}
		return nil, fmt.Errorf("opening %s connection: %w", t.Engine, err)
	}

	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns / 2)
	db.SetConnMaxLifetime(15 * time.Minute)

	pingCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		if cleanup != nil {
			_ = cleanup()
		}
		return nil, fmt.Errorf("pinging %s database: %w", t.Engine, err)
	}

	return &Handle{DB: db, Target: t, cleanup: cleanup}, nil
}

func normalizeMySQLDSN(raw string) string {
	if !strings.HasPrefix(strings.ToLower(raw), "mysql://") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":3306"
	}
	auth := ""
	if u.User != nil {
		auth = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			auth += ":" + pw
		}
		auth += "@"
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	q := u.Query()
	if q.Get("parseTime") == "" {
		q.Set("parseTime", "true")
	}
	return fmt.Sprintf("%stcp(%s)/%s?%s", auth, host, dbName, q.Encode())
}

func forwardLoop(ctx context.Context, ln net.Listener, d *cloudsqlconn.Dialer, cn string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(client net.Conn) {
			defer client.Close()
			remote, err := d.Dial(ctx, cn)
			if err != nil {
				return
			}
			defer remote.Close()
			done := make(chan struct{}, 2)
			go func() { _, _ = copyStream(remote, client); done <- struct{}{} }()
			go func() { _, _ = copyStream(client, remote); done <- struct{}{} }()
			<-done
		}(c)
	}
}

func copyStream(dst, src net.Conn) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			w, wErr := dst.Write(buf[:n])
			total += int64(w)
			if wErr != nil {
				return total, wErr
			}
		}
		if rErr != nil {
			return total, rErr
		}
	}
}

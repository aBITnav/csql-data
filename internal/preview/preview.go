package preview

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/portable"
	"github.com/aBITnav/csql-data/internal/storage"
)

// Branch records an active ephemeral PR preview database branch.
type Branch struct {
	PRNumber          int       `json:"prNumber"`
	Name              string    `json:"name"`
	Engine            conn.Engine `json:"engine"`
	DSN               string    `json:"dsn"`
	SchemaName        string    `json:"schemaName,omitempty"`
	SQLiteFile        string    `json:"sqliteFile,omitempty"`
	GoldenBundle      string    `json:"goldenBundle"`
	RowsHydrated      int64     `json:"rowsHydrated"`
	MigrationsApplied []string  `json:"migrationsApplied,omitempty"`
	CreatedAt         time.Time `json:"createdAt"`
	DurationSec       float64   `json:"durationSeconds"`
}

// UpOptions configures spinning up an ephemeral PR preview branch from an anonymized golden bundle.
type UpOptions struct {
	PRNumber      int
	Slug          string
	GoldenURI     string // local dir or gs://bucket/golden-5pct bundle produced by `subset --mask-pii`
	GCSEndpoint   string
	SharedBaseURI string // optional shared Cloud SQL/PG base URI; if empty, creates isolated SQLite preview branch
	RegistryDir   string // default ".csql-previews"
	MigrationsDir string // optional folder of ordered *.sql migrations to apply after hydration
}

// Up provisions an isolated per-PR database branch in seconds (at ~$0 incremental compute cost on shared Cloud SQL
// or locally via SQLite), hydrates it from the anonymized golden bundle, and applies pending migrations.
func Up(ctx context.Context, opts UpOptions) (Branch, error) {
	if opts.PRNumber <= 0 {
		return Branch{}, fmt.Errorf("--pr must be a positive pull request number")
	}
	if opts.RegistryDir == "" {
		opts.RegistryDir = ".csql-previews"
	}
	if err := os.MkdirAll(opts.RegistryDir, 0o755); err != nil {
		return Branch{}, err
	}
	start := time.Now()

	slug := sanitizeSlug(opts.Slug)
	branchName := fmt.Sprintf("pr_%d", opts.PRNumber)
	if slug != "" {
		branchName += "_" + slug
	}

	br := Branch{
		PRNumber:     opts.PRNumber,
		Name:         branchName,
		GoldenBundle: opts.GoldenURI,
		CreatedAt:    time.Now().UTC(),
	}

	var targetDB *sql.DB
	var cleanup func()

	if strings.TrimSpace(opts.SharedBaseURI) == "" {
		// Fast zero-cost local/CI SQLite preview branch
		dbPath := filepath.Join(opts.RegistryDir, branchName+".db")
		_ = os.Remove(dbPath)
		h, err := conn.Open(ctx, "sqlite://"+dbPath, "sqlite", 4)
		if err != nil {
			return br, err
		}
		targetDB = h.DB
		cleanup = func() { _ = h.Close() }
		br.Engine = conn.EngineSQLite
		br.SQLiteFile = dbPath
		br.DSN = "sqlite://" + dbPath
	} else {
		// Isolated schema branch on shared dev Cloud SQL / PostgreSQL instance (zero new instance billing!)
		h, err := conn.Open(ctx, opts.SharedBaseURI, "", 4)
		if err != nil {
			return br, err
		}
		targetDB = h.DB
		cleanup = func() { _ = h.Close() }
		br.Engine = h.Target.Engine
		br.SchemaName = branchName
		if h.Target.Engine == conn.EnginePostgres {
			if _, err := targetDB.ExecContext(ctx, fmt.Sprintf(`CREATE SCHEMA IF NOT EXISTS "%s"`, branchName)); err != nil {
				cleanup()
				return br, fmt.Errorf("creating preview schema %s: %w", branchName, err)
			}
			_, _ = targetDB.ExecContext(ctx, fmt.Sprintf(`SET search_path TO "%s", public`, branchName))
		}
		sep := "?"
		if strings.Contains(opts.SharedBaseURI, "?") {
			sep = "&"
		}
		br.DSN = opts.SharedBaseURI + sep + "search_path=" + branchName
	}
	defer cleanup()

	// 1. Hydrate from anonymized golden csdp/v1 bundle (local or gs://)
	if opts.GoldenURI != "" {
		st, err := storage.Open(ctx, opts.GoldenURI, opts.GCSEndpoint)
		if err != nil {
			return br, fmt.Errorf("opening golden bundle %s: %w", opts.GoldenURI, err)
		}
		defer st.Close()

		convOpts := convert.DefaultOptions()
		if br.SchemaName != "" {
			convOpts.TargetSchema = br.SchemaName
		}
		unpRep, err := portable.Unpack(ctx, portable.UnpackOptions{
			Store:       st,
			TargetDB:    targetDB,
			TargetEng:   br.Engine,
			ConvertOpts: convOpts,
		})
		if err != nil {
			return br, fmt.Errorf("hydrating preview branch from golden bundle: %w", err)
		}
		br.RowsHydrated = unpRep.RowsLoaded
	}

	// 2. Apply pending PR migrations in sorted filename order
	if opts.MigrationsDir != "" {
		applied, err := applyMigrationsDir(ctx, targetDB, opts.MigrationsDir)
		if err != nil {
			return br, fmt.Errorf("applying PR migrations: %w", err)
		}
		br.MigrationsApplied = applied
	}

	br.DurationSec = float64(int64(time.Since(start).Seconds()*1000+0.5)) / 1000
	if err := saveBranch(opts.RegistryDir, br); err != nil {
		return br, err
	}
	return br, nil
}

// Down tears down an ephemeral PR preview branch cleanly (drops schema or deletes branch SQLite file).
func Down(ctx context.Context, registryDir string, prNumber int, sharedBaseURI string) (Branch, error) {
	if registryDir == "" {
		registryDir = ".csql-previews"
	}
	reg, err := loadRegistry(registryDir)
	if err != nil {
		return Branch{}, err
	}
	idx := -1
	for i, b := range reg {
		if b.PRNumber == prNumber {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Branch{}, fmt.Errorf("no active preview branch found for PR #%d", prNumber)
	}
	br := reg[idx]

	if br.SQLiteFile != "" {
		_ = os.Remove(br.SQLiteFile)
		_ = os.Remove(br.SQLiteFile + "-wal")
		_ = os.Remove(br.SQLiteFile + "-shm")
	} else if br.SchemaName != "" && sharedBaseURI != "" {
		h, err := conn.Open(ctx, sharedBaseURI, "", 2)
		if err != nil {
			return br, err
		}
		defer h.Close()
		if _, err := h.DB.ExecContext(ctx, fmt.Sprintf(`DROP SCHEMA IF EXISTS "%s" CASCADE`, br.SchemaName)); err != nil {
			return br, err
		}
	}

	reg = append(reg[:idx], reg[idx+1:]...)
	if err := writeRegistry(registryDir, reg); err != nil {
		return br, err
	}
	return br, nil
}

// List returns all active PR preview branches registered in registryDir.
func List(registryDir string) ([]Branch, error) {
	if registryDir == "" {
		registryDir = ".csql-previews"
	}
	return loadRegistry(registryDir)
}

// EmitGitHubAction returns a ready-to-commit GitHub Actions workflow for automatic PR DB preview & teardown.
func EmitGitHubAction(goldenGCS, sharedCloudSQLSecret string) string {
	if goldenGCS == "" {
		goldenGCS = "gs://my-staging-seeds/golden-5pct"
	}
	if sharedCloudSQLSecret == "" {
		sharedCloudSQLSecret = "SHARED_DEV_CLOUDSQL_URI"
	}
	return fmt.Sprintf(`# Auto-generated by csql-data preview emit-ci
name: Cloud SQL Ephemeral PR Preview Branch

on:
  pull_request:
    types: [opened, synchronize, reopened, closed]

permissions:
  id-token: write
  contents: read
  pull-requests: write

jobs:
  preview-up:
    if: github.event.action != 'closed'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ secrets.GCP_WIF_PROVIDER }}
          service_account: ${{ secrets.GCP_PREVIEW_SA }}
      - name: Spin up isolated PR schema branch from anonymized golden GCS bundle
        run: |
          csql-data preview up \
            --pr "${{ github.event.pull_request.number }}" \
            --golden "%s" \
            --shared-base "${{ secrets.%s }}" \
            --migrations ./migrations \
            --json > preview.json
      - name: Evaluate PR migrations (lock hazards + assertions)
        run: |
          cat preview.json

  preview-down:
    if: github.event.action == 'closed'
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ secrets.GCP_WIF_PROVIDER }}
          service_account: ${{ secrets.GCP_PREVIEW_SA }}
      - name: Tear down PR schema branch cleanly
        run: |
          csql-data preview down \
            --pr "${{ github.event.pull_request.number }}" \
            --shared-base "${{ secrets.%s }}"
`, goldenGCS, sharedCloudSQLSecret, sharedCloudSQLSecret)
}

// EmitCloudBuild returns a ready-to-use Google Cloud Build YAML for PR preview branching.
func EmitCloudBuild(goldenGCS string) string {
	if goldenGCS == "" {
		goldenGCS = "gs://my-staging-seeds/golden-5pct"
	}
	return fmt.Sprintf(`# Auto-generated by csql-data preview emit-ci
steps:
  - id: hydrate-pr-branch
    name: gcr.io/$PROJECT_ID/csql-data:3.0.0
    args:
      - preview
      - up
      - --pr=$_PR_NUMBER
      - --golden=%s
      - --shared-base=$$SHARED_DEV_CLOUDSQL_URI
      - --migrations=./migrations
      - --json
    secretEnv: ['SHARED_DEV_CLOUDSQL_URI']
availableSecrets:
  secretManager:
    - versionName: projects/$PROJECT_ID/secrets/shared-dev-cloudsql-uri/versions/1
      env: 'SHARED_DEV_CLOUDSQL_URI'
`, goldenGCS)
}

func applyMigrationsDir(ctx context.Context, db *sql.DB, dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	var applied []string
	for _, fn := range files {
		raw, err := os.ReadFile(filepath.Join(dir, fn))
		if err != nil {
			return applied, err
		}
		for _, stmt := range strings.Split(string(raw), ";") {
			s := strings.TrimSpace(stmt)
			if s == "" || strings.HasPrefix(s, "--") {
				continue
			}
			if _, err := db.ExecContext(ctx, s); err != nil {
				return applied, fmt.Errorf("migration %s failed: %w", fn, err)
			}
		}
		applied = append(applied, fn)
	}
	return applied, nil
}

func saveBranch(dir string, br Branch) error {
	reg, err := loadRegistry(dir)
	if err != nil {
		return err
	}
	updated := false
	for i := range reg {
		if reg[i].PRNumber == br.PRNumber {
			reg[i] = br
			updated = true
			break
		}
	}
	if !updated {
		reg = append(reg, br)
	}
	return writeRegistry(dir, reg)
}

func loadRegistry(dir string) ([]Branch, error) {
	p := filepath.Join(dir, "registry.json")
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Branch
	return out, json.Unmarshal(b, &out)
}

func writeRegistry(dir string, branches []Branch) error {
	raw, err := json.MarshalIndent(branches, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "registry.json"), append(raw, '\n'), 0o644)
}

func sanitizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == '-' || r == '_' {
			b.WriteByte('_')
		}
	}
	return b.String()
}

package cli

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/nosql"
	"github.com/aBITnav/csql-data/internal/redisops"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/spf13/cobra"
)

func newRedisCmd(app *App) *cobra.Command {
	root := &cobra.Command{
		Use:   "redis",
		Short: "Redis / Valkey suite (Memorystore, ElastiCache, Azure Cache): load test, big-key/PII audit, cross-cloud migrate, archive & SQL cache-warm",
	}

	// 1. redis load
	var loadOpts redisops.LoadOptions
	loadCmd := &cobra.Command{
		Use:   "load",
		Short: "Generate mixed-type synthetic Redis/Valkey keyspaces (string/hash/list/set/zset) with TTLs & p99 latency",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			rep, err := redisops.Load(ctx, loadOpts)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("redis.load", rep)
			}
			fmt.Fprintf(app.Stdout, "Redis load complete: %d keys written in %.3fs (p50=%.2fms p99=%.2fms)\n",
				rep.KeysWritten, rep.DurationSec, rep.P50Ms, rep.P99Ms)
			return nil
		},
	}
	loadCmd.Flags().StringVar(&loadOpts.URI, "target", "", "Target redis:// or rediss:// URI")
	loadCmd.Flags().IntVar(&loadOpts.Keys, "keys", 1000, "Number of keys to generate")
	loadCmd.Flags().StringVar(&loadOpts.Prefix, "prefix", "csql:bench", "Key prefix")
	loadCmd.Flags().IntVar(&loadOpts.ValueBytes, "value-bytes", 128, "Approximate payload size per key")
	loadCmd.Flags().IntVar(&loadOpts.TTLSeconds, "ttl", 3600, "Key TTL in seconds (0 = no TTL)")
	loadCmd.Flags().Int64Var(&loadOpts.Seed, "seed", 42, "Deterministic random seed")
	_ = loadCmd.MarkFlagRequired("target")

	// 2. redis audit
	var auditURI, auditPattern string
	var auditMaxKeys, bigKeyBytes int
	auditCmd := &cobra.Command{
		Use:   "audit",
		Short: "Audit Redis/Valkey for type distribution, Big Keys, missing TTLs, and leaked PII/JWTs in cached values",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			rep, err := redisops.Audit(ctx, auditURI, auditPattern, auditMaxKeys, bigKeyBytes)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("redis.audit", rep)
			}
			fmt.Fprintf(app.Stdout, "Redis audit: scanned=%d | noTTL=%d | bigKeys=%d | piiAlerts=%d\n",
				rep.KeysScanned, rep.NoTTLCount, len(rep.BigKeys), len(rep.PIIAlerts))
			return nil
		},
	}
	auditCmd.Flags().StringVar(&auditURI, "source", "", "Source redis:// or rediss:// URI")
	auditCmd.Flags().StringVar(&auditPattern, "pattern", "*", "Key glob pattern")
	auditCmd.Flags().IntVar(&auditMaxKeys, "max-keys", 0, "Max keys to scan (0 = all)")
	auditCmd.Flags().IntVar(&bigKeyBytes, "big-key-bytes", 10240, "Big-key warning threshold in bytes")
	_ = auditCmd.MarkFlagRequired("source")

	// 3. redis migrate
	var migSrc, migTgt, migPattern, migSalt string
	var migMaskPII bool
	migCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Live cross-cloud Redis/Valkey migration (AWS ElastiCache / Azure Cache -> GCP Memorystore) preserving types, TTLs & optional PII masking",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			rep, err := redisops.Migrate(ctx, migSrc, migTgt, migPattern, migMaskPII, migSalt)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("redis.migrate", rep)
			}
			fmt.Fprintf(app.Stdout, "Redis migrate complete: %d keys migrated (%d TTLs preserved, %d PII masked, sha256=%s) in %.3fs\n",
				rep.KeysMigrated, rep.TTLsPreserved, rep.PIIMasked, rep.VerifiedSHA256, rep.DurationSec)
			return nil
		},
	}
	migCmd.Flags().StringVar(&migSrc, "source", "", "Source redis:// or rediss:// URI")
	migCmd.Flags().StringVar(&migTgt, "target", "", "Target redis:// or rediss:// URI")
	migCmd.Flags().StringVar(&migPattern, "pattern", "*", "Key glob pattern")
	migCmd.Flags().BoolVar(&migMaskPII, "mask-pii", false, "Deterministically scrub cached PII/JWTs in transit")
	migCmd.Flags().StringVar(&migSalt, "salt", "", "Optional salt for deterministic PII masking")
	_ = migCmd.MarkFlagRequired("source")
	_ = migCmd.MarkFlagRequired("target")

	// 4. redis archive & restore (local, gs://, s3://, az://)
	var archSrc, archOut, archPattern, archEndpoint string
	var archMask bool
	archCmd := &cobra.Command{
		Use:   "archive",
		Short: "Archive Redis/Valkey keyspace to gzipped SHA-256 JSONL on local disk, gs://, s3://, or az://",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			st, err := storage.Open(ctx, archOut, archEndpoint)
			if err != nil {
				return err
			}
			defer st.Close()
			n, sha, err := redisops.Archive(ctx, archSrc, archPattern, st, archMask)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("redis.archive", map[string]any{"keys": n, "sha256": sha, "location": st.Location("redis-dump.jsonl.gz")})
			}
			fmt.Fprintf(app.Stdout, "Archived %d Redis keys (sha256=%s) -> %s\n", n, sha, st.Location("redis-dump.jsonl.gz"))
			return nil
		},
	}
	archCmd.Flags().StringVar(&archSrc, "source", "", "Source redis:// or rediss:// URI")
	archCmd.Flags().StringVarP(&archOut, "out", "o", "", "Output dir or gs:// / s3:// / az:// URI")
	archCmd.Flags().StringVar(&archPattern, "pattern", "*", "Key glob pattern")
	archCmd.Flags().BoolVar(&archMask, "mask-pii", false, "Scrub cached PII before archiving")
	archCmd.Flags().StringVar(&archEndpoint, "endpoint", "", "Optional custom S3/GCS/Azure endpoint")
	_ = archCmd.MarkFlagRequired("source")
	_ = archCmd.MarkFlagRequired("out")

	var restFrom, restTgt, restEndpoint string
	restCmd := &cobra.Command{
		Use:   "restore",
		Short: "Restore a gzipped Redis archive from local disk, gs://, s3://, or az:// into target Redis/Valkey",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			st, err := storage.Open(ctx, restFrom, restEndpoint)
			if err != nil {
				return err
			}
			defer st.Close()
			n, err := redisops.Restore(ctx, st, restTgt)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("redis.restore", map[string]any{"keysRestored": n})
			}
			fmt.Fprintf(app.Stdout, "Restored %d Redis keys into %s\n", n, restTgt)
			return nil
		},
	}
	restCmd.Flags().StringVar(&restFrom, "from", "", "Archive dir or gs:// / s3:// / az:// URI")
	restCmd.Flags().StringVar(&restTgt, "target", "", "Target redis:// or rediss:// URI")
	restCmd.Flags().StringVar(&restEndpoint, "endpoint", "", "Optional custom S3/GCS/Azure endpoint")
	_ = restCmd.MarkFlagRequired("from")
	_ = restCmd.MarkFlagRequired("target")

	// 5. redis cache-warm (SQL -> Redis/Memorystore)
	var warmSQL, warmRedis, warmQuery, warmKeyCol, warmPrefix, warmFmt string
	var warmTTL int
	warmCmd := &cobra.Command{
		Use:   "cache-warm",
		Short: "Hydrate Redis/Memorystore directly from any SQL query result (Cloud SQL, RDS, Azure SQL, SQLite)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			h, err := conn.Open(ctx, warmSQL, "", 4)
			if err != nil {
				return err
			}
			defer h.Close()
			n, err := redisops.CacheWarm(ctx, redisops.CacheWarmOptions{
				DB:        h.DB,
				Query:     warmQuery,
				KeyCol:    warmKeyCol,
				KeyPrefix: warmPrefix,
				Format:    warmFmt,
				TTLSec:    warmTTL,
				RedisURI:  warmRedis,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("redis.cache-warm", map[string]any{"keysWarmed": n})
			}
			fmt.Fprintf(app.Stdout, "Warmed %d Redis cache keys from SQL query\n", n)
			return nil
		},
	}
	warmCmd.Flags().StringVar(&warmSQL, "source", "", "Source SQL DB URI (cloudsql://, postgres://, mysql://, rds://, sqlite://)")
	warmCmd.Flags().StringVar(&warmRedis, "target", "", "Target redis:// or rediss:// URI")
	warmCmd.Flags().StringVar(&warmQuery, "query", "", "SQL SELECT query to project into Redis")
	warmCmd.Flags().StringVar(&warmKeyCol, "key-col", "id", "Result column used as Redis key suffix")
	warmCmd.Flags().StringVar(&warmPrefix, "prefix", "", "Optional Redis key prefix")
	warmCmd.Flags().StringVar(&warmFmt, "format", "json", "Redis storage format (json or hash)")
	warmCmd.Flags().IntVar(&warmTTL, "ttl", 3600, "Cache TTL in seconds")
	_ = warmCmd.MarkFlagRequired("source")
	_ = warmCmd.MarkFlagRequired("target")
	_ = warmCmd.MarkFlagRequired("query")

	root.AddCommand(loadCmd, auditCmd, migCmd, archCmd, restCmd, warmCmd)
	return root
}

func newNoSQLCmd(app *App) *cobra.Command {
	var (
		inPath        string
		targetURI     string
		table         string
		sourceFormat  string
		mode          string
		targetDialect string
		promoteRaw    string
		maskPII       bool
		ddlOut        string
	)
	cmd := &cobra.Command{
		Use:   "nosql",
		Short: "Convert & import MongoDB / AWS DocumentDB / AWS DynamoDB / Firestore JSON -> PostgreSQL JSONB (+ GIN) or normalized tables",
		Example: `  csql-data nosql --from ./mongo_orders.json --table orders --mode jsonb --ddl-out ./orders_pg.sql
  csql-data nosql --from ./dynamo_export.jsonl --table items --mode normalized --mask-pii --target sqlite://app.db`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			f, err := os.Open(inPath)
			if err != nil {
				return err
			}
			defer f.Close()

			td, err := convert.ParseTargetDialect(targetDialect)
			if err != nil {
				return err
			}
			var promote []string
			for _, p := range strings.Split(promoteRaw, ",") {
				if t := strings.TrimSpace(p); t != "" {
					promote = append(promote, t)
				}
			}

			opts := nosql.ConvertOptions{
				Table:         table,
				SourceFormat:  nosql.SourceFormat(strings.ToLower(sourceFormat)),
				TargetMode:    nosql.TargetMode(strings.ToLower(mode)),
				TargetDialect: td,
				PromoteCols:   promote,
				MaskPII:       maskPII,
			}

			var rep nosql.ConvertReport
			if targetURI != "" {
				h, err := conn.Open(ctx, targetURI, "", 4)
				if err != nil {
					return err
				}
				defer h.Close()
				rep, err = nosql.Import(ctx, f, h.DB, h.Target.Engine, opts)
				if err != nil {
					return err
				}
			} else {
				rep, err = nosql.Import(ctx, f, nil, conn.EnginePostgres, opts)
				if err != nil {
					return err
				}
			}

			if ddlOut != "" {
				if err := os.WriteFile(ddlOut, []byte(rep.DDL), 0o644); err != nil {
					return err
				}
			}
			if app.JSONOutput {
				return app.EmitJSON("nosql", rep)
			}
			fmt.Fprintf(app.Stdout, "NoSQL (%s -> %s) complete: %d docs read, %d imported (%d PII masked, %d fields inferred)\n",
				rep.DetectedFormat, rep.TargetMode, rep.DocumentsRead, rep.RowsImported, rep.PIIMasked, len(rep.Fields))
			if ddlOut == "" && targetURI == "" {
				fmt.Fprintln(app.Stdout, rep.DDL)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&inPath, "from", "", "Path to MongoDB Extended JSON, DynamoDB S3/CLI JSON, or NDJSON file")
	f.StringVar(&targetURI, "target", "", "Optional live target DB URI (omit for DDL-only schema inference)")
	f.StringVar(&table, "table", "documents", "Target PostgreSQL table name")
	f.StringVar(&sourceFormat, "format", "auto", "Input NoSQL dialect (auto, mongo, dynamodb, ndjson)")
	f.StringVar(&mode, "mode", "jsonb", "Target PG layout (jsonb or normalized)")
	f.StringVar(&targetDialect, "target-dialect", "postgres", "Target dialect (postgres, alloydb, spanner-pg)")
	f.StringVar(&promoteRaw, "promote-cols", "", "Comma-separated top-level fields promoted to indexed columns in jsonb mode")
	f.BoolVar(&maskPII, "mask-pii", false, "Recursively mask nested PII fields during import")
	f.StringVar(&ddlOut, "ddl-out", "", "Optional output path for generated PostgreSQL DDL")
	_ = cmd.MarkFlagRequired("from")
	return cmd
}

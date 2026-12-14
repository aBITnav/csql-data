package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/aBITnav/csql-data/internal/version"
	"github.com/spf13/cobra"
)

// ExitError carries a specific POSIX exit code to main().
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error { return e.Err }

// App holds shared CLI flags and I/O streams.
type App struct {
	JSONOutput bool
	AgentMode  bool
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
}

// EmitJSON writes clean, HTML-unescaped JSON (wrapped in an agent envelope when --agent is set).
func (a *App) EmitJSON(cmdName string, payload any) error {
	var out any = payload
	if a.AgentMode {
		out = map[string]any{
			"ok":      true,
			"command": cmdName,
			"data":    payload,
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if !a.AgentMode {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(out); err != nil {
		return err
	}
	_, err := a.Stdout.Write(buf.Bytes())
	return err
}

// NewRootCmd constructs the complete `csql-data` Cobra command tree.
func NewRootCmd(stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}

	app := &App{Stdin: stdin, Stdout: stdout, Stderr: stderr}

	root := &cobra.Command{
		Use:   "csql-data",
		Short: "Enterprise Cloud SQL Data Engine: Load-Test Seeder, Export/Import & MySQL/SQL Server -> PostgreSQL Converter",
		Long: `csql-data is a single-binary Go data engineering toolkit for Google Cloud SQL & self-managed databases:

  • csql-data convert    Convert MySQL / SQL Server / SQLite schemas & views to 2-phase PostgreSQL DDL + Assessment
  • csql-data assess     Score MySQL / SQL Server -> PostgreSQL migration readiness (0..100) with remediation items
  • csql-data migrate    Full 5-stage live MySQL / SQL Server -> PostgreSQL migration (DDL, throttled load, verify)
  • csql-data pack       Export ANY engine into an engine-independent 1TB-ready sharded bundle (local or gs:// GCS)
  • csql-data unpack     Load a portable bundle (local or gs:// GCS) into PostgreSQL or any engine w/ SHA-256 check
  • csql-data verify     Verify post-migration row-count parity between source DB and target PostgreSQL
  • csql-data dummy      Create realistic randomized multi-table dummy data (ecommerce/fintech/saas/iot or --columns)
  • csql-data seed       Generate FK-ordered synthetic data to hit target --size (e.g. 10GB) & --tps / --rate
  • csql-data load       Sustained OLTP throughput load generator (--tps, --duration, --read-ratio) with p99 latency
  • csql-data export     Streaming parallel database export (csv/jsonl/sql + gzip) to local disk or gs:// GCS
  • csql-data import     High-speed parallel import (csv/jsonl + gzip) from local disk or gs:// GCS
  • csql-data tools      Detect complementary OSS tools (pgloader, mydumper, gcloud) & emit tuned pgloader configs`,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(_ *cobra.Command, _ []string) {
			if app.AgentMode {
				app.JSONOutput = true
			}
		},
	}

	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)

	pf := root.PersistentFlags()
	pf.BoolVar(&app.JSONOutput, "json", false, "Emit structured JSON output")
	pf.BoolVar(&app.AgentMode, "agent", false, "Emit compact single-line JSON envelopes optimized for AI coding agents")

	root.AddCommand(
		newConvertCmd(app),
		newAssessCmd(app),
		newMigrateCmd(app),
		newPackCmd(app),
		newUnpackCmd(app),
		newVerifyCmd(app),
		newDummyCmd(app),
		newSeedCmd(app),
		newLoadCmd(app),
		newExportCmd(app),
		newImportCmd(app),
		newToolsCmd(app),
		&cobra.Command{
			Use:   "version",
			Short: "Print csql-data version and build metadata",
			Run: func(_ *cobra.Command, _ []string) {
				fmt.Fprintln(app.Stdout, version.String())
			},
		},
	)

	return root
}

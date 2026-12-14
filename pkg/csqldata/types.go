package csqldata

import (
	"github.com/aBITnav/csql-data/internal/aifix"
	"github.com/aBITnav/csql-data/internal/appscan"
	"github.com/aBITnav/csql-data/internal/cloudcp"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/dossier"
	"github.com/aBITnav/csql-data/internal/drdrill"
	"github.com/aBITnav/csql-data/internal/evalmig"
	"github.com/aBITnav/csql-data/internal/fuzzer"
	"github.com/aBITnav/csql-data/internal/gcpops"
	"github.com/aBITnav/csql-data/internal/impact"
	"github.com/aBITnav/csql-data/internal/mcp"
	"github.com/aBITnav/csql-data/internal/nosql"
	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/pipeline"
	"github.com/aBITnav/csql-data/internal/preflight"
	"github.com/aBITnav/csql-data/internal/redisops"
	"github.com/aBITnav/csql-data/internal/roles"
	"github.com/aBITnav/csql-data/internal/sandbox"
	"github.com/aBITnav/csql-data/internal/subset"
	"github.com/aBITnav/csql-data/internal/vector"
)

// Exported result type aliases so external Go callers and ADK-Go agents can name every type cleanly.
type (
	PreflightReport     = preflight.Report
	ConvertResult       = convert.Result
	PIIScanReport       = pii.ScanReport
	SubsetReport        = subset.Report
	SchemaContextResult = mcp.SchemaContextResult
	SandboxMeta         = sandbox.Meta
	SandboxDiffReport   = sandbox.DiffReport
	SandboxRestoreReport = sandbox.RestoreReport
	EvalMigrationReport = evalmig.Report
	FuzzReport          = fuzzer.Report
	ImpactReport        = impact.Report
	VectorReport        = vector.BenchmarkReport
	CloudDoctorReport   = gcpops.DoctorReport
	ScanAppReport       = appscan.Report
	MigrateRolesResult  = roles.Result
	DRDrillCertificate  = drdrill.Certificate
	RedisAuditReport    = redisops.AuditReport
	NoSQLConvertReport  = nosql.ConvertReport
	DossierReport       = dossier.Dossier
	CloudCopyReport     = cloudcp.Report
	AIFixReport         = aifix.Report
	PipelineReport      = pipeline.Report
)

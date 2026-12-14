package dossier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/appscan"
	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/gcpops"
	"github.com/aBITnav/csql-data/internal/impact"
	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/preflight"
)

// Options configures the unified Executive Migration Readiness & Compliance Dossier (`csql-data report`).
type Options struct {
	Title         string
	SourceURI     string // optional live DB URI for preflight + assess + pii-scan
	EngineHint    string
	AppDir        string // optional application source dir for scan-app
	InfraDir      string // optional Terraform / Cloud Run dir for cloud-doctor
	TargetDialect string // postgres, alloydb, spanner-pg (default postgres)
	SampleRows    int    // default 500
	ImpactInput   *impact.Input
	OutDir        string // if set, writes migration-dossier.json and migration-dossier.html
}

// Dossier aggregates every migration, compliance, application, IaC, and cost readiness signal.
type Dossier struct {
	Title              string              `json:"title"`
	GeneratedAt        string              `json:"generatedAt"`
	ExecutiveScore     int                 `json:"executiveScore"` // 0..100
	Grade              string              `json:"grade"`          // READY, READY_WITH_CAVEATS, ACTION_REQUIRED
	SectionsIncluded   []string            `json:"sectionsIncluded"`
	TotalBlockers      int                 `json:"totalBlockers"`
	TotalWarnings      int                 `json:"totalWarnings"`
	Preflight          *preflight.Report   `json:"preflight,omitempty"`
	Assessment         *convert.Assessment `json:"assessment,omitempty"`
	PII                *pii.ScanReport     `json:"pii,omitempty"`
	AppScan            *appscan.Report     `json:"appScan,omitempty"`
	CloudDoctor        *gcpops.DoctorReport `json:"cloudDoctor,omitempty"`
	Impact             *impact.Report      `json:"impact,omitempty"`
	JSONPath           string              `json:"jsonPath,omitempty"`
	HTMLPath           string              `json:"htmlPath,omitempty"`
	DurationSec        float64             `json:"durationSeconds"`
}

// Generate runs all configured readiness analyzers and emits standalone JSON + HTML executive artifacts.
func Generate(ctx context.Context, opts Options) (Dossier, error) {
	start := time.Now()
	title := strings.TrimSpace(opts.Title)
	if title == "" {
		title = "Cloud SQL Migration Readiness & Compliance Dossier"
	}
	if opts.SampleRows <= 0 {
		opts.SampleRows = 500
	}
	dialect, err := convert.ParseTargetDialect(opts.TargetDialect)
	if err != nil {
		dialect = convert.DialectPostgres
	}

	d := Dossier{
		Title:       title,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}

	var scoreParts []int

	// 1. Live DB sections: preflight + schema assessment + PII scan
	if strings.TrimSpace(opts.SourceURI) != "" {
		h, oErr := conn.Open(ctx, opts.SourceURI, opts.EngineHint, 4)
		if oErr != nil {
			return d, fmt.Errorf("opening source database: %w", oErr)
		}
		defer h.Close()

		pf, pErr := preflight.Run(ctx, preflight.Options{
			DB:            h.DB,
			Engine:        h.Target.Engine,
			Database:      h.Target.Database,
			SampleRows:    opts.SampleRows,
			TargetDialect: dialect,
		})
		if pErr != nil {
			return d, fmt.Errorf("preflight: %w", pErr)
		}
		d.Preflight = &pf
		d.SectionsIncluded = append(d.SectionsIncluded, "preflight")
		d.TotalBlockers += pf.Blockers
		d.TotalWarnings += pf.Warnings
		scoreParts = append(scoreParts, pf.ReadinessScore)

		if ds, iErr := catalog.Introspect(ctx, h.DB, h.Target.Engine, h.Target.Database); iErr == nil {
			cOpts := convert.DefaultOptions()
			cOpts.TargetDialect = dialect
			res := convert.ToPostgres(ds, cOpts)
			d.Assessment = &res.Assessment
			d.SectionsIncluded = append(d.SectionsIncluded, "assessment")
			scoreParts = append(scoreParts, res.Assessment.ReadinessScore)
		}

		piiRep, sErr := pii.Scan(ctx, pii.ScanOptions{
			DB:         h.DB,
			Engine:     h.Target.Engine,
			Database:   h.Target.Database,
			SampleRows: opts.SampleRows,
		})
		if sErr == nil {
			d.PII = &piiRep
			d.SectionsIncluded = append(d.SectionsIncluded, "pii_scan")
			if piiRep.FindingsCount > 0 {
				d.TotalWarnings += piiRep.FindingsCount
			}
		}
	}

	// 2. Application SQL dialect scanner
	if strings.TrimSpace(opts.AppDir) != "" {
		appRep, aErr := appscan.ScanDir(opts.AppDir, true)
		if aErr != nil {
			return d, fmt.Errorf("scan-app: %w", aErr)
		}
		d.AppScan = &appRep
		d.SectionsIncluded = append(d.SectionsIncluded, "scan_app")
		d.TotalBlockers += appRep.HighCount
		d.TotalWarnings += appRep.MediumCount
		appScore := 100 - appRep.HighCount*12 - appRep.MediumCount*4
		if appScore < 10 {
			appScore = 10
		}
		scoreParts = append(scoreParts, appScore)
	}

	// 3. Multi-Cloud IaC Security Posture (`cloud-doctor`)
	if strings.TrimSpace(opts.InfraDir) != "" {
		docRep, dErr := gcpops.RunDoctor(opts.InfraDir)
		if dErr != nil {
			return d, fmt.Errorf("cloud-doctor: %w", dErr)
		}
		d.CloudDoctor = &docRep
		d.SectionsIncluded = append(d.SectionsIncluded, "cloud_doctor")
		d.TotalBlockers += docRep.CriticalCount
		d.TotalWarnings += docRep.HighCount + docRep.MediumCount
		scoreParts = append(scoreParts, docRep.PostureScore)
	}

	// 4. WAL, Bloat & Data Protection Cost Simulator (`impact-sim`)
	var impIn impact.Input
	if opts.ImpactInput != nil {
		impIn = *opts.ImpactInput
	} else {
		impIn = impact.Input{
			Rows:               50_000_000,
			AvgRowBytes:        512,
			IndexCount:         4,
			BulkLoadMode:       "copy_logged",
			DurationMinutes:    60,
			PITRRetentionDays:  7,
			ImmutableVaultDays: 30,
		}
	}
	impRep := impact.Simulate(impIn)
	d.Impact = &impRep
	d.SectionsIncluded = append(d.SectionsIncluded, "impact_sim")

	if len(scoreParts) == 0 {
		d.ExecutiveScore = 100
	} else {
		sum := 0
		for _, v := range scoreParts {
			sum += v
		}
		d.ExecutiveScore = sum / len(scoreParts)
	}
	if d.TotalBlockers > 0 && d.ExecutiveScore > 75 {
		d.ExecutiveScore = 75
	}
	switch {
	case d.TotalBlockers == 0 && d.ExecutiveScore >= 85:
		d.Grade = "READY"
	case d.ExecutiveScore >= 60:
		d.Grade = "READY_WITH_CAVEATS"
	default:
		d.Grade = "ACTION_REQUIRED"
	}

	d.DurationSec = math.Round(time.Since(start).Seconds()*1000) / 1000

	if strings.TrimSpace(opts.OutDir) != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return d, err
		}
		jsonPath := filepath.Join(opts.OutDir, "migration-dossier.json")
		htmlPath := filepath.Join(opts.OutDir, "migration-dossier.html")
		d.JSONPath = jsonPath
		d.HTMLPath = htmlPath

		rawJSON, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return d, err
		}
		if err := os.WriteFile(jsonPath, rawJSON, 0o644); err != nil {
			return d, err
		}
		htmlStr, err := RenderHTML(d)
		if err != nil {
			return d, err
		}
		if err := os.WriteFile(htmlPath, []byte(htmlStr), 0o644); err != nil {
			return d, err
		}
	}
	return d, nil
}

// RenderHTML renders a standalone, zero-dependency, print-ready Executive Migration Dossier HTML page.
func RenderHTML(d Dossier) (string, error) {
	tmpl, err := template.New("dossier").Funcs(template.FuncMap{
		"join": strings.Join,
		"fmt2": func(v float64) string { return fmt.Sprintf("%.2f", v) },
	}).Parse(dossierHTMLTemplate)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, d); err != nil {
		return "", err
	}
	return buf.String(), nil
}

const dossierHTMLTemplate = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{.Title}} — csql-data</title>
<style>
:root[data-theme="dark"]{--bg:#090d16;--surface:rgba(20,27,45,0.78);--border:rgba(148,163,184,0.18);--text:#e2e8f0;--muted:#94a3b8;--accent:#60a5fa;--ok:#34d399;--warn:#fbbf24;--bad:#f87171}
:root[data-theme="light"]{--bg:#f8fafc;--surface:rgba(255,255,255,0.92);--border:rgba(15,23,42,0.12);--text:#0f172a;--muted:#475569;--accent:#2563eb;--ok:#059669;--warn:#d97706;--bad:#dc2626}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.55;padding:2rem 1.25rem}
.wrap{max-width:1120px;margin:0 auto}
.hero{background:var(--surface);backdrop-filter:blur(14px);border:1px solid var(--border);border-radius:18px;padding:1.75rem 2rem;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:1.5rem}
.badge{display:inline-block;padding:.25rem .75rem;border-radius:999px;font-weight:700;font-size:.82rem;border:1px solid var(--border)}
.badge.READY{color:var(--ok);border-color:var(--ok)}
.badge.READY_WITH_CAVEATS{color:var(--warn);border-color:var(--warn)}
.badge.ACTION_REQUIRED{color:var(--bad);border-color:var(--bad)}
.score{font-size:3rem;font-weight:800;line-height:1;color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1rem;margin-bottom:1.5rem}
.card{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:1.25rem 1.4rem}
.card h3{margin:0 0 .35rem;font-size:.85rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.card .val{font-size:1.75rem;font-weight:700}
section.panel{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:1.5rem;margin-bottom:1.25rem}
section.panel h2{margin:0 0 .9rem;font-size:1.15rem}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th,td{padding:.55rem .65rem;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:.8rem;text-transform:uppercase}
pre{background:rgba(15,23,42,.55);border:1px solid var(--border);border-radius:10px;padding:.9rem;overflow:auto;font-size:.82rem}
button.toggle{background:transparent;color:var(--text);border:1px solid var(--border);border-radius:999px;padding:.4rem .9rem;cursor:pointer;font-weight:600}
.muted{color:var(--muted);font-size:.88rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <div class="muted">csql-data v5.0.0 Executive Migration Dossier · {{.GeneratedAt}}</div>
      <h1 style="margin:.35rem 0 .5rem;font-size:1.7rem">{{.Title}}</h1>
      <span class="badge {{.Grade}}">{{.Grade}}</span>
      <span class="muted" style="margin-left:.6rem">Sections: {{join .SectionsIncluded ", "}}</span>
    </div>
    <div style="text-align:right">
      <div class="score">{{.ExecutiveScore}}<span style="font-size:1.1rem;color:var(--muted)">/100</span></div>
      <div style="margin-top:.5rem"><button class="toggle" onclick="document.documentElement.dataset.theme=document.documentElement.dataset.theme==='dark'?'light':'dark'">Toggle Theme</button></div>
    </div>
  </div>

  <div class="grid">
    <div class="card"><h3>Total Blockers</h3><div class="val" style="color:var(--bad)">{{.TotalBlockers}}</div></div>
    <div class="card"><h3>Total Warnings</h3><div class="val" style="color:var(--warn)">{{.TotalWarnings}}</div></div>
    {{if .PII}}<div class="card"><h3>PII Columns / JSONB</h3><div class="val">{{.PII.FindingsCount}} <span class="muted">({{.PII.JSONBFindings}} JSONB)</span></div></div>{{end}}
    {{if .Impact}}<div class="card"><h3>Projected Disk / WAL</h3><div class="val">{{fmt2 .Impact.TotalDiskFootprintGB}} GB <span class="muted">/ {{fmt2 .Impact.WALGeneratedGB}} GB WAL</span></div></div>{{end}}
  </div>

  {{if .Preflight}}
  <section class="panel">
    <h2>1. Database Pre-Flight Readiness ({{.Preflight.ReadinessScore}}/100)</h2>
    <p class="muted">Engine: {{.Preflight.SourceEngine}} -> {{.Preflight.TargetDialect}} · Tables Checked: {{.Preflight.TablesChecked}} · Rows Sampled: {{.Preflight.RowsSampled}} · Blockers: {{.Preflight.Blockers}} · Warnings: {{.Preflight.Warnings}}</p>
    {{if .Preflight.Issues}}
    <table><thead><tr><th>Severity</th><th>Code</th><th>Target</th><th>Message</th></tr></thead><tbody>
      {{range .Preflight.Issues}}<tr><td><strong>{{.Severity}}</strong></td><td>{{.Code}}</td><td>{{.Object}}</td><td>{{.Message}}</td></tr>{{end}}
    </tbody></table>
    {{end}}
    {{if .Preflight.FixItSQL}}<pre>{{.Preflight.FixItSQL}}</pre>{{end}}
  </section>
  {{end}}

  {{if .Assessment}}
  <section class="panel">
    <h2>2. Schema Conversion Assessment ({{.Assessment.ReadinessScore}}/100)</h2>
    <p class="muted">Tables: {{.Assessment.TotalTables}} · Columns: {{.Assessment.TotalColumns}} · Foreign Keys: {{.Assessment.TotalForeignKeys}} · Auto-Converted: {{.Assessment.AutoConverted}} · Manual Review: {{.Assessment.ManualReview}} · FK Cycle: {{.Assessment.HasFKCycle}}</p>
  </section>
  {{end}}

  {{if .PII}}
  <section class="panel">
    <h2>3. PII &amp; Compliance Discovery ({{.PII.FindingsCount}} findings)</h2>
    {{if .PII.Findings}}
    <table><thead><tr><th>Table</th><th>Column / Path</th><th>Category</th><th>Compliance</th></tr></thead><tbody>
      {{range .PII.Findings}}<tr><td>{{.Table}}</td><td>{{.Column}} {{.JSONPath}}</td><td><strong>{{.Category}}</strong></td><td>{{join .ComplianceTags ", "}}</td></tr>{{end}}
    </tbody></table>
    {{else}}<p class="muted">No PII fields detected across sampled rows.</p>{{end}}
  </section>
  {{end}}

  {{if .AppScan}}
  <section class="panel">
    <h2>4. Application Code SQL Dialect Scan ({{.AppScan.FindingsCount}} findings across {{.AppScan.FilesScanned}} files)</h2>
    {{if .AppScan.Findings}}
    <table><thead><tr><th>Severity</th><th>File</th><th>Line</th><th>Rule</th><th>Suggestion</th></tr></thead><tbody>
      {{range .AppScan.Findings}}<tr><td><strong>{{.Severity}}</strong></td><td>{{.File}}</td><td>{{.Line}}</td><td>{{.RuleID}}</td><td>{{.Suggestion}}</td></tr>{{end}}
    </tbody></table>
    {{end}}
  </section>
  {{end}}

  {{if .CloudDoctor}}
  <section class="panel">
    <h2>5. Multi-Cloud IaC Security Posture ({{.CloudDoctor.PostureScore}}/100)</h2>
    <p class="muted">Files Audited: {{.CloudDoctor.FilesAudited}} · Critical: {{.CloudDoctor.CriticalCount}} · High: {{.CloudDoctor.HighCount}} · Medium: {{.CloudDoctor.MediumCount}}</p>
    {{if .CloudDoctor.Findings}}
    <table><thead><tr><th>Severity</th><th>Rule</th><th>File</th><th>Message</th></tr></thead><tbody>
      {{range .CloudDoctor.Findings}}<tr><td><strong>{{.Severity}}</strong></td><td>{{.RuleID}}</td><td>{{.File}}</td><td>{{.Message}}</td></tr>{{end}}
    </tbody></table>
    {{end}}
  </section>
  {{end}}

  {{if .Impact}}
  <section class="panel">
    <h2>6. WAL, Bloat, XID Wraparound &amp; Data Protection Cost Projection</h2>
    <p class="muted">Recommended Disk: <strong>{{.Impact.RecommendedDiskSizeGB}} GB</strong> · Sustained WAL: <strong>{{fmt2 .Impact.SustainedWALMBPerSec}} MB/s</strong> · XID Risk: <strong>{{.Impact.XIDWraparoundRisk}}</strong> · Est. Monthly Storage: <strong>${{fmt2 .Impact.EstMonthlyStorageCostUSD}}</strong> · Est. Monthly Backup/PITR: <strong>${{fmt2 .Impact.EstMonthlyBackupCostUSD}}</strong></p>
  </section>
  {{end}}
</div>
</body>
</html>`

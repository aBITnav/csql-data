package webui

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/gcpops"
	"github.com/aBITnav/csql-data/internal/impact"
	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/preflight"
	"github.com/aBITnav/csql-data/internal/sandbox"
	"github.com/aBITnav/csql-data/internal/version"
)

//go:embed index.html
var consoleHTML []byte

// Options configures the embedded interactive `csql-data ui` web console.
type Options struct {
	DefaultSourceURI string
	DefaultStoreDir  string
	DefaultInfraDir  string
}

// Server serves the zero-dependency Material/Glass Web Console and live JSON REST APIs.
type Server struct {
	opts Options
}

// NewServer constructs the interactive web console HTTP handler.
func NewServer(opts Options) *Server {
	if strings.TrimSpace(opts.DefaultStoreDir) == "" {
		opts.DefaultStoreDir = ".csql-sandboxes"
	}
	if strings.TrimSpace(opts.DefaultInfraDir) == "" {
		opts.DefaultInfraDir = "."
	}
	return &Server{opts: opts}
}

// Handler returns the HTTP ServeMux powering `/` and `/api/*`.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/impact", s.handleImpact)
	mux.HandleFunc("/api/doctor", s.handleDoctor)
	mux.HandleFunc("/api/preflight", s.handlePreflight)
	mux.HandleFunc("/api/pii", s.handlePII)
	mux.HandleFunc("/api/schema", s.handleSchema)
	mux.HandleFunc("/api/sandbox/list", s.handleSandboxList)
	mux.HandleFunc("/api/sandbox/snapshot", s.handleSandboxSnapshot)
	mux.HandleFunc("/api/sandbox/diff", s.handleSandboxDiff)
	mux.HandleFunc("/api/sandbox/restore", s.handleSandboxRestore)
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(consoleHTML)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"version":          version.Version,
		"defaultSourceUri": s.opts.DefaultSourceURI,
		"defaultStoreDir":  s.opts.DefaultStoreDir,
		"defaultInfraDir":  s.opts.DefaultInfraDir,
	})
}

func (s *Server) handleImpact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var in impact.Input
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if in.Rows <= 0 {
		in.Rows = 50_000_000
	}
	if in.AvgRowBytes <= 0 {
		in.AvgRowBytes = 512
	}
	if in.DurationMinutes <= 0 {
		in.DurationMinutes = 60
	}
	writeJSON(w, http.StatusOK, impact.Simulate(in))
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Dir string `json:"dir"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req)
	dir := req.Dir
	if strings.TrimSpace(dir) == "" {
		dir = s.opts.DefaultInfraDir
	}
	rep, err := gcpops.RunDoctor(dir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handlePreflight(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		SourceURI  string `json:"sourceUri"`
		SampleRows int    `json:"sampleRows"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src := s.resolveSource(req.SourceURI)
	if src == "" {
		writeErr(w, http.StatusBadRequest, "sourceUri is required")
		return
	}
	h, err := conn.Open(r.Context(), src, "", 4)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer h.Close()

	rep, err := preflight.Run(r.Context(), preflight.Options{
		DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database,
		SampleRows: req.SampleRows, TargetDialect: convert.DialectPostgres,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handlePII(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		SourceURI  string `json:"sourceUri"`
		SampleRows int    `json:"sampleRows"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src := s.resolveSource(req.SourceURI)
	if src == "" {
		writeErr(w, http.StatusBadRequest, "sourceUri is required")
		return
	}
	h, err := conn.Open(r.Context(), src, "", 4)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer h.Close()

	rep, err := pii.Scan(r.Context(), pii.ScanOptions{
		DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database, SampleRows: req.SampleRows,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleSchema(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		SourceURI string `json:"sourceUri"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src := s.resolveSource(req.SourceURI)
	if src == "" {
		writeErr(w, http.StatusBadRequest, "sourceUri is required")
		return
	}
	h, err := conn.Open(r.Context(), src, "", 4)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer h.Close()

	ds, err := catalog.Introspect(r.Context(), h.DB, h.Target.Engine, h.Target.Database)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ds)
}

func (s *Server) handleSandboxList(w http.ResponseWriter, r *http.Request) {
	dir := r.URL.Query().Get("storeDir")
	if strings.TrimSpace(dir) == "" {
		dir = s.opts.DefaultStoreDir
	}
	list, err := sandbox.List(dir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"storeDir": dir, "snapshots": list})
}

func (s *Server) handleSandboxSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		SourceURI string `json:"sourceUri"`
		StoreDir  string `json:"storeDir"`
		Name      string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src := s.resolveSource(req.SourceURI)
	if src == "" || strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "sourceUri and name are required")
		return
	}
	dir := s.resolveStore(req.StoreDir)
	meta, err := withDB(r.Context(), src, func(ctx context.Context, h *conn.Handle) (sandbox.Meta, error) {
		return sandbox.Snapshot(ctx, sandbox.SnapshotOptions{
			DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database,
			SQLiteFile: h.Target.Raw, StoreDir: dir, Name: req.Name,
		})
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) handleSandboxDiff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		SourceURI string `json:"sourceUri"`
		StoreDir  string `json:"storeDir"`
		Name      string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src := s.resolveSource(req.SourceURI)
	if src == "" || strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "sourceUri and name are required")
		return
	}
	dir := s.resolveStore(req.StoreDir)
	rep, err := withDB(r.Context(), src, func(ctx context.Context, h *conn.Handle) (sandbox.DiffReport, error) {
		return sandbox.Diff(ctx, h.DB, h.Target.Engine, h.Target.Database, dir, req.Name, 20)
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleSandboxRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		SourceURI string `json:"sourceUri"`
		StoreDir  string `json:"storeDir"`
		Name      string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src := s.resolveSource(req.SourceURI)
	if src == "" || strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "sourceUri and name are required")
		return
	}
	dir := s.resolveStore(req.StoreDir)
	rep, err := withDB(r.Context(), src, func(ctx context.Context, h *conn.Handle) (sandbox.RestoreReport, error) {
		return sandbox.Restore(ctx, h.DB, h.Target.Engine, dir, req.Name, "")
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) resolveSource(v string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return s.opts.DefaultSourceURI
}

func (s *Server) resolveStore(v string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return s.opts.DefaultStoreDir
}

func withDB[T any](ctx context.Context, uri string, fn func(context.Context, *conn.Handle) (T, error)) (T, error) {
	var zero T
	h, err := conn.Open(ctx, uri, "", 4)
	if err != nil {
		return zero, err
	}
	defer h.Close()
	return fn(ctx, h)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": fmt.Sprintf("%s", msg)})
}

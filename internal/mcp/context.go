package mcp

import (
	"fmt"
	"sort"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
)

// SchemaContextResult returns a token-budgeted, query-relevant slice of a large enterprise schema
// (solving MCP context-window overload on 300+ table databases while keeping 1-hop FK join neighbors).
type SchemaContextResult struct {
	Query           string   `json:"query"`
	TokenBudget     int      `json:"tokenBudget"`
	EstimatedTokens int      `json:"estimatedTokens"`
	TotalTables     int      `json:"totalTables"`
	IncludedTables  []string `json:"includedTables"`
	OmittedTables   int      `json:"omittedTables"`
	ContextMarkdown string   `json:"contextMarkdown"`
}

// BuildSchemaContext scores tables against natural-language query tokens, expands 1-hop FK neighbors,
// excludes denied tables, and packs compact DDL/FK summaries strictly within `tokenBudget`.
func BuildSchemaContext(ds catalog.DatabaseSchema, query string, tokenBudget int, deniedTables []string) SchemaContextResult {
	if tokenBudget <= 0 {
		tokenBudget = 1500
	}
	denied := make(map[string]bool, len(deniedTables))
	for _, d := range deniedTables {
		denied[strings.ToLower(strings.TrimSpace(d))] = true
	}

	qTokens := tokenizeQuery(query)
	type scoredTbl struct {
		tbl   catalog.Table
		score int
	}

	// Build FK adjacency map (undirected 1-hop neighbors)
	neighbors := make(map[string]map[string]bool)
	for _, t := range ds.Tables {
		tl := strings.ToLower(t.Name)
		if neighbors[tl] == nil {
			neighbors[tl] = map[string]bool{}
		}
		for _, fk := range t.ForeignKeys {
			rl := strings.ToLower(fk.RefTable)
			if rl == "" {
				continue
			}
			neighbors[tl][rl] = true
			if neighbors[rl] == nil {
				neighbors[rl] = map[string]bool{}
			}
			neighbors[rl][tl] = true
		}
	}

	// Score each table by direct match on table/column names
	rawScores := make(map[string]int, len(ds.Tables))
	for _, t := range ds.Tables {
		tl := strings.ToLower(t.Name)
		if denied[tl] || strings.HasPrefix(tl, "sqlite_") || strings.HasPrefix(tl, "_csql_") {
			continue
		}
		sc := 1
		for _, qt := range qTokens {
			if strings.Contains(tl, qt) {
				sc += 10
			}
			for _, c := range t.Columns {
				if strings.Contains(strings.ToLower(c.Name), qt) {
					sc += 4
				}
			}
		}
		rawScores[tl] = sc
	}

	// Boost 1-hop FK neighbors of high-scoring tables so agents get valid JOIN paths!
	boosted := make(map[string]int, len(rawScores))
	for k, v := range rawScores {
		boosted[k] = v
	}
	for tl, sc := range rawScores {
		if sc >= 10 {
			for nb := range neighbors[tl] {
				if _, ok := boosted[nb]; ok {
					boosted[nb] += 6
				}
			}
		}
	}

	var ranked []scoredTbl
	for _, t := range ds.Tables {
		tl := strings.ToLower(t.Name)
		if sc, ok := boosted[tl]; ok {
			ranked = append(ranked, scoredTbl{tbl: t, score: sc})
		}
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].tbl.Name < ranked[j].tbl.Name
	})

	charBudget := tokenBudget * 4 // ~4 chars per LLM token
	var md strings.Builder
	fmt.Fprintf(&md, "# Progressive Schema Context (query=%q)\n\n", query)

	var included []string
	for _, item := range ranked {
		chunk := renderCompactTable(item.tbl)
		if md.Len()+len(chunk) > charBudget && len(included) > 0 {
			break
		}
		md.WriteString(chunk)
		included = append(included, item.tbl.Name)
	}

	return SchemaContextResult{
		Query:           query,
		TokenBudget:     tokenBudget,
		EstimatedTokens: (md.Len() + 3) / 4,
		TotalTables:     len(ranked),
		IncludedTables:  included,
		OmittedTables:   len(ranked) - len(included),
		ContextMarkdown: md.String(),
	}
}

func renderCompactTable(t catalog.Table) string {
	var b strings.Builder
	pk := ""
	if len(t.PrimaryKey) > 0 {
		pk = " PK(" + strings.Join(t.PrimaryKey, ",") + ")"
	}
	fmt.Fprintf(&b, "## %s%s\n", t.Name, pk)
	cols := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		cols[i] = fmt.Sprintf("%s:%s", c.Name, c.RawType)
	}
	fmt.Fprintf(&b, "- cols: %s\n", strings.Join(cols, ", "))
	for _, fk := range t.ForeignKeys {
		fmt.Fprintf(&b, "- fk: (%s) -> %s(%s)\n", strings.Join(fk.Columns, ","), fk.RefTable, strings.Join(fk.RefColumns, ","))
	}
	b.WriteByte('\n')
	return b.String()
}

func tokenizeQuery(q string) []string {
	low := strings.ToLower(q)
	raw := strings.FieldsFunc(low, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_')
	})
	var out []string
	for _, w := range raw {
		if len(w) >= 3 {
			out = append(out, w)
		}
	}
	return out
}

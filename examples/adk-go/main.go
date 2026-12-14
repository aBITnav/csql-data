package main

import (
	"context"
	"fmt"
	"log"
	"os"

	csqladk "github.com/aBITnav/csql-data/pkg/adk"
	"github.com/aBITnav/csql-data/pkg/csqldata"
	"google.golang.org/adk/model/gemini"
	"google.golang.org/genai"
)

func main() {
	ctx := context.Background()

	// 1. Create an in-process csqldata.Client (zero CLI subprocesses!) with Confused-Deputy + Inline DLP policy
	client := csqldata.New(csqldata.Config{
		Policy: csqldata.Policy{
			AllowedSources:    []string{"cloudsql://my-gcp-project:us-central1:staging-pg/app", "sqlite://"},
			DeniedTables:      []string{"payroll", "admin_secrets"},
			EnforcedTenantID:  "tenant-staging",
			DLPScrubResponses: true,
			AllowWrites:       true, // ADK HITL RequireConfirmation gates all write tools!
		},
	})

	// 2. Wrap into an official Google ADK-Go tool.Toolset (18 strongly-typed tools with auto JSON schemas)
	ts, err := csqladk.NewToolset(csqladk.Config{
		Client:                       client,
		RequireConfirmationForWrites: true,
	})
	if err != nil {
		log.Fatalf("NewToolset failed: %v", err)
	}

	// 3. Attach directly to a Gemini-powered Google ADK LlmAgent
	model, err := gemini.NewModel(ctx, "gemini-2.5-flash", &genai.ClientConfig{
		APIKey: os.Getenv("GOOGLE_API_KEY"),
	})
	if err != nil {
		log.Fatalf("gemini.NewModel failed: %v", err)
	}

	dbaAgent, err := csqladk.NewDBAAgent(csqladk.AgentConfig{
		Name:    "cloudsql_migration_sre",
		Model:   model,
		Toolset: ts,
	})
	if err != nil {
		log.Fatalf("NewDBAAgent failed: %v", err)
	}

	fmt.Printf("Google ADK-Go agent %q initialized with csql-data toolset %q!\n", dbaAgent.Name(), ts.Name())
}

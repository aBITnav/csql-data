package conn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAWSRDSIAMAuthTokenGenerationAndURIParsing(t *testing.T) {
	now := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)
	tok, err := GenerateAWSRDSAuthToken(
		"prod-pg.abcd1234.us-east-1.rds.amazonaws.com",
		5432, "us-east-1", "iam_app_user",
		"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "", now,
	)
	if err != nil {
		t.Fatalf("GenerateAWSRDSAuthToken failed: %v", err)
	}
	wants := []string{
		"prod-pg.abcd1234.us-east-1.rds.amazonaws.com:5432/?",
		"Action=connect",
		"DBUser=iam_app_user",
		"X-Amz-Algorithm=AWS4-HMAC-SHA256",
		"X-Amz-Expires=900",
		"X-Amz-Signature=",
		"rds-db%2Faws4_request",
	}
	for _, w := range wants {
		if !strings.Contains(tok, w) {
			t.Errorf("RDS IAM token missing %q:\n%s", w, tok)
		}
	}

	// Verify rds:// URI parses cleanly and resolves into a postgres:// DSN with sslmode=require
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA_TEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SECRET_TEST")
	target, err := ParseTarget("rds://iam_user@myrds.us-west-2.rds.amazonaws.com:5432/shop?region=us-west-2&engine=postgres", "")
	if err != nil || target.Engine != EnginePostgres || !target.IAMAuth {
		t.Fatalf("unexpected rds:// ParseTarget: %+v (%v)", target, err)
	}
	resolved, err := resolveMultiCloudAuth(context.Background(), target)
	if err != nil || !strings.HasPrefix(resolved, "postgres://") || !strings.Contains(resolved, "sslmode=require") {
		t.Fatalf("unexpected resolved RDS DSN: %q (%v)", resolved, err)
	}
}

func TestAzureEntraIDTokenIMDSAndServicePrincipal(t *testing.T) {
	// 1. Mock Azure Managed Identity IMDS server
	imds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"eyJ-azure-imds-jwt-token"}`))
	}))
	defer imds.Close()

	tok, err := FetchAzureADToken(context.Background(), AzureTokenOptions{
		Engine:       EnginePostgres,
		IMDSEndpoint: imds.URL,
	})
	if err != nil || tok != "eyJ-azure-imds-jwt-token" {
		t.Fatalf("IMDS FetchAzureADToken failed: %q (%v)", tok, err)
	}

	// 2. Mock Azure Service Principal client_credentials endpoint
	spSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"eyJ-azure-sp-jwt-token"}`))
	}))
	defer spSrv.Close()

	t.Setenv("AZURE_TENANT_ID", "tenant-1")
	t.Setenv("AZURE_CLIENT_ID", "client-1")
	t.Setenv("AZURE_CLIENT_SECRET", "secret-1")
	tok2, err := FetchAzureADToken(context.Background(), AzureTokenOptions{
		Engine:   EngineSQLServer,
		TokenURL: spSrv.URL,
	})
	if err != nil || tok2 != "eyJ-azure-sp-jwt-token" {
		t.Fatalf("SP FetchAzureADToken failed: %q (%v)", tok2, err)
	}

	// 3. Parse azuresql:// target
	azT, err := ParseTarget("azuresql://svc_user@acme.database.windows.net:1433?database=erp", "")
	if err != nil || azT.Engine != EngineSQLServer || !azT.IAMAuth {
		t.Fatalf("unexpected azuresql:// target: %+v (%v)", azT, err)
	}
}

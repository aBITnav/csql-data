package conn

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// GenerateAWSRDSAuthToken produces a valid AWS SigV4 presigned RDS/Aurora IAM authentication token
// (valid for 15 minutes = 900s) for passwordless PostgreSQL or MySQL connections to AWS RDS/Aurora.
func GenerateAWSRDSAuthToken(host string, port int, region, dbUser, accessKey, secretKey, sessionToken string, now time.Time) (string, error) {
	if host == "" || dbUser == "" {
		return "", fmt.Errorf("AWS RDS IAM auth requires host and dbUser")
	}
	if port <= 0 {
		port = 5432
	}
	if region == "" {
		region = os.Getenv("AWS_REGION")
		if region == "" {
			region = os.Getenv("AWS_DEFAULT_REGION")
		}
		if region == "" {
			region = "us-east-1"
		}
	}
	if accessKey == "" {
		accessKey = os.Getenv("AWS_ACCESS_KEY_ID")
	}
	if secretKey == "" {
		secretKey = os.Getenv("AWS_SECRET_ACCESS_KEY")
	}
	if sessionToken == "" {
		sessionToken = os.Getenv("AWS_SESSION_TOKEN")
	}
	if accessKey == "" || secretKey == "" {
		return "", fmt.Errorf("AWS RDS IAM auth requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
	}

	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	scope := fmt.Sprintf("%s/%s/rds-db/aws4_request", dateStamp, region)
	hostPort := fmt.Sprintf("%s:%d", host, port)

	q := url.Values{}
	q.Set("Action", "connect")
	q.Set("DBUser", dbUser)
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", accessKey+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", "900")
	q.Set("X-Amz-SignedHeaders", "host")
	if sessionToken != "" {
		q.Set("X-Amz-Security-Token", sessionToken)
	}

	canonQuery := canonicalAWSQuery(q)
	emptyHash := sha256HexConn(nil)
	canonReq := strings.Join([]string{
		"GET",
		"/",
		canonQuery,
		"host:" + hostPort + "\n",
		"host",
		emptyHash,
	}, "\n")

	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256HexConn([]byte(canonReq)),
	}, "\n")

	kDate := hmacSHA256Conn([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256Conn(kDate, region)
	kService := hmacSHA256Conn(kRegion, "rds-db")
	kSigning := hmacSHA256Conn(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256Conn(kSigning, stringToSign))

	return fmt.Sprintf("%s/?%s&X-Amz-Signature=%s", hostPort, canonQuery, sig), nil
}

// AzureTokenOptions configures Azure Entra ID (AAD) token acquisition for Azure SQL / PG / MySQL Flexible Server.
type AzureTokenOptions struct {
	Engine       Engine
	IMDSEndpoint string // default http://169.254.169.254/metadata/identity/oauth2/token
	TokenURL     string // optional OAuth2 token URL override (for service principal / httptest)
	Client       *http.Client
}

// FetchAzureADToken acquires an Entra ID OAuth2 bearer token suitable as the database password for
// Azure Database for PostgreSQL/MySQL (`https://ossrdbms-aad.database.windows.net/.default`) or
// Azure SQL Database (`https://database.windows.net/.default`).
// Precedence: AZURE_ACCESS_TOKEN env -> Service Principal (AZURE_TENANT_ID/CLIENT_ID/CLIENT_SECRET) -> Azure IMDS Managed Identity.
func FetchAzureADToken(ctx context.Context, opts AzureTokenOptions) (string, error) {
	if tok := strings.TrimSpace(os.Getenv("AZURE_ACCESS_TOKEN")); tok != "" {
		return tok, nil
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	resource := "https://ossrdbms-aad.database.windows.net/"
	if opts.Engine == EngineSQLServer {
		resource = "https://database.windows.net/"
	}

	// 1. Service Principal Client Credentials flow
	tenant := strings.TrimSpace(os.Getenv("AZURE_TENANT_ID"))
	clientID := strings.TrimSpace(os.Getenv("AZURE_CLIENT_ID"))
	clientSecret := strings.TrimSpace(os.Getenv("AZURE_CLIENT_SECRET"))
	if tenant != "" && clientID != "" && clientSecret != "" {
		tokURL := opts.TokenURL
		if tokURL == "" {
			tokURL = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenant)
		}
		form := url.Values{}
		form.Set("grant_type", "client_credentials")
		form.Set("client_id", clientID)
		form.Set("client_secret", clientSecret)
		form.Set("scope", resource+".default")

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokURL, strings.NewReader(form.Encode()))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return execAzureTokenReq(client, req)
	}

	// 2. Azure Managed Identity IMDS fallback
	imds := opts.IMDSEndpoint
	if imds == "" {
		imds = "http://169.254.169.254/metadata/identity/oauth2/token"
	}
	u, err := url.Parse(imds)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("api-version", "2018-02-01")
	q.Set("resource", resource)
	if clientID != "" {
		q.Set("client_id", clientID)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata", "true")
	return execAzureTokenReq(client, req)
}

func execAzureTokenReq(client *http.Client, req *http.Request) (string, error) {
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("azure entra token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("azure entra token HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.AccessToken == "" {
		return "", fmt.Errorf("invalid azure token response: %s", strings.TrimSpace(string(body)))
	}
	return parsed.AccessToken, nil
}

// resolveMultiCloudAuth transparently injects ephemeral AWS RDS IAM or Azure Entra ID passwords
// when `?aws_iam=true` / `rds://` or `?azure_ad=true` / `azuresql://` is present on the target URI.
func resolveMultiCloudAuth(ctx context.Context, t Target) (string, error) {
	u, err := url.Parse(t.Raw)
	if err != nil {
		return t.Raw, nil
	}
	q := u.Query()
	awsIAM := strings.EqualFold(q.Get("aws_iam"), "true") || strings.EqualFold(u.Scheme, "rds")
	azureAD := strings.EqualFold(q.Get("azure_ad"), "true") || strings.EqualFold(u.Scheme, "azuresql")
	if !awsIAM && !azureAD {
		return t.Raw, nil
	}

	user := t.User
	if u.User != nil && user == "" {
		user = u.User.Username()
	}

	if awsIAM {
		host := u.Hostname()
		port := 5432
		if t.Engine == EngineMySQL {
			port = 3306
		}
		if p := u.Port(); p != "" {
			_, _ = fmt.Sscanf(p, "%d", &port)
		}
		region := q.Get("region")
		tok, err := GenerateAWSRDSAuthToken(host, port, region, user, "", "", "", time.Now().UTC())
		if err != nil {
			return "", err
		}
		q.Del("aws_iam")
		q.Del("region")
		if t.Engine == EnginePostgres {
			u.Scheme = "postgres"
			if q.Get("sslmode") == "" {
				q.Set("sslmode", "require")
			}
		} else if t.Engine == EngineMySQL {
			u.Scheme = "mysql"
			q.Set("allowCleartextPasswords", "true")
			if q.Get("tls") == "" {
				q.Set("tls", "true")
			}
		}
		u.User = url.UserPassword(user, tok)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}

	if azureAD {
		tok, err := FetchAzureADToken(ctx, AzureTokenOptions{Engine: t.Engine})
		if err != nil {
			return "", err
		}
		q.Del("azure_ad")
		switch t.Engine {
		case EnginePostgres:
			u.Scheme = "postgres"
			if q.Get("sslmode") == "" {
				q.Set("sslmode", "require")
			}
		case EngineMySQL:
			u.Scheme = "mysql"
			q.Set("allowCleartextPasswords", "true")
		case EngineSQLServer:
			u.Scheme = "sqlserver"
			if q.Get("encrypt") == "" {
				q.Set("encrypt", "true")
			}
		}
		u.User = url.UserPassword(user, tok)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}

	return t.Raw, nil
}

func canonicalAWSQuery(vals url.Values) string {
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), vals[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			ek := strings.ReplaceAll(url.QueryEscape(k), "+", "%20")
			ev := strings.ReplaceAll(url.QueryEscape(v), "+", "%20")
			parts = append(parts, ek+"="+ev)
		}
	}
	return strings.Join(parts, "&")
}

func sha256HexConn(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256Conn(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(data))
	return m.Sum(nil)
}

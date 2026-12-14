package pii

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Category classifies detected personally identifiable or sensitive data.
type Category string

const (
	CatEmail      Category = "EMAIL"
	CatPhone      Category = "PHONE"
	CatSSN        Category = "SSN"
	CatCreditCard Category = "CREDIT_CARD"
	CatIPv4       Category = "IP_ADDRESS"
	CatJWT        Category = "JWT_TOKEN"
	CatAPIKey     Category = "API_KEY"
	CatName       Category = "PERSON_NAME"
	CatAddress    Category = "STREET_ADDRESS"
	CatSecret     Category = "CREDENTIAL_SECRET"
)

// ComplianceTags maps a PII category to applicable compliance frameworks.
func ComplianceTags(cat Category) []string {
	switch cat {
	case CatCreditCard:
		return []string{"PCI-DSS", "GDPR", "SOC2"}
	case CatSSN:
		return []string{"HIPAA", "GDPR", "SOC2"}
	case CatJWT, CatAPIKey, CatSecret:
		return []string{"SOC2"}
	default:
		return []string{"GDPR", "HIPAA"}
	}
}

var (
	reEmail  = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	reSSN    = regexp.MustCompile(`^\d{3}-\d{2}-\d{4}$`)
	rePhone  = regexp.MustCompile(`^(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}$`)
	reIPv4   = regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$`)
	reJWT    = regexp.MustCompile(`^eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}$`)
	reAPIKey = regexp.MustCompile(`^(?:AIza[0-9A-Za-z\-_]{35}|AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{30,})$`)
)

// ClassifyValue inspects both key/column name and string value (including Luhn checksum for cards).
func ClassifyValue(keyName, raw string) (Category, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	low := strings.ToLower(strings.TrimSpace(keyName))

	// High-confidence content matchers first
	if reJWT.MatchString(trimmed) {
		return CatJWT, true
	}
	if reAPIKey.MatchString(trimmed) {
		return CatAPIKey, true
	}
	if reEmail.MatchString(trimmed) {
		return CatEmail, true
	}
	if reSSN.MatchString(trimmed) {
		return CatSSN, true
	}
	if looksLikeLuhnCard(trimmed) {
		return CatCreditCard, true
	}
	if rePhone.MatchString(trimmed) && (strings.Contains(low, "phone") || strings.Contains(low, "mobile") || strings.Contains(low, "tel") || strings.HasPrefix(trimmed, "+") || strings.Contains(trimmed, "-")) {
		return CatPhone, true
	}
	if reIPv4.MatchString(trimmed) && (strings.Contains(low, "ip") || strings.Contains(low, "addr") || strings.Contains(low, "host")) {
		return CatIPv4, true
	}

	// Column/JSON-key semantic matchers
	switch {
	case strings.Contains(low, "email"):
		return CatEmail, true
	case strings.Contains(low, "phone"), strings.Contains(low, "mobile"), strings.Contains(low, "tel"):
		return CatPhone, true
	case strings.Contains(low, "ssn"), strings.Contains(low, "tax_id"), strings.Contains(low, "national_id"):
		return CatSSN, true
	case strings.Contains(low, "card_num"), strings.Contains(low, "credit_card"), strings.Contains(low, "iban"), strings.Contains(low, "pan"):
		return CatCreditCard, true
	case strings.Contains(low, "password"), strings.Contains(low, "secret"), strings.Contains(low, "token"), strings.Contains(low, "api_key"):
		return CatSecret, true
	case strings.Contains(low, "full_name"), strings.Contains(low, "first_name"), strings.Contains(low, "last_name"), strings.Contains(low, "owner_name"):
		return CatName, true
	case strings.Contains(low, "address"), strings.Contains(low, "street"):
		return CatAddress, true
	default:
		return "", false
	}
}

// MaskDeterministic replaces a PII value with a format-preserving deterministic pseudonym.
func MaskDeterministic(cat Category, keyName, raw, salt string) string {
	h := sha256.Sum256([]byte(salt + "|" + string(cat) + "|" + strings.ToLower(keyName) + "|" + raw))
	hex8 := hex.EncodeToString(h[:4])
	num4 := (int(h[0])<<8 | int(h[1])) % 10000

	switch cat {
	case CatEmail:
		return fmt.Sprintf("anon_%s@redacted.example.com", hex8)
	case CatPhone:
		return fmt.Sprintf("+1-555-010-%04d", num4)
	case CatSSN:
		return fmt.Sprintf("000-00-%04d", num4)
	case CatCreditCard:
		return fmt.Sprintf("4111-XXXX-XXXX-%04d", num4)
	case CatIPv4:
		return fmt.Sprintf("198.51.100.%d", int(h[0])%250+1)
	case CatJWT:
		return "eyJhbGciOiJub25lIn0.REDACTED_" + hex8 + ".sig"
	case CatAPIKey, CatSecret:
		return "REDACTED_" + hex8
	case CatName:
		return fmt.Sprintf("Redacted User %s", strings.ToUpper(hex8[:6]))
	case CatAddress:
		return fmt.Sprintf("%d Redacted Way, Test City", (int(h[0])<<8|int(h[1]))%9000+100)
	default:
		return "REDACTED_" + hex8
	}
}

// MaskJSONString recursively inspects a JSON object/array string, deterministically masks any nested
// PII fields at arbitrary depth, and returns (maskedJSON, fieldsMasked, changed).
func MaskJSONString(rawJSON, salt string) (string, int64, bool) {
	trimmed := strings.TrimSpace(rawJSON)
	if len(trimmed) < 2 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return rawJSON, 0, false
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return rawJSON, 0, false
	}
	var count int64
	masked := walkAndMaskJSON("", parsed, salt, &count)
	if count == 0 {
		return rawJSON, 0, false
	}
	out, err := json.Marshal(masked)
	if err != nil {
		return rawJSON, 0, false
	}
	return string(out), count, true
}

// ScanJSONString recursively discovers all JSONPaths inside rawJSON that contain PII.
func ScanJSONString(rawJSON string) map[string]Category {
	trimmed := strings.TrimSpace(rawJSON)
	if len(trimmed) < 2 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return nil
	}
	hits := make(map[string]Category)
	walkAndScanJSON("$", "", parsed, hits)
	return hits
}

func walkAndMaskJSON(keyName string, node any, salt string, count *int64) any {
	switch v := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, child := range v {
			out[k] = walkAndMaskJSON(k, child, salt, count)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = walkAndMaskJSON(keyName, child, salt, count)
		}
		return out
	case string:
		if cat, ok := ClassifyValue(keyName, v); ok {
			*count++
			return MaskDeterministic(cat, keyName, v, salt)
		}
		return v
	default:
		return node
	}
}

func walkAndScanJSON(path, keyName string, node any, hits map[string]Category) {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			walkAndScanJSON(path+"."+k, k, child, hits)
		}
	case []any:
		for _, child := range v {
			walkAndScanJSON(path+"[*]", keyName, child, hits)
		}
	case string:
		if cat, ok := ClassifyValue(keyName, v); ok {
			hits[path] = cat
		}
	}
}

// looksLikeLuhnCard validates a 13..19-digit credit card candidate with the Luhn checksum algorithm.
func looksLikeLuhnCard(s string) bool {
	var digits []int
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits = append(digits, int(r-'0'))
		case r == '-' || r == ' ':
			continue
		default:
			return false
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

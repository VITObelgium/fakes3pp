package s3

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/VITObelgium/fakes3pp/aws/service/s3/api"
	"github.com/VITObelgium/fakes3pp/requestctx"
)

func TestGlobToRegexp(t *testing.T) {
	tests := []struct {
		glob  string
		key   string
		match bool
	}{
		{"*.vat.dbf", "a/b/c.tiff.vat.dbf", true},
		{"*.vat.dbf", "c.tiff.vat.dbf.bak", false}, // anchored at end
		{"*.vat.dbf", "c.tiff.vatXdbf", false},     // '.' is literal
		{"*.vat.dbf", "C.TIFF.VAT.DBF", false},     // case-sensitive
		{"a/*.dbf", "a/b/c.dbf", true},             // '*' crosses '/'
		{"a/*.dbf", "x/a/c.dbf", false},            // anchored at start
		{"file?.txt", "file1.txt", true},
		{"file?.txt", "file12.txt", false},
		{"a+b(c)[d]$", "a+b(c)[d]$", true}, // regex metacharacters are literal
		{"a+b", "aab", false},
	}
	for _, tc := range tests {
		re, err := globToRegexp(tc.glob)
		if err != nil {
			t.Fatalf("glob %q: unexpected error %s", tc.glob, err)
		}
		if got := re.MatchString(tc.key); got != tc.match {
			t.Errorf("glob %q key %q: got %v, want %v", tc.glob, tc.key, got, tc.match)
		}
	}
}

const testFilterCredentials = `      inline:
        aws_access_key_id: KEY_DEFAULT
        aws_secret_access_key: SECRET_DEFAULT`

// filtersBackendYaml builds a config with the given requestFilters block for the test backend.
func filtersBackendYaml(credentials, filters string) string {
	return fmt.Sprintf(`
s3backends:
  - region: %s
    endpoint: https://backend.example
    credentials:
%s
    requestFilters:
%s
default: %s
`, testCredRuleRegion, credentials, filters, testCredRuleRegion)
}

const testFilters = `      - name: gdal-sidecars
        buckets: [eodata]
        operations: [GetObject, HeadObject]
        keyPatterns: ["*.vat.dbf"]
      - name: any-bucket
        operations: [GetObject]
        keyPatterns: ["*.vat.dbf", "never/*"]`

func TestRequestFilterConfigValidation(t *testing.T) {
	tests := []struct {
		description string
		filters     string
		errContains string
	}{
		{
			"missing name",
			`      - operations: [GetObject]
        keyPatterns: ["*"]`,
			"non-empty name",
		},
		{
			"duplicate name",
			`      - name: a
        operations: [GetObject]
        keyPatterns: ["*"]
      - name: a
        operations: [GetObject]
        keyPatterns: ["*"]`,
			"duplicate",
		},
		{
			"no operations",
			`      - name: a
        keyPatterns: ["*"]`,
			"operations must not be empty",
		},
		{
			"unknown operation",
			`      - name: a
        operations: [GetObjekt]
        keyPatterns: ["*"]`,
			"unsupported operation",
		},
		{
			"write operation",
			`      - name: a
        operations: [PutObject]
        keyPatterns: ["*"]`,
			"unsupported operation",
		},
		{
			"no keyPatterns",
			`      - name: a
        operations: [GetObject]`,
			"keyPatterns must not be empty",
		},
		{
			"empty keyPattern",
			`      - name: a
        operations: [GetObject]
        keyPatterns: [""]`,
			"empty key pattern",
		},
	}
	for _, tc := range tests {
		_, err := getBackendsConfigFromBytes([]byte(filtersBackendYaml(testFilterCredentials, tc.filters)), false, "")
		if err == nil || !strings.Contains(err.Error(), tc.errContains) {
			t.Errorf("%s: expected error containing %q, got %v", tc.description, tc.errContains, err)
		}
	}
}

func TestMatchRequestFilter(t *testing.T) {
	cfg := loadTestConfig(t, filtersBackendYaml(testFilterCredentials, testFilters))
	tests := []struct {
		description string
		backend     string
		bucket      string
		key         string
		op          api.S3Operation
		wantRule    string
	}{
		{"first rule wins", testCredRuleRegion, "eodata", "x/y.tiff.vat.dbf", api.GetObject, "gdal-sidecars"},
		{"head object", testCredRuleRegion, "eodata", "y.tiff.vat.dbf", api.HeadObject, "gdal-sidecars"},
		{"other bucket falls to second rule", testCredRuleRegion, "other", "y.tiff.vat.dbf", api.GetObject, "any-bucket"},
		{"other bucket head not in second rule", testCredRuleRegion, "other", "y.tiff.vat.dbf", api.HeadObject, ""},
		{"second pattern", testCredRuleRegion, "other", "never/a", api.GetObject, "any-bucket"},
		{"non matching key", testCredRuleRegion, "eodata", "y.tiff", api.GetObject, ""},
		{"non matching operation", testCredRuleRegion, "eodata", "y.vat.dbf", api.PutObject, ""},
		{"empty backend means default", "", "eodata", "y.vat.dbf", api.GetObject, "gdal-sidecars"},
		{"unknown backend", "unknown", "eodata", "y.vat.dbf", api.GetObject, ""},
	}
	for _, tc := range tests {
		rule, matched := cfg.MatchRequestFilter(tc.backend, tc.bucket, tc.key, tc.op)
		if rule != tc.wantRule || matched != (tc.wantRule != "") {
			t.Errorf("%s: got (%q, %v), want %q", tc.description, rule, matched, tc.wantRule)
		}
	}
}

func TestNoRequestFiltersNeverMatch(t *testing.T) {
	cfg := loadTestConfig(t, baseYaml(testFilterCredentials))
	if _, matched := cfg.MatchRequestFilter(testCredRuleRegion, "eodata", "a.vat.dbf", api.GetObject); matched {
		t.Error("backend without request filters must not match")
	}
}

type filterTestResult struct {
	rr              *httptest.ResponseRecorder
	rCtx            *requestctx.RequestCtx
	upstreamCalled  bool
	upstreamRequest *http.Request
}

func runJustProxyForFilter(t *testing.T, cfg *backendsConfig, method, path string, op api.S3Operation, bucket string) filterTestResult {
	t.Helper()
	r := httptest.NewRequest(method, "http://localhost:8443"+path, nil)
	ctx := requestctx.NewContextFromHttpRequest(r)
	r = r.WithContext(ctx)
	requestctx.SetOperation(r, op)
	requestctx.SetSignedHeaders(r, []string{"host"})
	if bucket != "" {
		requestctx.AddAccessLogInfo(r, "s3", slog.String(L_BUCKET, bucket))
	}
	rCtx, _ := requestctx.FromContext(ctx)

	res := filterTestResult{rr: httptest.NewRecorder(), rCtx: rCtx}
	requester := func(req *http.Request) (*http.Response, error) {
		res.upstreamCalled = true
		res.upstreamRequest = req
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	}
	cors := NewCORSStatic(func(c *corsStatic) { c.accessControlAllowOrigin = "*" })
	justProxy(ctx, res.rr, r, testCredRuleRegion, cfg, requester, cors)
	return res
}

func getFilterRule(rCtx *requestctx.RequestCtx) string {
	return rCtx.GetAccessLogStringInfo("s3", "FilterRule")
}

func TestJustProxyRequestFilterGetObject(t *testing.T) {
	cfg := loadTestConfig(t, filtersBackendYaml(testFilterCredentials, testFilters))
	res := runJustProxyForFilter(t, cfg, http.MethodGet, "/eodata/a/b%20c.tiff.vat.dbf", api.GetObject, "eodata")

	if res.upstreamCalled {
		t.Fatal("upstream must not be called for a filtered request")
	}
	if res.rr.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", res.rr.Code)
	}
	if !strings.Contains(res.rr.Body.String(), "<Code>NoSuchKey</Code>") {
		t.Errorf("expected NoSuchKey body, got %q", res.rr.Body.String())
	}
	if res.rCtx.UpstreamHTTPStatus != requestctx.UpstreamStatusFiltered {
		t.Errorf("expected upstream status %d, got %d", requestctx.UpstreamStatusFiltered, res.rCtx.UpstreamHTTPStatus)
	}
	if got := getFilterRule(res.rCtx); got != "gdal-sidecars" {
		t.Errorf("expected FilterRule gdal-sidecars, got %q", got)
	}
	if res.rCtx.Error.String() != ErrS3NoSuchKey.String() {
		t.Errorf("expected error code NoSuchKey, got %s", res.rCtx.Error)
	}
	if res.rr.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("expected CORS headers on filtered response")
	}
}

func TestJustProxyRequestFilterHeadObject(t *testing.T) {
	cfg := loadTestConfig(t, filtersBackendYaml(testFilterCredentials, testFilters))
	res := runJustProxyForFilter(t, cfg, http.MethodHead, "/eodata/a.vat.dbf", api.HeadObject, "eodata")

	if res.upstreamCalled {
		t.Fatal("upstream must not be called for a filtered request")
	}
	if res.rr.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", res.rr.Code)
	}
	if res.rr.Body.Len() != 0 {
		t.Errorf("expected no body for HEAD, got %q", res.rr.Body.String())
	}
	if res.rCtx.UpstreamHTTPStatus != requestctx.UpstreamStatusFiltered {
		t.Errorf("expected upstream status %d, got %d", requestctx.UpstreamStatusFiltered, res.rCtx.UpstreamHTTPStatus)
	}
}

func TestJustProxyRequestFilterNoMatchIsProxied(t *testing.T) {
	cfg := loadTestConfig(t, filtersBackendYaml(testFilterCredentials, testFilters))
	tests := []struct {
		description string
		method      string
		path        string
		op          api.S3Operation
		bucket      string
	}{
		{"non matching key", http.MethodGet, "/eodata/a.tiff", api.GetObject, "eodata"},
		{"non matching operation", http.MethodPut, "/eodata/a.vat.dbf", api.PutObject, "eodata"},
		{"bucket only in other rule for HEAD", http.MethodHead, "/other/a.vat.dbf", api.HeadObject, "other"},
		{"no bucket known", http.MethodGet, "/eodata/a.vat.dbf", api.GetObject, ""},
		{"bucket level request", http.MethodGet, "/eodata/", api.GetObject, "eodata"},
	}
	for _, tc := range tests {
		res := runJustProxyForFilter(t, cfg, tc.method, tc.path, tc.op, tc.bucket)
		if !res.upstreamCalled {
			t.Errorf("%s: expected upstream to be called, got status %d body %q", tc.description, res.rr.Code, res.rr.Body.String())
			continue
		}
		if res.rCtx.UpstreamHTTPStatus != http.StatusOK {
			t.Errorf("%s: expected upstream status 200, got %d", tc.description, res.rCtx.UpstreamHTTPStatus)
		}
		if got := getFilterRule(res.rCtx); got != "" {
			t.Errorf("%s: unexpected FilterRule %q", tc.description, got)
		}
	}
}

func TestJustProxyCredentialDenyTakesPrecedenceOverFilter(t *testing.T) {
	denyAllCreds := `      rules:
        - name: only-team-a
          when:
            StringEquals:
              aws:PrincipalTag/org: [a]
          inline:
            aws_access_key_id: KEY_A
            aws_secret_access_key: SECRET_A`
	cfg := loadTestConfig(t, filtersBackendYaml(denyAllCreds, testFilters))
	res := runJustProxyForFilter(t, cfg, http.MethodGet, "/eodata/a.vat.dbf", api.GetObject, "eodata")
	if res.upstreamCalled {
		t.Fatal("upstream must not be called")
	}
	if res.rr.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", res.rr.Code)
	}
	if got := getFilterRule(res.rCtx); got != "" {
		t.Errorf("unexpected FilterRule %q", got)
	}
}

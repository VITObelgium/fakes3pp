package s3

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/VITObelgium/fakes3pp/aws/service/s3/api"
)

// Operations for which a request filter may be configured. A match results in a
// NoSuchKey response without contacting the upstream backend.
var requestFilterAllowedOperations = map[string]api.S3Operation{
	api.GetObject.String():  api.GetObject,
	api.HeadObject.String(): api.HeadObject,
}

// requestFilterFileEntry is the raw config shape for a request filter of a backend.
type requestFilterFileEntry struct {
	Name        string   `yaml:"name" json:"name"`
	Buckets     []string `yaml:"buckets,omitempty" json:"buckets,omitempty"`
	Operations  []string `yaml:"operations" json:"operations"`
	KeyPatterns []string `yaml:"keyPatterns" json:"keyPatterns"`
}

// requestFilter is a compiled request filter. All non-empty fields must match (AND);
// within a field any entry may match (OR). An empty buckets list matches all buckets.
type requestFilter struct {
	name        string
	buckets     []string
	operations  []api.S3Operation
	keyPatterns []*regexp.Regexp
}

// globToRegexp compiles an anchored, case-sensitive glob where '*' matches any
// sequence (including '/') and '?' matches exactly one character.
func globToRegexp(glob string) (*regexp.Regexp, error) {
	var sb strings.Builder
	sb.WriteString("^")
	for _, r := range glob {
		switch r {
		case '*':
			sb.WriteString(".*")
		case '?':
			sb.WriteString(".")
		default:
			sb.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	sb.WriteString("$")
	return regexp.Compile(sb.String())
}

func buildRequestFilters(entries []requestFilterFileEntry) ([]requestFilter, error) {
	filters := make([]requestFilter, 0, len(entries))
	seen := map[string]bool{}
	for _, e := range entries {
		if e.Name == "" {
			return nil, errors.New("request filter must have a non-empty name")
		}
		if seen[e.Name] {
			return nil, fmt.Errorf("duplicate request filter name %q", e.Name)
		}
		seen[e.Name] = true
		if len(e.Operations) == 0 {
			return nil, fmt.Errorf("request filter %q: operations must not be empty", e.Name)
		}
		if len(e.KeyPatterns) == 0 {
			return nil, fmt.Errorf("request filter %q: keyPatterns must not be empty", e.Name)
		}
		f := requestFilter{name: e.Name, buckets: e.Buckets}
		for _, opName := range e.Operations {
			op, ok := requestFilterAllowedOperations[opName]
			if !ok {
				return nil, fmt.Errorf("request filter %q: unsupported operation %q (allowed: GetObject, HeadObject)", e.Name, opName)
			}
			f.operations = append(f.operations, op)
		}
		for _, p := range e.KeyPatterns {
			if p == "" {
				return nil, fmt.Errorf("request filter %q: empty key pattern", e.Name)
			}
			re, err := globToRegexp(p)
			if err != nil {
				return nil, fmt.Errorf("request filter %q: invalid key pattern %q: %w", e.Name, p, err)
			}
			f.keyPatterns = append(f.keyPatterns, re)
		}
		filters = append(filters, f)
	}
	return filters, nil
}

func (f *requestFilter) matches(bucket, key string, op api.S3Operation) bool {
	if !slices.Contains(f.operations, op) {
		return false
	}
	if len(f.buckets) > 0 && !slices.Contains(f.buckets, bucket) {
		return false
	}
	for _, re := range f.keyPatterns {
		if re.MatchString(key) {
			return true
		}
	}
	return false
}

// MatchRequestFilter returns the name of the first request filter of the backend that
// matches the request. Unknown backends never match.
func (cfg *backendsConfig) MatchRequestFilter(backendId, bucket, key string, op api.S3Operation) (string, bool) {
	backendCfg, err := cfg.getBackendConfig(backendId)
	if err != nil {
		return "", false
	}
	for i := range backendCfg.requestFilters {
		if backendCfg.requestFilters[i].matches(bucket, key, op) {
			return backendCfg.requestFilters[i].name, true
		}
	}
	return "", false
}

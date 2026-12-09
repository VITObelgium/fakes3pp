package s3

import (
	"net/http/httptest"
	"testing"

	"github.com/VITObelgium/fakes3pp/usererror"
)

func TestGetCopySourceFromRequest(t *testing.T) {
	tests := []struct {
		name, header           string
		bucket, key, versionId string
		wantErr                bool
	}{
		{name: "plain", header: "b/k", bucket: "b", key: "k"},
		{name: "leading slash", header: "/b/dir/k", bucket: "b", key: "dir/k"},
		{name: "encoded key", header: "b/dir%2Fa%20b%3Fc.txt", bucket: "b", key: "dir/a b?c.txt"},
		{name: "version", header: "/b/k?versionId=abc", bucket: "b", key: "k", versionId: "abc"},
		{name: "missing", header: "", wantErr: true},
		{name: "bucket only", header: "b", wantErr: true},
		{name: "empty key", header: "b/", wantErr: true},
		{name: "empty version", header: "b/k?versionId=", wantErr: true},
		{name: "other query", header: "b/k?foo=bar", wantErr: true},
		{name: "version and other query", header: "b/k?versionId=a&foo=bar", wantErr: true},
		{name: "bad encoding", header: "b/%zz", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("PUT", "/dst/key", nil)
			req.Header.Set(headerCopySource, tc.header)
			bucket, key, versionId, err := getCopySourceFromRequest(req)
			if tc.wantErr {
				if err == nil {
					t.Errorf("expected error, got bucket=%q key=%q versionId=%q", bucket, key, versionId)
				} else if !usererror.IsUserFacing(err) {
					t.Errorf("expected a user facing error, got %s", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if bucket != tc.bucket || key != tc.key || versionId != tc.versionId {
				t.Errorf("got (%q, %q, %q), want (%q, %q, %q)", bucket, key, versionId, tc.bucket, tc.key, tc.versionId)
			}
		})
	}
}

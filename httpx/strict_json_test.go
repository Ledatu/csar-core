package httpx

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadStrictJSONSecurityObjects(t *testing.T) {
	for name, body := range map[string]string{
		"duplicate":          `{"subject":"a","subject":"b"}`,
		"case alias":         `{"subject":"a","Subject":"b"}`,
		"escaped alias":      `{"subject":"a","\u0073ubject":"b"}`,
		"nested":             `{"items":[{"id":"a","ID":"b"}]}`,
		"unicode fold":       `{"items":[{"k":"a","K":"b"}]}`,
		"invalid UTF8":       "{\"subject\":\"\xff\"}",
		"unknown field":      `{"unexpected":"credential-value"}`,
		"trailing":           `{"subject":"a"} {}`,
		"trailing delimiter": `{"subject":"a"}]`,
		"array":              `[]`,
		"null":               `null`,
		"depth":              `{"items":` + strings.Repeat("[", 64) + `0` + strings.Repeat("]", 64) + `}`,
		"bytes":              `{"subject":"` + strings.Repeat("x", maxReadJSONBytes) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var out struct {
				Subject string              `json:"subject"`
				Items   []map[string]string `json:"items"`
			}
			err := ReadStrictJSON(httptest.NewRequest("POST", "/", strings.NewReader(body)), &out)
			if err == nil {
				t.Fatal("ambiguous security request accepted")
			}
			if strings.Contains(err.Error(), "credential-value") {
				t.Fatal("request value leaked")
			}
		})
	}
	var out struct {
		Subject string              `json:"subject"`
		Items   []map[string]string `json:"items"`
	}
	if err := ReadStrictJSON(httptest.NewRequest("POST", "/", strings.NewReader(`{"subject":"café","items":[{"id":"one"},{"id":"two"}]} `)), &out); err != nil {
		t.Fatal(err)
	}
	if out.Subject != "café" || len(out.Items) != 2 {
		t.Fatal("valid request lost")
	}
	// The existing decoder's treatment of old clients is intentionally unchanged.
	if err := ReadJSON(httptest.NewRequest("POST", "/", strings.NewReader(`{"subject":"a","subject":"b"}`)), &out); err != nil || out.Subject != "b" {
		t.Fatal("legacy JSON behavior changed", err)
	}
}

func TestReadStrictJSONExplicitLimitPreservesAllChecks(t *testing.T) {
	type request struct {
		Subject string `json:"subject"`
	}
	large := `{"subject":"` + strings.Repeat("x", maxReadJSONBytes+10) + `"}`
	var out request
	if err := ReadStrictJSON(httptest.NewRequest("POST", "/", strings.NewReader(large)), &out); err == nil {
		t.Fatal("default byte limit changed")
	}
	if err := ReadStrictJSONLimit(httptest.NewRequest("POST", "/", strings.NewReader(large)), &out, int64(len(large))); err != nil || len(out.Subject) != maxReadJSONBytes+10 {
		t.Fatal("explicit limit not used by complete decoder", err)
	}
	for _, limit := range []int64{-1, 0, int64(len(large) - 1)} {
		if err := ReadStrictJSONLimit(httptest.NewRequest("POST", "/", strings.NewReader(large)), &out, limit); err == nil {
			t.Fatal("invalid/exceeded bound accepted", limit)
		}
	}
	for _, suffix := range []string{`,"Subject":"secret"}`, `,"unexpected":"secret"}`, `} {}`, `,"nested":[` + strings.Repeat("[", 64) + `0` + strings.Repeat("]", 64) + `]}`} {
		body := strings.TrimSuffix(large, "}") + suffix
		if err := ReadStrictJSONLimit(httptest.NewRequest("POST", "/", strings.NewReader(body)), &out, 4<<20); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("large strict validation bypass/leak", err)
		}
	}
	if err := ReadStrictJSONLimit(nil, &out, 1); err == nil {
		t.Fatal("nil request")
	}
}

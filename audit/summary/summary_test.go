package summary

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestProtocolIndependentRoundTrip(t *testing.T) {
	for _, s := range []Summary{
		{Version: 1, Protocol: "http", Operation: "orders.list", Method: "GET", Outcome: "success"},
		{Version: 1, Protocol: "mcp", Operation: "future_tool.v2-7", Method: "tools/call", ProtocolVersion: "2025-11-25", Outcome: "error", Error: &Failure{Layer: "dependency", Type: "upstream_http_error", UpstreamStatus: 503}},
		{Version: 1, Protocol: "jsonrpc", Operation: "unknown", Method: "other", Outcome: "error", Error: &Failure{Layer: "protocol", Type: "invalid_params", Code: "-32602"}},
		{Version: 1, Protocol: "future_protocol", Operation: strings.Repeat("a", 128), Method: "execute", Outcome: "accepted"},
	} {
		raw, err := Encode(&s, 200)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(testHeaders(raw), 200)
		if err != nil || !reflect.DeepEqual(got, &s) {
			t.Fatalf("roundtrip failed: %v", err)
		}
	}
}

func TestRejectMalformedAndPrivateSummaries(t *testing.T) {
	const valid = `{"version":1,"protocol":"http","operation":"orders.list","method":"GET","outcome":"success"}`
	for _, raw := range []string{
		"", "null", "[]", valid + valid, valid + " garbage", strings.Repeat(" ", MaxBytes) + valid,
		strings.Replace(valid, `"version":1`, `"version":2`, 1),
		strings.Replace(valid, `"version":1`, `"version":1.0`, 1),
		strings.Replace(valid, `"version":1`, `"Version":1`, 1),
		strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(valid, `"version":1`, `"version":1,"vers\u0069on":1`, 1),
		strings.Replace(valid, `"operation":"orders.list"`, `"operation":null`, 1),
		strings.Replace(valid, `"operation":"orders.list"`, `"operation":[]`, 1),
		strings.Replace(valid, `"operation":"orders.list"`, `"operation":"private-canary"`, 1),
		strings.Replace(valid, `"operation":"orders.list"`, `"operation":"tool.private-canary"`, 1),
		strings.Replace(valid, `"operation":"orders.list"`, `"operation":"https://host/path"`, 1),
		strings.Replace(valid, `"operation":"orders.list"`, `"operation":"`+strings.Repeat("a", 129)+`"`, 1),
		strings.Replace(valid, `"outcome":"success"`, `"outcome":"error"`, 1),
		strings.Replace(valid, `"outcome":"success"`, `"outcome":"unknown","error":{"layer":"operation","type":"failed"}`, 1),
		strings.Replace(valid, `"outcome":"success"`, `"outcome":"error","error":{"layer":"operation","type":"failed","upstream_status":503}`, 1),
		strings.Replace(valid, `"outcome":"success"`, `"outcome":"error","error":{"layer":"operation","type":"failed","type":"failed"}`, 1),
		strings.Replace(valid, `"outcome":"success"`, `"outcome":"error","error":{"layer":"operation","type":"failed","message":"private-canary"}`, 1),
		strings.TrimSuffix(valid, "}") + `,"report_proof":"private-canary"}`,
	} {
		_, err := Decode(testHeaders(raw), 200, "private-canary")
		if err == nil {
			t.Errorf("accepted invalid summary: %.180s", raw)
		}
		if err != nil && strings.Contains(err.Error(), "private-canary") {
			t.Fatal("error reflected secret")
		}
	}
	if _, err := Decode(testHeaders(valid, valid), 200); err == nil {
		t.Fatal("duplicate headers accepted")
	}
	if _, err := Decode(testHeaders(valid), 503); err == nil {
		t.Fatal("false success accepted")
	}
}

func TestEncodeValidatesBeforeEmission(t *testing.T) {
	s := Summary{Version: 1, Protocol: "http", Operation: "private-canary", Method: "GET", Outcome: "success"}
	if raw, err := Encode(&s, 200, "private-canary"); err == nil || raw != "" {
		t.Fatal("secret emitted")
	}
	for _, outcome := range []string{"success", "accepted"} {
		s.Operation = "orders.list"
		s.Outcome = outcome
		if _, err := Encode(&s, 503); err == nil {
			t.Fatal("false success encoded")
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(`{"version":1,"protocol":"http","operation":"read","method":"GET","outcome":"success"}`)
	f.Add(`{"error":{"type":null}}`)
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := Decode(testHeaders(raw), 200, "private-canary")
		if err != nil {
			return
		}
		encoded, err := Encode(got, 200, "private-canary")
		if err != nil || len(encoded) > MaxBytes || !json.Valid([]byte(encoded)) || strings.Contains(encoded, "private-canary") {
			t.Fatal("unsafe accepted summary")
		}
	})
}

func testHeaders(values ...string) http.Header {
	h := http.Header{}
	for _, value := range values {
		h.Add(Header, value)
	}
	return h
}

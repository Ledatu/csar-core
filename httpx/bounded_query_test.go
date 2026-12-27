package httpx

import (
	"math"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPositiveID(t *testing.T) {
	for _, s := range []string{"0", "-1", "1 ", "+1", "01", "2147483648", "9223372036854775808"} {
		if _, e := PositiveID(s, math.MaxInt32); e == nil {
			t.Fatal(s)
		}
	}
	if n, e := PositiveID("9007199254740993", math.MaxInt64); e != nil || n != 9007199254740993 {
		t.Fatal(n, e)
	}
}

func TestStrictQuerySource(t *testing.T) {
	for _, tc := range []struct {
		path, media, body string
		valid             bool
	}{
		{"/", "application/json; charset=utf-8", "{}", true}, {"/?a=1", "application/json", "{}", false}, {"/", "text/plain", "{}", false}, {"/", "application/json", "{} ", false}, {"/", "application/json", "[]", false},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", tc.media)
		if (ReadStrictJSONQuery(r, &struct{}{}, 2, "no URL options") == nil) != tc.valid {
			t.Fatal(tc)
		}
	}
}

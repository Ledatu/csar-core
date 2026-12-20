package clientx

import (
	"encoding/json"
	"github.com/ledatu/csar-core/apierror"
	"net/http"
	"strings"
	"time"

	"github.com/ledatu/csar-core/httpx/retryafter"
)

func routerHints(h http.Header) (string, time.Duration) {
	status := strings.TrimSpace(h.Get("X-CSAR-Status"))
	switch status {
	case "throttled", "backpressure", "circuit_open", "circuit_half_open", "throttle_unavailable", "server_draining":
	case "":
		return "", 0
	default:
		status = "unknown"
	}
	raw := strings.TrimSpace(h.Get("X-CSAR-Wait-MS"))
	if raw == "" || len(raw) > 128 {
		return status, 0
	}
	var millis int64
	for _, c := range raw {
		if c < '0' || c > '9' {
			return status, 0
		}
		millis = millis*10 + int64(c-'0')
		if millis > int64(retryafter.MaxDelay/time.Millisecond) {
			return status, retryafter.MaxDelay
		}
	}
	return status, time.Duration(millis) * time.Millisecond
}

// A generic upstream 503 and CSAR's post-proxy backpressure can have the
// same status and retry headers. Require the reserved header as well as a
// complete matching protocol envelope. Unknown versions fail closed.
func routerRefused(resp *http.Response, body []byte) bool {
	if resp.StatusCode != http.StatusServiceUnavailable {
		return false
	}
	single := func(name, want string) bool {
		values := resp.Header.Values(name)
		return len(values) == 1 && values[0] == want
	}
	if !single(apierror.DispatchHeader, apierror.NotDispatched) || !single("X-CSAR-Protocol-Version", "1") || !single("X-CSAR-Status", apierror.CodeThrottled) {
		return false
	}
	var e apierror.Response
	return json.Unmarshal(body, &e) == nil && e.Status == resp.StatusCode && e.Code == apierror.CodeThrottled
}

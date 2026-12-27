package httpx

import (
	"mime"
	"net/http"
	"strconv"

	csarerrors "github.com/ledatu/csar-core/errors"
)

// PositiveID parses a canonical decimal wire ID within the domain's upper bound.
func PositiveID(raw string, maximum int64) (int64, error) {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 || n > maximum || strconv.FormatInt(n, 10) != raw {
		return 0, csarerrors.Validation("invalid canonical positive identifier")
	}
	return n, nil
}

// ReadStrictJSONQuery accepts a bounded JSON object as the sole source of query options.
func ReadStrictJSONQuery(r *http.Request, out any, maxBytes int64, queryError string) error {
	if r == nil || r.URL == nil || r.URL.RawQuery != "" {
		return csarerrors.Validation("%s", queryError)
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return csarerrors.Validation("application/json required")
	}
	return ReadStrictJSONLimit(r, out, maxBytes)
}

// Package summary defines a private service-to-router operation audit contract.
// It carries registered operation names and fixed classifications, never input,
// output, identity, credentials or exception messages. It is not an ingest API.
package summary

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

const (
	Header   = "X-CSAR-Audit-Summary"
	Version  = 1
	MaxBytes = 2048
)

// Summary supplements transport diagnostics with a producer-attested outcome.
// Producers must derive identifiers from registered handlers and fixed local
// classifications, never copy arbitrary caller values or upstream error text.
// Authentication, authorization and trusted-peer checks belong to the receiver.
type Summary struct {
	Version          int      `json:"version"`
	Protocol         string   `json:"protocol"`
	Operation        string   `json:"operation"`
	Method           string   `json:"method"`
	ProtocolVersion  string   `json:"protocol_version,omitempty"`
	RequestedVersion string   `json:"requested_version,omitempty"`
	Outcome          string   `json:"outcome"`
	Error            *Failure `json:"error,omitempty"`
}

// Failure classifies a protocol, operation or dependency failure. Code may be a
// numeric protocol code encoded as a string, or a registered symbolic code.
type Failure struct {
	Layer          string `json:"layer"`
	Type           string `json:"type"`
	Code           string `json:"code,omitempty"`
	UpstreamStatus int    `json:"upstream_status,omitempty"`
}

var errInvalid = errors.New("invalid operation audit summary")

// Encode validates before writing. Errors contain no supplied values.
func Encode(s *Summary, status int, secrets ...string) (string, error) {
	if err := s.Validate(status, secrets...); err != nil {
		return "", err
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > MaxBytes {
		return "", errInvalid
	}
	return string(raw), nil
}

// Decode accepts exactly one bounded header, strict field names/types and no
// duplicate fields. No body or payload decoding is involved.
func Decode(headers http.Header, status int, secrets ...string) (*Summary, error) {
	values := headers.Values(Header)
	if len(values) != 1 || len(values[0]) > MaxBytes {
		return nil, errInvalid
	}
	raw := []byte(values[0])
	fields, err := object(raw)
	if err != nil {
		return nil, errInvalid
	}
	for key, value := range fields {
		switch key {
		case "version", "protocol", "operation", "method", "protocol_version", "requested_version", "outcome":
		case "error":
			failure, e := object(value)
			if e != nil {
				return nil, errInvalid
			}
			for field := range failure {
				switch field {
				case "layer", "type", "code", "upstream_status":
				default:
					return nil, errInvalid
				}
			}
		default:
			return nil, errInvalid
		}
	}
	var s Summary
	if json.Unmarshal(raw, &s) != nil || s.Validate(status, secrets...) != nil {
		return nil, errInvalid
	}
	return &s, nil
}

// Validate checks syntax/consistency, not membership in a producer's catalog.
// Receivers must independently authenticate the producer and opt in the route.
func (s *Summary) Validate(status int, secrets ...string) error {
	if s == nil || s.Version != Version || status < 200 || status > 599 ||
		!identifier(s.Protocol, 32, false) || !identifier(s.Operation, 128, false) || !identifier(s.Method, 128, true) {
		return errInvalid
	}
	values := []string{s.Protocol, s.Operation, s.Method, s.ProtocolVersion, s.RequestedVersion}
	for _, version := range []string{s.ProtocolVersion, s.RequestedVersion} {
		if version != "" && !identifier(version, 32, false) {
			return errInvalid
		}
	}
	switch s.Outcome {
	case "success", "accepted":
		if status >= 300 || s.Error != nil {
			return errInvalid
		}
	case "error":
		if s.Error == nil {
			return errInvalid
		}
	case "unknown":
		if s.Error != nil {
			return errInvalid
		}
	default:
		return errInvalid
	}
	if e := s.Error; e != nil {
		switch e.Layer {
		case "protocol", "operation", "dependency":
		default:
			return errInvalid
		}
		if !identifier(e.Type, 128, false) || (e.Code != "" && !identifier(e.Code, 64, false)) {
			return errInvalid
		}
		if e.UpstreamStatus != 0 && (e.Layer != "dependency" || e.UpstreamStatus < 100 || e.UpstreamStatus > 599) {
			return errInvalid
		}
		values = append(values, e.Type, e.Code)
	}
	for _, value := range values {
		for _, secret := range secrets {
			if secret != "" && strings.Contains(value, secret) {
				return errInvalid
			}
		}
	}
	return nil
}

func identifier(value string, maxBytes int, slash bool) bool {
	if len(value) == 0 || len(value) > maxBytes {
		return false
	}
	for _, c := range value {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.', slash && c == '/':
		default:
			return false
		}
	}
	return true
}

func object(raw []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errInvalid
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return nil, errInvalid
		}
		key, ok := token.(string)
		if !ok {
			return nil, errInvalid
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, errInvalid
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil || string(value) == "null" {
			return nil, errInvalid
		}
		fields[key] = value
	}
	if _, err = decoder.Token(); err != nil {
		return nil, errInvalid
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errInvalid
	}
	return fields, nil
}

# Private operation audit summary v1

`X-CSAR-Audit-Summary` carries one compact JSON object, at most2048bytes.
It supplements the existing audit Event and HTTP diagnostics; it is not an
external standard or a new event transport. It has no dependency on MCP or Aurum.

```json
{"version":1,"protocol":"http","operation":"orders.list","method":"GET","outcome":"success"}
```

```json
{"version":1,"protocol":"mcp","operation":"get_advert_clusters","method":"tools/call","protocol_version":"2025-11-25","outcome":"error","error":{"layer":"dependency","type":"upstream_http_error","upstream_status":503}}
```

Fields/types are defined by Summary and Failure. Version must equal1. Required
protocol/operation/method identifiers are case-sensitive ASCII letters, digits,
underscore, dot and hyphen; method also permits slash. Limits are32/128/128bytes.
Optional protocol_version and requested_version use the same32byte identifier
syntax; adapters normalize caller-supplied versions to known forms or `other`.
Outcome is success/accepted/error/unknown. Error is required only for error;
its layer is protocol/operation/dependency. Type<=128 and optional code<=64bytes
are fixed, producer-owned identifiers. A numeric protocol code is a string.
Optional upstream_status is100..599 and only valid for a dependency failure.
Success/accepted require2xx; errors can be semantic failures within2xx.
Unknown means the semantic outcome could not be established.
Unknown fields, nulls, duplicate fields, invalid types, versions, bounds and
inconsistent outcomes are rejected without reflecting supplied values.

Producer operations must come from registered handlers/catalogs, and failure
labels from fixed local classifications. Syntax validation alone does not
establish that a name is safe. Do not copy raw method/tool names before dispatch,
RPC IDs, request/response data, messages, URLs, actor/cabinet IDs, credentials or
report proofs. No free-form extension bag exists. All known active secrets must
be passed to Encode/Decode; matching values are rejected as defense in depth.

The receiver must opt in a route, authenticate the caller, verify the upstream
mTLS peer and bind metadata to the final actual response. Identity, service,
route and correlation remain router-owned. Ignore failures/malformed summaries;
retain transport audit. Strip the private header from caller requests, client
responses, trailers and cache delivery even when audit is off. Never infer an
operation success from HTTP200 alone. Do not attribute an earlier retry to the
final response. With a cache hit, retain the transport/cache event and only use
an operation summary if validated provenance survived in internal cache metadata.
Do not store/serve the private header as an ordinary cache response header.

A summary-only route must suppress body and query capture by policy before
reading, including missing/malformed headers. This contract does not authorize
capturing payloads. Runtime outcome reporting is distinct from a durable business
mutation receipt; it does not replace transaction outboxes or audit-release gates.

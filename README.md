# csar-core

## Universal resource consent values

Authn deployments may explicitly set `origin_router_peer_cn` beside
`origin_router_ca_file` for the origin issuer's exact verified gateway leaf name.
Core supplies no peer default; existing runtime compatibility paths remain until
migration. Both require verified ingress and startup-only runtime wiring.

`authntokens` provides structural `ResourceRef`, `ScopeRef`, `ResourceSelection`
and versioned `GrantConstraints` values. Resource identity includes namespace
and a literal, case-sensitive, non-UUID-specific ID. A selected grant contains
1–256 distinct refs in its consented namespaces; `current_and_future` explicitly
contains no refs and retains its namespace snapshot. Profiles support at most
16 namespaces and 32 scopes. Resource namespaces are at most 63 ASCII bytes,
IDs 192, and authorization scope IDs retain the existing 256-byte bound.

Validation does not authenticate, authorize or resolve resources. The issuer
must bind consent to its authoritative owner/caller/family/deadline record and
intersect that snapshot with current policy and permission checks. Configuration
growth cannot expand old consent. Resource owners retain lifecycle/discovery.
These values add no endpoints and do not change the existing delegation wire,
session tokens, STS, origin proofs or configured outbound route-token signing.

The optional Authn `credentials` configuration declares version 1 issuer URLs,
exact mutation origins, a secure consent cookie, dedicated trust references,
resource-server profiles and exact service inspection/evaluation capabilities.
Each profile carries an explicit revision, audience, scopes referencing Authz
decision profiles, namespaces, selection modes and positive bounded lifetimes.
The new schema rejects unknown keys, duplicates, nulls, aliases and merged
defaults within that block. Authn configuration accepts a single YAML document;
existing unrelated fields keep their previous schemas. Environment values remain
scalar data, including quoted typed duration/bool placeholders.

This is declaration-only: absent `credentials` preserves existing behavior and
`enabled: true` fails validation. Disabled declarations must be complete and valid.
No new receiver, consent flow, trust pool, endpoint or lifecycle policy is installed.
Runtime must authenticate exact peers against the dedicated CA separately per
feature; policy names/filenames do not establish verified trust. Authz evaluates
permission; the issuer cannot replace it with role-name or scope heuristics.

Authz's optional `service_policies` version 1 declaration fixes each decision
profile's audience, permission resource/action and namespace-to-scope binding.
Tenant bindings append an exact resource ID to a delimited literal prefix;
platform alternatives explicitly use an empty scope ID. Exact service subjects
receive separate `decide`, `list_subject_scopes`, `list_scope_assignments`,
`query_assignments`, `grant_role` and `revoke_role` capabilities, each restricted
to named profiles. Subject decisions/listing require explicit `request_bound`
and/or `background` modes. Only tenant-only mutation profiles may grant/revoke
roles, and their role subsets must remain inside the configured global service
role ceiling. Omitted capabilities grant nothing; no runtime evaluator is added.

This declaration uses the same strict parsing and activation guard as Authn's:
absent preserves current behavior and `enabled: true` fails. Runtime integration
must separately enforce verified service/owner/credential bindings, complete
bounded batch results, current engine decisions and startup-only policy changes.
Configuration versions evolve independently from persisted consent versions.

Receivers implementing the generic `decide` operation may explicitly use
`authzconfig.LoadFromBytesWithServiceDecisions`. It accepts enabled decision-only
policies; future list/write capabilities remain rejected. The default/helper
loader retains its activation guard. Runtime must enforce trusted ingress and
the configured service/subject/profile/audience/resource bindings separately.

New security request DTOs can opt into `httpx.ReadStrictJSON`, which preserves
the existing byte/unknown-field/single-document checks and also rejects duplicate
or case-aliased object keys, invalid UTF-8 and nesting beyond 64 levels. Existing
`ReadJSON` consumers retain their previous behavior.

[![CI](https://github.com/ledatu/csar-core/actions/workflows/ci.yml/badge.svg)](https://github.com/ledatu/csar-core/actions/workflows/ci.yml)

Shared Go primitives for the csar service family. Provides pluggable config sourcing, PostgreSQL utilities, router-bound STS clients, HTTP helpers, S3-compatible storage, Yandex Cloud IAM auth, and safe secret handling.

```
go get github.com/ledatu/csar-core
```

Requires Go 1.26+. CI and release builds use the patched Go 1.26.11 toolchain.

---

## Packages

### `pgutil` — PostgreSQL connection pool, migrations, and helpers

Shared database primitives used by csar-authn, csar-authz, and other services.

```go
pool, err := pgutil.NewPool(ctx, dsn,
    pgutil.WithLogger(logger),
    pgutil.WithMaxConns(10),
)

err = pgutil.RunMigrations(ctx, pool, "my_schema_migrations", migrations, logger)

err = pgutil.WithTx(ctx, pool, func(tx pgx.Tx) error {
    _, err := tx.Exec(ctx, "INSERT INTO ...")
    return err
})

if pgutil.IsNotFound(err) { /* handle missing row */ }
if pgutil.IsDuplicateKey(err) { /* handle conflict */ }
```

| Function | Purpose |
|---|---|
| `NewPool` | Creates a pgxpool with functional options, pings to verify |
| `RunMigrations` | Forward-only migration runner with per-service tracking tables |
| `WithTx` | Executes a function in a transaction (auto rollback/commit) |
| `IsNotFound` | Checks for `pgx.ErrNoRows` |
| `IsDuplicateKey` | Checks for PostgreSQL unique constraint violation (23505) |

---

### `configsource` — Pluggable config loading with integrity validation

Polls an external config source on an interval, validates content integrity via SHA-256, and calls your apply function only when something changes.

```go
src := configsource.NewHTTPSource("https://example.com/config.yaml", nil, nil)

watcher := configsource.NewConfigWatcher(src, func(ctx context.Context, data []byte) (bool, error) {
    return true, yaml.Unmarshal(data, &myCfg)
}, slog.Default())

go watcher.RunPeriodicWatch(ctx, 30*time.Second)
```

**Sources**

| Source | Constructor | ETag strategy |
|---|---|---|
| File | `NewFileSource(path)` | `mtime` + `size` |
| HTTP(S) | `NewHTTPSource(url, headers, client)` | `ETag` / `Last-Modified` |
| S3-compatible | `NewS3Source(client, key)` | S3 object ETag |

**Hash policies**

| Policy | Behaviour |
|---|---|
| `HashTOFU` (default) | Trusts the first fetch; rejects same-ETag content changes (tampering detection) |
| `HashPinned` | Validates every fetch against an operator-supplied SHA-256 |
| `HashDisabled` | No hash checking |

```go
// Pinned hash example
watcher := configsource.NewConfigWatcher(src, applyFn, logger,
    configsource.WithHashPolicy(configsource.HashPinned),
    configsource.WithPinnedHash("a3f1..."),
)
```

---

### `httpx` — HTTP JSON and query helpers

Shared request/response helpers used by router-facing services.

```go
limit, err := httpx.ParseLimit(r, 1000, 100000)
active, err := httpx.OptionalBool(r.URL.Query().Get("active"))
ids, err := httpx.ParseInt64List(httpx.Values(r.URL.Query()["nm_id"]))
httpx.WriteJSON(w, http.StatusOK, payload)
```

`httpx/clientx` is the outbound JSON client helper for service-to-service calls
through the router. It enforces response size caps, optional timeouts, typed
non-2xx errors, and capped error-body logging.

---

### `stsclient` — Router-bound service authentication

Builds HTTP clients that exchange service assertions through STS and attach
Bearer tokens on router-bound requests. The router transport retries transient
or retryable idempotent calls with bounded jittered retries.

```go
client, err := stsclient.NewRouterClient(&stsclient.ServiceAuthConfig{
    RouterBaseURL: "https://csar:8443",
    STSEndpoint:   "https://authn:8081/sts/token",
    Audience:      "csar-authz-svc",
    ServiceName:   "svc:example",
}, logger)
```

---

### `origincontext` — Per-request service delegation

`NewDelegateClient(router.BaseURL, target.Client, issuer.Client)` reuses existing
STS router clients, allowing separate target and delegation audiences.
`Client("svc:owner")` returns a receiver-bound HTTP client; adopt a parent
with `WithGatewayParent(ctx, incoming)` only after enforcing trusted gateway
ingress. Use that context on the outgoing request. Authn validates the opaque
parent and returns a child bound to the actual request; CSAR validates the child
alongside the unchanged service STS authority. Backend services do not validate
access JWTs or contact Authn directly.

Each dispatch gets its own child. Missing/expired parents and off-router targets
fail closed. Parent expiry bounds response IO; close response bodies. Redirects
and automatic router retries are disabled. Proofs must never enter logs, audit
DTOs, shared caches or background jobs; long jobs need freshly authorized context.
Waiting behind a shared STS refresh honors each request's context; cancelling
one waiter does not cancel the active refresh or discard its token cache.

### `usagebudget` — Atomic Redis usage admission

`New(client, prefix, timeout)` requires context-aware go-redis IO and accepts
standalone/Sentinel or Cluster clients. Disable driver retries for single-charge
attempts. `Take` atomically checks and charges up to eight named dimensions with
bounded units and fixed windows anchored at first use. Stable subjects are hashed;
all keys for one policy share a Cluster slot. A typed `Exceeded` carries dimension
and retry timing. Limit denials do not partially charge or allocate new subjects;
uncertain infrastructure outcomes fail closed and may have charged usage.

These counters are not sliding rate buckets, concurrency leases or report-byte
reservations. Native Lua checks use an opt-in disposable localhost fixture via
`USAGEBUDGET_TEST_REDIS_ADDR`; no test flushes a database.

### `s3store` — S3-compatible object storage client

Supports Yandex Cloud Object Storage (and any S3-compatible backend). Two auth modes: static AWS Sig V4 keys, or Yandex Cloud IAM tokens.

```go
client, err := s3store.NewClient(&s3store.Config{
    Bucket:   "my-bucket",
    Endpoint: "https://storage.yandexcloud.net",
    Region:   "ru-central1",
    Prefix:   "tokens/",
    Auth: ycloud.AuthConfig{
        AuthMode:        "static",
        AccessKeyID:     secret.NewSecret(os.Getenv("S3_KEY_ID")),
        SecretAccessKey: secret.NewSecret(os.Getenv("S3_SECRET")),
    },
}, slog.Default())

obj, err := client.GetObject(ctx, "tokens/my-token")
err = client.PutObject(ctx, "tokens/my-token", data)
err = client.DeleteObject(ctx, "tokens/my-token")
entries, err := client.ListObjects(ctx)
```

The legacy materialized object APIs are limited to 10 MB. Bounded streaming
APIs support objects up to 64MiB with a 30s operation deadline:

- `PutStream` requires an immutable seekable body and its exact byte size,
  returning an object/version receipt.
- `PutStreamIfAbsent` adds `If-None-Match: *`; `ErrObjectExists` permits HEAD
  through `StatStreamObject`, followed by content verification of that version.
- `OpenVersion` requires a real version ID and caller-selected byte cap. It
  rejects providers that return another version or exceed the cap. Close the
  reader to release its request context.

These APIs join validated prefixes and keys, support existing static/IAM auth
and reject IAM redirects. Version receipts and ETags are not content integrity
proof: archive callers must verify complete downloaded bytes themselves. Verify
the actual store's versioning and conditional-write support before activation.

---

### `audit` — Event identity, router transport and PostgreSQL outbox

`PrepareEvent` owns payloads and establishes a stable UUID/microsecond timestamp.
Retain that prepared identity across manual retries. `NewRouterClient` provides
existing asynchronous best-effort delivery; `NewRouterTransport` is synchronous
and is the transport required for durable outbox acceptance.

`NewPGOutbox(pool, service)` creates a service-scoped relay. Run `Migrate` once
at startup, then call `EnqueueTx` in the same transaction as the business write.
An enqueue error must roll back the transaction. `StartRouterRelay` wires the
configured STS transport, worker and Prometheus backlog collectors, returning
an idempotent stop/join function. Release it before closing the pool.

Claim tokens fence 60s leases; sends have30s deadlines and failures retain the
same event for retry. Accepted delivery removes only the pending copy. An
uncertain receipt can replay an event, so receiving services must preserve IDs
and deduplicate exact contents. This does not make uncovered producer mutations
transactional. Authn/authz enablement is startup-only and defaults to false.

Backlog metrics expose count/oldest age and scrape success; a failed DB query
does not report a false zero. Tests use an isolated localhost PostgreSQL database
named `csar_audit_test`; never point the integration fixture at production.

`CaptureHTTPResponse` produces version 1 `metadata.http_response` diagnostics
for a final HTTP error. Producers must bound the captured representation to
64 KiB and pass known credential values. Plain and gzip JSON are supported;
gzip decoding has an independent 64 KiB limit and validates all member trailers
before any diagnostic is retained. Corrupt/truncated gzip yields `invalid_gzip`,
encoded/decoded overflow yields `inspection_limit`, and other or stacked
encodings yield `content_encoding`. Only complete JSON error envelopes are
eligible: a fixed allowlist selects code/message/error fields, built-in and route redaction remove
sensitive keys, and `jsonredact.RedactText` masks common credentials and email
addresses in retained strings. Arbitrary payload fields, HTML, invalid/partial
JSON and unsupported encodings are omitted with a reason; there is no raw-prefix
fallback. This is bounded diagnostic collection, not a general PII classifier.

The stored body is escaped text, capped at 4 KiB (UTF-8 safe); `truncated` describes
that stored fragment. `observed_bytes` and `capture_complete` describe producer
observation separately. `origin` remains unknown unless the producer proves a
local failure. Successful responses are outside this contract's capture policy.
`EncodeHTTPMetadata` applies the existing 16 KiB event metadata budget, removing
optional response body/query before preserving status and response provenance.
No audit ingest protobuf or database migration is required. Enable capture only
on reviewed route families after all config readers support the policy.

---

### `ycloud` — Yandex Cloud IAM token resolver

Resolves and caches IAM tokens with automatic refresh. Safe for concurrent use.

```go
resolver, err := ycloud.NewIAMTokenResolver(&ycloud.AuthConfig{
    AuthMode: "service_account",
    SAKeyFile: "/etc/csar/sa-key.json",
}, slog.Default())

token, err := resolver.Token(ctx) // cached; refreshes automatically
```

**Auth modes**

| Mode | Description |
|---|---|
| `iam_token` | Static IAM token (dev/testing) |
| `oauth_token` | Yandex OAuth token, exchanged for IAM at runtime |
| `metadata` | Instance metadata service (compute VMs) |
| `service_account` | JWT-based auth via service account key file |

---

### `secret` — Self-redacting secret type

Wraps sensitive strings so they never leak into logs or serialized output.

```go
type Config struct {
    APIKey secret.Secret `yaml:"api_key"`
}

cfg.APIKey = secret.NewSecret(rawKey)

logger.Info("loaded", "key", cfg.APIKey) // → key=[REDACTED]
fmt.Println(cfg.APIKey)                  // → [REDACTED]
json.Marshal(cfg)                        // → {"api_key":"[REDACTED]"}

cfg.APIKey.Plaintext()                   // → actual value
```

Implements `fmt.Stringer`, `fmt.GoStringer`, `slog.LogValuer`, and `encoding.TextMarshaler` — all return `[REDACTED]`.

---

## License

MIT


For upstream operations with side effects even when the method is GET, construct
the request using `stsclient.WithoutRouterRetry(ctx)`. This suppresses this SDK's
automatic router retry attempts; gateway retry policy and ambiguous outcomes still
require explicit handling by the caller.

### Credential resolution failures

The trusted router returns safe `apierror.Response` HTTP 502 bodies with one of
`credential_invalid`, `credential_throttled`, `credential_unavailable`,
`credential_malformed`, or `credential_configuration`. `CredentialFailureCode`
accepts only this bounded allowlist and ignores message/detail content. These
codes describe credential resolution before the upstream API request; ordinary
marketplace HTTP statuses retain their own meaning. Provider 429 mint errors also
match `tokenmint.ErrThrottled` without losing `ErrUpstream` or Retry-After behavior.

Credential profiles may declare a current owner admission rule:

```yaml
admission:
  decision_profile: owner-entry
  resource: {namespace: enrollment, id: restricted-reports}
  required_scope: {type: platform, id: ''}
```

The providing Authz policy owns the permission and resource-to-scope mapping.
Admission is independent of consented data resources; an absent rule adds no gate.
Receivers must use `authnconfig.LoadFromBytesWithProfileAdmission` and enforce
current admission on issuance, consent and use. Older loaders reject the rule.
It never prevents authority reduction by owner denial/revocation or refresh-replay
handling. Policy changes require restart, as with the rest of credential policy.


## Streaming response gzip

`httpx/compress.Gzip(handler, compress.Options{})` is an opt-in middleware for
HTTP 200 JSON responses. It uses pooled gzip.BestSpeed writers and a 1 KiB
minimum body prefix (configurable from 1–64 KiB). Bodies stream after that decision;
an explicit flush immediately commits the negotiated encoding, even below
that threshold. Set Content-Type
before writing. Non-JSON, HEAD, ranges/partial responses, upgrades, Set-Cookie,
and request/response no-transform bypass encoding. Cache-Control: no-store,
no-cache and private are preserved and do not prevent compression; cache storage
restrictions still apply independently. Existing content encodings are preserved;
client gzip quality/wildcard preferences are respected.

Apply outside redaction and representation caches. Encoding adds Vary:
Accept-Encoding, removes the original Content-Length/body digests, and weakens a
strong ETag; trailers and ResponseController flushing remain available. A normal
Go HTTP client negotiates and decodes gzip automatically. Explicitly setting
Accept-Encoding yourself disables that client's automatic decoding. Compression
is response-only; it does not parse JSON, decompress upstream bodies, or change
any authentication/STS configuration. Options.OnError can observe finalization
errors after commitment. Server integration and rollout remain caller-owned.

### Optional outbound client measurements

[`httpx/clientmetrics`](httpx/clientmetrics/README.md) observes HTTP header/body
latency and consumed representation bytes with bounded labels. It preserves
native gzip/retry/error behavior and marks compressed wire bytes unavailable
when Go has already decoded them. `clientx` adds read/decode phases automatically
for an instrumented client; `NewRouterClientWithMetrics` is the explicit STS
entrypoint. No global registry or default activation is introduced.

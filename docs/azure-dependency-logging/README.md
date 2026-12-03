# Azure Dependency Diagnostics

Guard enriches existing server error logs for failures in
[AKS OBO token acquisition](../../auth/providers/azure/graph/aks_tokenprovider.go),
[direct Entra OBO acquisition](../../auth/providers/azure/graph/obo_tokenprovider.go),
and [Graph group lookup/expansion](../../auth/providers/azure/graph/graph.go).

## Logging-Only Scope

No new outbound headers or authentication request IDs are introduced.
Authentication/authorization decisions, request payloads, returned error text,
HTTP-status wrappers, caching, retries, timeouts, metrics, and deployment defaults
retain their baseline behavior. An internal error annotation carries safe log
metadata; its `Error()` returns the original error text. The existing server
logging boundary emits the annotation instead of printing the raw error.

The provider itself does not emit a failure event. A token refresh error that a
caller tolerates or the SDK discards while a cached token remains valid does not
produce this event. Only an error reaching server request-failure logging does.

## Fields

| Field | Meaning |
| --- | --- |
| `event` | `guard_azure_dependency_failure`; one structured ERROR replaces the existing terminal server error line |
| `requestID` | Supplied by existing authz logging context when available; absent on the current authn path, and not created by this change |
| `stage` / `dependency` | `obo` / `aks_obo` or `entra_obo`; `authz_token` / `aks_token_service` for service-token acquisition without a user assertion; `graph` / `ms_graph` |
| `reason` | `OBO_POLICY_BLOCKED` for structured OBO `53003`; otherwise `OBO_FAILED`, `AUTHZ_TOKEN_FAILED`, or `GRAPH_FAILED` |
| `responseClass` | `client_error` for upstream 4xx, `server_error` for 5xx, `transport_error` for no response, `invalid_response` for decode failure, or `unexpected_status` for another non-200 response |
| `transportCause` | Present only for transport failures: `timeout`, `canceled`, `dns`, `tls`, `refused`, or `other` |
| `upstreamStatus` | Immediate dependency's HTTP status, when available; not the webhook response status |
| `aadCode` / `upstreamCode` | Structured numeric AAD code and validated upstream error identifier, when available |
| `upstreamRequestID` / `upstreamCorrelationID` | Valid response-header IDs, falling back to body IDs when available |
| `aadTraceID` / `aadCorrelationID` | Separate Entra body IDs retained even when response headers contain different IDs |

Fault ownership is not inferred. `AADSTS53003` indicates a Conditional Access
block, not who caused it. An OBO 500 carrying structured `53003` retains both
the server-error response class and policy evidence. Unknown responses retain a
generic failure reason.

## Message Compatibility

The terminal ERROR keeps fixed legacy match phrases from its outer error context,
including `Authorization check failed`, `Failed to refresh token`, lowercase
`failed to refresh token`, `request failed with status code`,
`error listing group memberships`, and checked cancellation/timeout phrases.
Case is preserved so case-sensitive token-refresh queries do not misclassify
authn failures as authz failures. Raw response-body text is excluded before
selecting these phrases; it is not copied into the log message.

Tests exercise the known independent text predicates and retain one structured
ERROR event. This is not a complete inventory or live validation of every saved
query, dashboard, or alert; other consumers still need owner verification. Full
legacy error strings and stack traces are not reproduced in the enriched log.

## Safety And Correlation

Diagnostic metadata parsing is limited to 64 KiB of the body already read by the
baseline error path. This does not change response-body reading or error handling.
Upstream error identifiers, including
unfamiliar codes, must be 1-64 ASCII letters, digits, underscores, or hyphens.
The enriched terminal log excludes descriptions, raw bodies, principal URLs, and
credentials. Upstream IDs must parse as UUIDs; missing or invalid IDs are omitted.

Transport diagnostics use error types rather than serialized cause text, which
can contain request URLs. At verbosity 4, a separate `Azure dependency diagnostic
detail` record gives normalized explanations for known failures, including
connection reset, EOF, certificate validation, assertion time range, and audience
mismatch. These explanations are derived from error types or structured AAD
codes, including before a caller flattens an error, rather than from arbitrary
cause text or `error_description`. Unrecognized sensitive detail remains omitted;
verbosity does not enable raw bodies, descriptions, or stack traces. This verbose
record has no failure-event marker or compatibility-message prefix, so it is not
another normal ERROR event.

These request paths do not set `client-request-id`, so the unused outgoing
`correlationID` metadata field is removed. An existing authz logger may still
include a request or batch correlation ID in its context; that is not an outgoing
header or proof of a cross-service join. Existing response-header and Entra body
IDs remain available when supplied upstream. New header propagation, echo
requests, and request-ID lifecycle changes are outside this scope.

Credential-bearing direct OBO/Graph curl dumps and the authenticator's unverified
claims dump are removed. Helper cleanup and changes to shared error-wrapper
semantics are deliberately excluded.

## Coverage Limits

Returned errors and webhook responses retain their legacy detail, including raw
upstream error text. This is not a response-redaction change or a complete audit
of logs emitted by other callers and providers.
[Client-credential](../../auth/providers/azure/graph/clientcredential_tokenprovider.go),
[managed-identity](../../auth/providers/azure/graph/msi_tokenprovider.go), and
Arc-specific token/group paths retain legacy response-body logging outside this
contract. The client-credential provider also retains a credential-bearing
verbose curl dump. Do not assume all Azure logs or returned errors are safe to
enable or share. The [CheckAccess v2 batch logger](../../authz/providers/azure/rbac/checkaccess_v2.go)
can also log the raw wrapped token error before terminal server logging; this
change does not redact that separate caller or guarantee one ERROR across every
layer. Broader redaction and Arc header-map fixes are separate changes.

## Tests

Tests cover structured policy evidence, unknown/unsafe error codes, bounded
metadata parsing, transport classification, terminal-log redaction and ERROR
severity, legacy text-query predicates, verbosity-gated detail without sensitive
text, no eager acquisition events or new headers, and unchanged returned error
messages, TokenReview outcomes, and SubjectAccessReview responses.

```bash
go test ./auth/providers/azure/... ./server/... -count=1
```

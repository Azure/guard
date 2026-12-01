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
| `requestID` | Included by the existing logging context when available; this change creates no parent ID |
| `stage` / `dependency` | `obo` / `aks_obo` or `entra_obo`; `authz_token` / `aks_token_service` for service-token acquisition without a user assertion; `graph` / `ms_graph` |
| `reason` | `OBO_POLICY_BLOCKED` for structured OBO `53003`; otherwise `OBO_FAILED`, `AUTHZ_TOKEN_FAILED`, or `GRAPH_FAILED` |
| `responseClass` | `client_error` for upstream 4xx, `server_error` for 5xx, `transport_error` for no response, `invalid_response` for decode failure, or `unexpected_status` for another non-200 response |
| `transportCause` | Present only for transport failures: `timeout`, `canceled`, `dns`, `tls`, `refused`, or `other` |
| `upstreamStatus` | Immediate dependency's HTTP status, when available; not the webhook response status |
| `correlationID` | Existing outgoing `client-request-id`, if it contains a valid UUID; no new header or ID is generated |
| `aadCode` / `upstreamCode` | Structured numeric AAD code and validated upstream error identifier, when available |
| `upstreamRequestID` / `upstreamCorrelationID` | Valid response-header IDs, falling back to body IDs when available |
| `aadTraceID` / `aadCorrelationID` | Separate Entra body IDs retained even when response headers contain different IDs |

Fault ownership is not inferred. `AADSTS53003` indicates a Conditional Access
block, not who caused it. An OBO 500 carrying structured `53003` retains both
the server-error response class and policy evidence. Unknown responses retain a
generic failure reason.

## Safety And Correlation

Diagnostic metadata parsing is limited to 64 KiB of the body already read by the
baseline error path. This does not change response-body reading or error handling.
Upstream error identifiers, including
unfamiliar codes, must be 1-64 ASCII letters, digits, underscores, or hyphens.
The enriched terminal log excludes descriptions, raw bodies, principal URLs, and
credentials. Upstream IDs must parse as UUIDs; missing or invalid IDs are omitted.

Transport diagnostics use error types rather than serialized cause text, which
can contain request URLs. Existing response-header and Entra body IDs can be used
for correlation when present. New header propagation, ID echo requests, and
request-ID lifecycle changes are outside this scope.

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
enable or share. Broader redaction and Arc header-map fixes are separate changes.

## Tests

Tests cover structured policy evidence, unknown/unsafe error codes, bounded
metadata parsing, transport classification, terminal-log redaction and ERROR
severity, no eager acquisition events or new headers, and unchanged legacy error
messages, TokenReview outcomes, and SubjectAccessReview responses.

```bash
go test ./auth/providers/azure/... ./server/... -count=1
```

# Azure Dependency Diagnostics

Guard emits structured diagnostics for failures in
[AKS OBO token acquisition](../../auth/providers/azure/graph/aks_tokenprovider.go),
[direct Entra OBO acquisition](../../auth/providers/azure/graph/obo_tokenprovider.go),
and [Graph group lookup/expansion](../../auth/providers/azure/graph/graph.go).
Authentication and authorization decisions, HTTP-status wrappers, caching,
retries, timeouts, and deployment defaults are unchanged.

## Fields

| Field | Meaning |
| --- | --- |
| `event` | `guard_azure_dependency_failure`; emitted once by the dependency boundary at normal verbosity |
| `requestID` | Parent Guard request ID from the logging context; an existing ID is reused when available |
| `stage` / `dependency` | `obo` or `graph`; `aks_obo`, `entra_obo`, or `ms_graph` |
| `reason` | `OBO_POLICY_BLOCKED` for structured OBO `53003` evidence; otherwise `OBO_FAILED` or `GRAPH_FAILED` |
| `responseClass` | `client_error` for upstream 4xx, `server_error` for 5xx, `transport_error` for no response, `invalid_response` for decode failure, or `unexpected_status` for another non-200 response |
| `transportCause` | Present only for transport failures: `timeout`, `canceled`, `dns`, `tls`, `refused`, or `other` |
| `upstreamStatus` | Immediate dependency's HTTP status, when available; not the webhook response status |
| `correlationID` | UUID generated for the outgoing dependency request |
| `aadCode` / `upstreamCode` | Structured numeric AAD code and validated upstream error identifier, when available |
| `upstreamRequestID` / `upstreamCorrelationID` | Valid response-header IDs, falling back to body IDs when available |
| `aadTraceID` / `aadCorrelationID` | Separate Entra body IDs retained even when response headers contain different IDs |

Fault ownership is not inferred. `AADSTS53003` indicates a Conditional Access
block, not who caused it. An OBO 500 carrying structured `53003` retains both
the server-error response class and policy evidence. Unknown responses retain a
generic failure reason.

## Safety And Correlation

Error-body parsing is limited to 64 KiB. Upstream error identifiers, including
unfamiliar codes, must be 1-64 ASCII letters, digits, underscores, or hyphens.
Descriptions and raw bodies are not logged, even at higher verbosity. Upstream
IDs must parse as UUIDs; invalid or missing identifiers are omitted.

Transport diagnostics use error types rather than serialized cause text, which
can contain request URLs. The original cause remains available through error
unwrapping. Response writers do not repeat an already-reported dependency error;
other provider failures retain their existing logging.

The parent request ID and per-call correlation ID are logged together. Outgoing
calls send `client-request-id` and `x-ms-correlation-request-id`. Whether an
upstream accepts or echoes those headers must be verified independently; webhook,
audit, and dependency IDs are not assumed identical. Improved logs also do not
guarantee that a webhook error appears in the client's response.

## Coverage Limits

This is not a complete redaction audit of Azure providers.
[Client-credential](../../auth/providers/azure/graph/clientcredential_tokenprovider.go),
[managed-identity](../../auth/providers/azure/graph/msi_tokenprovider.go), and
Arc-specific token/group paths retain legacy response-body logging outside this
contract. The client-credential provider also retains a credential-bearing
verbose curl dump. Those gaps need a separate redaction change; do not assume
all Azure logging is safe to enable or share.

## Tests

Tests cover structured policy evidence, unknown/unsafe error codes, bounded
parsing, transport classification and redaction, request-ID reuse, correlation,
wrapped-error deduplication, and unchanged negative TokenReview outcomes.

```bash
go test ./auth/providers/azure/... ./server/... -count=1
```
/*
Copyright The Guard Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package graph

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"

	"github.com/google/uuid"
	"k8s.io/klog/v2"
)

const (
	diagnosticBodyLimit   = 64 * 1024
	diagnosticCodeLimit   = 64
	transportCauseTimeout = "timeout"
)

type dependencyError struct {
	ctx                   context.Context
	stage                 string
	dependency            string
	reason                string
	responseClass         string
	transportCause        string
	transportDetail       string
	upstreamStatus        int
	aadCode               string
	upstreamCode          string
	upstreamRequestID     string
	upstreamCorrelationID string
	aadTraceID            string
	aadCorrelationID      string
	cause                 error
}

func (failure *dependencyError) fields() []interface{} {
	fields := []interface{}{
		"stage", failure.stage,
		"dependency", failure.dependency,
		"reason", failure.reason,
		"responseClass", failure.responseClass,
	}
	if failure.upstreamStatus != 0 {
		fields = append(fields, "upstreamStatus", failure.upstreamStatus)
	}
	for _, field := range []struct{ name, value string }{
		{"transportCause", failure.transportCause},
		{"aadCode", failure.aadCode},
		{"upstreamCode", failure.upstreamCode},
		{"upstreamRequestID", failure.upstreamRequestID},
		{"upstreamCorrelationID", failure.upstreamCorrelationID},
		{"aadTraceID", failure.aadTraceID},
		{"aadCorrelationID", failure.aadCorrelationID},
	} {
		if field.value != "" {
			fields = append(fields, field.name, field.value)
		}
	}
	return fields
}

func (failure *dependencyError) Error() string {
	return failure.cause.Error()
}

func (failure *dependencyError) Unwrap() error { return failure.cause }

func (failure *dependencyError) Cause() error { return failure.cause }

func (failure *dependencyError) LogDiagnostic(outer ...error) {
	messageSource := failure.cause
	if len(outer) > 0 && outer[0] != nil {
		messageSource = outer[0]
	}
	fields := append([]interface{}{"event", "guard_azure_dependency_failure"}, failure.fields()...)
	log := klog.FromContext(failure.ctx)
	log.Error(nil, compatibleDiagnosticMessage(messageSource), fields...)
	log.V(4).Info("Azure dependency diagnostic detail", "stage", failure.stage, "dependency", failure.dependency, "detail", failure.safeDetail())
}

func (failure *dependencyError) safeDetail() string {
	if failure.transportDetail != "" {
		return failure.transportDetail
	}
	switch failure.aadCode {
	case "AADSTS53003":
		return "token issuance blocked by Conditional Access"
	case "AADSTS500131":
		return "assertion audience mismatch"
	case "AADSTS500133", "AADSTS700024":
		return "assertion outside its valid time range"
	case "AADSTS7000113":
		return "application not authorized for application on-behalf-of calls"
	case "AADSTS7000215":
		return "invalid client secret"
	case "AADSTS7000222":
		return "client secret expired"
	}
	if failure.responseClass == "invalid_response" {
		return "dependency response decoding failed"
	}
	if failure.upstreamCode != "" {
		return "upstream error code: " + failure.upstreamCode
	}
	return "upstream detail omitted; no recognized safe diagnostic"
}

func safeTransportDetail(cause error) string {
	switch {
	case errors.Is(cause, syscall.ECONNRESET):
		return "connection reset by peer"
	case errors.Is(cause, io.ErrUnexpectedEOF):
		return "unexpected EOF"
	case errors.Is(cause, io.EOF):
		return "EOF"
	}
	var authorityError x509.UnknownAuthorityError
	if errors.As(cause, &authorityError) {
		return "x509: certificate signed by unknown authority"
	}
	var hostnameError x509.HostnameError
	if errors.As(cause, &hostnameError) {
		return "x509: certificate hostname mismatch"
	}
	var invalidCertificate x509.CertificateInvalidError
	if errors.As(cause, &invalidCertificate) {
		return "x509: certificate invalid"
	}
	switch classifyTransportCause(cause) {
	case transportCauseTimeout:
		return "network request timed out"
	case "canceled":
		return "context canceled"
	case "dns":
		return "DNS resolution failed"
	case "tls":
		return "TLS certificate verification failed"
	case "refused":
		return "connection refused"
	}
	return "unclassified transport error; sensitive cause text omitted"
}

func compatibleDiagnosticMessage(err error) string {
	message := err.Error()
	for _, delimiter := range []string{"response:", "body:"} {
		message, _, _ = strings.Cut(message, delimiter)
	}
	var prefixes []string
	for _, prefix := range []string{
		"Authorization check failed",
		"Failed to refresh token",
		"failed to refresh token",
		"Checkaccess batch failed",
		"CheckAccess v2 batch failed",
		"Checkaccess requests timed out",
		"CheckAccess request execution failed",
		"CheckAccess request failed",
		"error in preparing check access request",
		"request failed with status code",
		"error listing group memberships",
		"failed to get groups",
		"context canceled",
		"context deadline exceeded",
	} {
		if strings.Contains(message, prefix) {
			prefixes = append(prefixes, prefix)
		}
	}
	if len(prefixes) == 0 {
		return "Azure dependency request failed"
	}
	return strings.Join(prefixes, ": ")
}

func copyDependencyDiagnostic(source, cause error) error {
	var failure *dependencyError
	if errors.As(source, &failure) {
		copied := *failure
		copied.cause = cause
		return &copied
	}
	return cause
}

func dependencyFailure(ctx context.Context, stage, dependency string, _ *http.Request, response *http.Response, cause error, body ...[]byte) error {
	failure := &dependencyError{
		ctx:           ctx,
		stage:         stage,
		dependency:    dependency,
		reason:        "OBO_FAILED",
		responseClass: "transport_error",
		cause:         cause,
	}
	if stage == "graph" {
		failure.reason = "GRAPH_FAILED"
	}
	if stage == "authz_token" {
		failure.reason = "AUTHZ_TOKEN_FAILED"
	}
	if response == nil {
		failure.transportCause = classifyTransportCause(cause)
		failure.transportDetail = safeTransportDetail(cause)
	}
	if response != nil {
		failure.upstreamStatus = response.StatusCode
		failure.responseClass = "unexpected_status"
		switch {
		case response.StatusCode == http.StatusOK:
			failure.responseClass = "invalid_response"
		case response.StatusCode >= 500:
			failure.responseClass = "server_error"
		case response.StatusCode >= 400:
			failure.responseClass = "client_error"
		}
		failure.upstreamRequestID = diagnosticID(response.Header.Get("request-id"))
		if failure.upstreamRequestID == "" {
			failure.upstreamRequestID = diagnosticID(response.Header.Get("x-ms-request-id"))
		}
		failure.upstreamCorrelationID = diagnosticID(response.Header.Get("x-ms-correlation-request-id"))
		if len(body) > 0 {
			failure.readMetadata(bytes.NewReader(body[0]))
		}
	}
	return failure
}

func classifyTransportCause(cause error) string {
	if errors.Is(cause, context.DeadlineExceeded) {
		return transportCauseTimeout
	}
	if errors.Is(cause, context.Canceled) {
		return "canceled"
	}
	var networkError net.Error
	if errors.As(cause, &networkError) && networkError.Timeout() {
		return transportCauseTimeout
	}
	var dnsError *net.DNSError
	if errors.As(cause, &dnsError) {
		return "dns"
	}
	var certificateError *tls.CertificateVerificationError
	if errors.As(cause, &certificateError) {
		return "tls"
	}
	if errors.Is(cause, syscall.ECONNREFUSED) {
		return "refused"
	}
	return "other"
}

func diagnosticID(value string) string {
	identifier, err := uuid.Parse(value)
	if err != nil {
		return ""
	}
	return identifier.String()
}

func diagnosticCode(value string) string {
	if len(value) == 0 || len(value) > diagnosticCodeLimit {
		return ""
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '_' || character == '-' {
			continue
		}
		return ""
	}
	return value
}

func (failure *dependencyError) readMetadata(body io.Reader) {
	data, err := io.ReadAll(io.LimitReader(body, diagnosticBodyLimit+1))
	if err != nil || len(data) > diagnosticBodyLimit {
		return
	}
	var envelope struct {
		Error         stdjson.RawMessage `json:"error"`
		ErrorCodes    []int              `json:"error_codes"`
		TraceID       string             `json:"trace_id"`
		CorrelationID string             `json:"correlation_id"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return
	}
	failure.aadTraceID = diagnosticID(envelope.TraceID)
	failure.aadCorrelationID = diagnosticID(envelope.CorrelationID)
	if failure.upstreamRequestID == "" {
		failure.upstreamRequestID = failure.aadTraceID
	}
	if failure.upstreamCorrelationID == "" {
		failure.upstreamCorrelationID = failure.aadCorrelationID
	}
	var code string
	if err := json.Unmarshal(envelope.Error, &code); err != nil {
		var nested struct {
			Code       string `json:"code"`
			ErrorCodes []int  `json:"error_codes"`
			InnerError struct {
				RequestID string `json:"request-id"`
			} `json:"innerError"`
		}
		if err := json.Unmarshal(envelope.Error, &nested); err == nil {
			code = nested.Code
			envelope.ErrorCodes = append(envelope.ErrorCodes, nested.ErrorCodes...)
			if failure.upstreamRequestID == "" {
				failure.upstreamRequestID = diagnosticID(nested.InnerError.RequestID)
			}
		}
	}
	failure.upstreamCode = diagnosticCode(code)
	if strings.HasPrefix(failure.upstreamCode, "AADSTS") {
		if numeric, err := strconv.Atoi(strings.TrimPrefix(code, "AADSTS")); err == nil && fmt.Sprintf("AADSTS%d", numeric) == code {
			envelope.ErrorCodes = append(envelope.ErrorCodes, numeric)
		}
	}
	for _, numeric := range envelope.ErrorCodes {
		if numeric <= 0 || numeric > 999999999 {
			continue
		}
		if failure.aadCode == "" || numeric == 53003 {
			failure.aadCode = fmt.Sprintf("AADSTS%d", numeric)
		}
		if numeric == 53003 && failure.stage == "obo" {
			failure.reason = "OBO_POLICY_BLOCKED"
		}
	}
}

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
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"k8s.io/klog/v2"
)

func TestAKSTokenProvider(t *testing.T) {
	const (
		inputAccessToken    = "inputAccessToken"
		oboAccessToken      = "oboAccessToken"
		tenantID            = "tenantID"
		oboResponse         = `{"token_type":"Bearer","expires_on":1732881796,"access_token":"%s"}`
		expectedContentType = "application/json"
		expectedTokneType   = "Bearer"
	)

	t.Run("Upon Success Response", func(t *testing.T) {
		s := startTestServer(t, func(rw http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodPost {
				t.Errorf("expected http method %s, actual %s", http.MethodPost, req.Method)
			}
			if req.Header.Get("Content-Type") != expectedContentType {
				t.Errorf("expected content type: %s, actual: %s", expectedContentType, req.Header.Get("Content-Type"))
			}
			tokenRequest := struct {
				TenantID    string `json:"tenantID,omitempty"`
				AccessToken string `json:"accessToken,omitempty"`
			}{}

			if err := json.NewDecoder(req.Body).Decode(&tokenRequest); err != nil {
				t.Errorf("unable to decode request: %s", err)
			}
			if tokenRequest.TenantID != tenantID {
				t.Errorf("expected tenant ID: %s, actual: %s", tenantID, tokenRequest.TenantID)
			}
			if tokenRequest.AccessToken != inputAccessToken {
				t.Errorf("expected access token: %s, actual: %s", inputAccessToken, tokenRequest.AccessToken)
			}
			_, _ = rw.Write([]byte(fmt.Sprintf(oboResponse, oboAccessToken)))
		})

		defer stopTestServer(t, s)

		ctx := context.Background()
		r := NewAKSTokenProvider(s.URL, tenantID)
		resp, err := r.Acquire(ctx, inputAccessToken)
		if err != nil {
			t.Fatalf("refresh should not return error: %s", err)
		}

		if resp.Token != oboAccessToken {
			t.Errorf("returned obo token '%s' doesn't match expected '%s'", resp.Token, oboAccessToken)
		}
		if resp.TokenType != expectedTokneType {
			t.Errorf("expected token type: Bearer, actual: %s", resp.TokenType)
		}
	})

	t.Run("Upon Error Response", func(t *testing.T) {
		s := startTestServer(t, func(rw http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodPost {
				t.Errorf("expected http method %s, actual %s", http.MethodPost, req.Method)
			}
			if req.Header.Get("Content-Type") != expectedContentType {
				t.Errorf("expected content type: %s, actual: %s", expectedContentType, req.Header.Get("Content-Type"))
			}

			tokenRequest := struct {
				TenantID    string `json:"tenantID,omitempty"`
				AccessToken string `json:"accessToken,omitempty"`
			}{}

			if err := json.NewDecoder(req.Body).Decode(&tokenRequest); err != nil {
				t.Errorf("unable to decode request: %s", err)
			}
			if tokenRequest.TenantID != tenantID {
				t.Errorf("expected tenant ID: %s, actual: %s", tenantID, tokenRequest.TenantID)
			}
			if tokenRequest.AccessToken != inputAccessToken {
				t.Errorf("expected access token: %s, actual: %s", inputAccessToken, tokenRequest.AccessToken)
			}
			rw.WriteHeader(http.StatusBadRequest)
			_, _ = rw.Write([]byte(`{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation.","innerError":{"request-id":"6e73da71-96a3-4415-8c6a-a940cb1ba052","date":"2019-12-17T21:57:17"}}}`))
		})

		defer stopTestServer(t, s)

		ctx := context.Background()
		r := NewAKSTokenProvider(s.URL, tenantID)
		resp, err := r.Acquire(ctx, inputAccessToken)
		if err == nil {
			t.Error("refresh should return error")
		}

		if resp.Token != "" {
			t.Errorf("returned obo token '%s' should be empty", resp.Token)
		}
		if resp.TokenType != "" {
			t.Errorf("expected token type: %s should be empty", resp.TokenType)
		}
	})
}

func TestAKSTokenProviderDiagnostics(t *testing.T) {
	const sensitive = "sensitive-upstream-description-and-token"
	testCases := []struct {
		name     string
		status   int
		body     string
		headers  http.Header
		authz    bool
		expected []string
		absent   []string
	}{
		{
			name:   "policy block is not customer fault",
			status: http.StatusBadRequest,
			body:   `{"error":"invalid_grant","error_codes":[53003],"error_description":"` + sensitive + `","trace_id":"6e73da71-96a3-4415-8c6a-a940cb1ba052","correlation_id":"6e73da71-96a3-4415-8c6a-a940cb1ba053"}`,
			expected: []string{
				"stage=obo", "dependency=aks_obo", "reason=OBO_POLICY_BLOCKED",
				"responseClass=client_error", "upstreamStatus=400", "aadCode=AADSTS53003",
				"upstreamRequestID=6e73da71-96a3-4415-8c6a-a940cb1ba052",
				"upstreamCorrelationID=6e73da71-96a3-4415-8c6a-a940cb1ba053",
			},
		},
		{
			name:   "preserve OBO headers separately from Entra identifiers",
			status: http.StatusBadRequest,
			body:   `{"error_codes":[53003],"trace_id":"6e73da71-96a3-4415-8c6a-a940cb1ba052","correlation_id":"6e73da71-96a3-4415-8c6a-a940cb1ba053"}`,
			headers: http.Header{
				"Request-Id":                  {"6e73da71-96a3-4415-8c6a-a940cb1ba054"},
				"X-Ms-Correlation-Request-Id": {"6e73da71-96a3-4415-8c6a-a940cb1ba055"},
			},
			expected: []string{
				"upstreamRequestID=6e73da71-96a3-4415-8c6a-a940cb1ba054",
				"upstreamCorrelationID=6e73da71-96a3-4415-8c6a-a940cb1ba055",
				"aadTraceID=6e73da71-96a3-4415-8c6a-a940cb1ba052",
				"aadCorrelationID=6e73da71-96a3-4415-8c6a-a940cb1ba053",
			},
		},
		{
			name:   "server response retains policy evidence without assigning ownership",
			status: http.StatusInternalServerError,
			body:   `{"error":"server_error","error_codes":[53003]}`,
			expected: []string{
				"reason=OBO_POLICY_BLOCKED", "responseClass=server_error",
				"upstreamStatus=500", "aadCode=AADSTS53003",
			},
		},
		{
			name:     "authz service token is not labeled OBO",
			status:   http.StatusServiceUnavailable,
			body:     `{"error":"server_error"}`,
			authz:    true,
			expected: []string{"stage=authz_token", "dependency=aks_token_service", "reason=AUTHZ_TOKEN_FAILED", "upstreamStatus=503"},
			absent:   []string{"reason=OBO_FAILED"},
		},
		{
			name:     "server failure without aad code",
			status:   http.StatusServiceUnavailable,
			body:     `{"error":"server_error","error_description":"` + sensitive + `"}`,
			expected: []string{"reason=OBO_FAILED", "responseClass=server_error", "upstreamStatus=503"},
			absent:   []string{"aadCode="},
		},
		{
			name:     "do not classify code from free text",
			status:   http.StatusBadRequest,
			body:     `{"error_description":"AADSTS53003 ` + sensitive + `"}`,
			expected: []string{"reason=OBO_FAILED", "responseClass=client_error"},
			absent:   []string{"OBO_POLICY_BLOCKED", "aadCode="},
		},
		{
			name:     "malformed body",
			status:   http.StatusBadGateway,
			body:     sensitive + `<html>bad gateway</html>`,
			expected: []string{"reason=OBO_FAILED", "upstreamStatus=502"},
		},
		{
			name:     "oversized body",
			status:   http.StatusBadRequest,
			body:     `{"padding":"` + strings.Repeat("x", 65536) + `","error_codes":[53003]}`,
			expected: []string{"reason=OBO_FAILED", "responseClass=client_error"},
			absent:   []string{"OBO_POLICY_BLOCKED", "aadCode="},
		},
		{
			name:     "malformed successful response",
			status:   http.StatusOK,
			body:     sensitive,
			expected: []string{"reason=OBO_FAILED", "responseClass=invalid_response", "upstreamStatus=200"},
		},
		{
			name:     "unexpected successful status",
			status:   http.StatusCreated,
			body:     `{}`,
			expected: []string{"reason=OBO_FAILED", "responseClass=unexpected_status", "upstreamStatus=201"},
		},
		{
			name:     "unexpected no content status",
			status:   http.StatusNoContent,
			expected: []string{"reason=OBO_FAILED", "responseClass=unexpected_status", "upstreamStatus=204"},
		},
		{
			name:     "unfollowed redirect",
			status:   http.StatusFound,
			expected: []string{"reason=OBO_FAILED", "responseClass=unexpected_status", "upstreamStatus=302"},
		},
		{
			name:     "unsafe upstream identifiers",
			status:   http.StatusBadRequest,
			body:     `{"trace_id":"` + sensitive + `","correlation_id":"` + sensitive + `"}`,
			expected: []string{"reason=OBO_FAILED"},
			absent:   []string{"upstreamRequestID=", "upstreamCorrelationID="},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			requestHeaders := make(chan http.Header, 1)
			server := startTestServer(t, func(writer http.ResponseWriter, request *http.Request) {
				requestHeaders <- request.Header.Clone()
				for name, values := range testCase.headers {
					writer.Header()[name] = values
				}
				writer.WriteHeader(testCase.status)
				_, _ = writer.Write([]byte(testCase.body))
			})
			defer stopTestServer(t, server)
			provider := NewAKSTokenProvider(server.URL, "tenant")
			logs := captureDiagnosticLogs(t)
			token := sensitive
			if testCase.authz {
				token = ""
			}
			_, err := provider.Acquire(context.Background(), token)
			if err == nil {
				t.Fatal("expected acquisition failure")
			}
			headers := <-requestHeaders
			for _, name := range []string{"client-request-id", "x-ms-correlation-request-id", "return-client-request-id"} {
				if headers.Get(name) != "" {
					t.Errorf("logging must not add outgoing header %s", name)
				}
			}
			if testCase.status != http.StatusOK {
				expected := fmt.Sprintf("request failed with status code: %d and response: %s", testCase.status, testCase.body)
				if err.Error() != expected {
					t.Errorf("returned error differs from baseline: %.1000s", err)
				}
			} else if !strings.HasPrefix(err.Error(), "failed to decode response: ") {
				t.Errorf("decode error differs from baseline: %v", err)
			}
			klog.Flush()
			if logs.Len() != 0 {
				t.Fatal("acquisition must not log an error the caller may tolerate")
			}
			var failure *dependencyError
			if !errors.As(err, &failure) {
				t.Fatal("missing logging annotation")
			}
			message := diagnosticText(t, err)
			failure.LogDiagnostic()
			klog.Flush()
			if strings.Count(logs.String(), "guard_azure_dependency_failure") != 1 || !strings.HasPrefix(logs.String(), "E") {
				t.Errorf("expected one ERROR diagnostic: %s", logs.String())
			}
			for _, expected := range testCase.expected {
				if !strings.Contains(message, expected) {
					t.Errorf("expected %q in diagnostic: %.1000s", expected, message)
				}
			}
			for _, absent := range append(testCase.absent, sensitive, "faultDomain", "transportCause=") {
				if strings.Contains(message, absent) || strings.Contains(logs.String(), absent) {
					t.Errorf("unexpected %q in diagnostic: %.1000s", absent, message)
				}
			}
		})
	}
}

func TestAKSTokenProviderTransportDiagnostics(t *testing.T) {
	const sensitive = "sensitive-request-path-and-token"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	provider := NewAKSTokenProvider("https://example.invalid/"+sensitive, "tenant")
	_, err := provider.Acquire(ctx, sensitive)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected original cancellation to remain discoverable: %v", err)
	}
	message := diagnosticText(t, err)
	if !strings.Contains(message, "responseClass=transport_error") || !strings.Contains(message, "transportCause=canceled") || strings.Contains(message, sensitive) {
		t.Errorf("expected safe transport diagnostic: %s", message)
	}
	if !strings.HasPrefix(err.Error(), "failed to send request: ") {
		t.Errorf("transport error differs from baseline: %v", err)
	}
}

func TestDependencyTransportCauses(t *testing.T) {
	const sensitive = "sensitive-transport-error-and-request-url"
	testCases := []struct {
		name     string
		cause    error
		expected string
	}{
		{"deadline", context.DeadlineExceeded, "timeout"},
		{"cancellation", context.Canceled, "canceled"},
		{"DNS", &net.DNSError{Err: sensitive, Name: sensitive}, "dns"},
		{"network timeout", &net.OpError{Op: "dial", Err: &net.DNSError{Err: sensitive, IsTimeout: true}}, "timeout"},
		{"certificate", &tls.CertificateVerificationError{Err: errors.New(sensitive)}, "tls"},
		{"refused", syscall.ECONNREFUSED, "refused"},
		{"unknown", errors.New(sensitive), "other"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodPost, "https://example.invalid/"+sensitive, nil)
			if err != nil {
				t.Fatal(err)
			}
			cause := &url.Error{Op: "Post", URL: request.URL.String(), Err: testCase.cause}
			logs := captureDiagnosticLogs(t)
			failure := dependencyFailure(context.Background(), "obo", "aks_obo", request, nil, cause)
			if !errors.Is(failure, testCase.cause) || failure.Error() != cause.Error() || !strings.Contains(diagnosticText(t, failure), "transportCause="+testCase.expected) {
				t.Errorf("expected preserved %s cause and safe classification: %v", testCase.expected, failure)
			}
			failure.(*dependencyError).LogDiagnostic()
			klog.Flush()
			if !strings.Contains(logs.String(), testCase.expected) {
				t.Errorf("missing transport classification in log: %s", logs.String())
			}
			if strings.Contains(logs.String(), sensitive) {
				t.Error("transport diagnostic exposed a request URL or cause text")
			}
		})
	}
}

func TestVerboseDependencyDiagnosticDetail(t *testing.T) {
	const sensitive = "sensitive-host-principal-and-token"
	for _, testCase := range []struct {
		name    string
		cause   error
		aadCode string
		detail  string
	}{
		{"reset", syscall.ECONNRESET, "", "connection reset by peer"},
		{"EOF", io.EOF, "", "EOF"},
		{"truncated", io.ErrUnexpectedEOF, "", "unexpected EOF"},
		{"untrusted certificate", x509.UnknownAuthorityError{}, "", "x509: certificate signed by unknown authority"},
		{"hostname", x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{sensitive}}, Host: sensitive}, "", "x509: certificate hostname mismatch"},
		{"unknown", errors.New(sensitive), "", "unclassified transport error; sensitive cause text omitted"},
		{"expired assertion", errors.New(sensitive), "AADSTS500133", "assertion outside its valid time range"},
		{"audience", errors.New(sensitive), "AADSTS500131", "assertion audience mismatch"},
	} {
		for _, verbosity := range []int{0, 4} {
			t.Run(fmt.Sprintf("%s/V%d", testCase.name, verbosity), func(t *testing.T) {
				state := klog.CaptureState()
				defer state.Restore()
				flags := flag.NewFlagSet("diagnostic-test", flag.ContinueOnError)
				klog.InitFlags(flags)
				if err := flags.Set("v", fmt.Sprint(verbosity)); err != nil {
					t.Fatal(err)
				}
				var errorLogs, infoLogs bytes.Buffer
				klog.SetOutput(io.Discard)
				klog.SetOutputBySeverity("ERROR", &errorLogs)
				klog.SetOutputBySeverity("INFO", &infoLogs)
				klog.LogToStderr(false)
				request, err := http.NewRequest(http.MethodPost, "https://example.invalid/"+sensitive, nil)
				if err != nil {
					t.Fatal(err)
				}
				cause := &url.Error{Op: "Post", URL: request.URL.String(), Err: testCase.cause}
				failure := dependencyFailure(context.Background(), "obo", "aks_obo", request, nil, cause).(*dependencyError)
				if testCase.aadCode != "" {
					failure.transportDetail = ""
					failure.aadCode = testCase.aadCode
					failure.responseClass = "client_error"
				}
				flattened := fmt.Errorf("failed to refresh token: %s", failure)
				copied := copyDependencyDiagnostic(failure, flattened).(*dependencyError)
				copied.LogDiagnostic()
				klog.Flush()
				if copied.Error() != flattened.Error() || strings.Count(errorLogs.String(), "guard_azure_dependency_failure") != 1 {
					t.Error("verbose logging changed the error contract or ERROR event count")
				}
				hasDetail := strings.Contains(infoLogs.String(), "Azure dependency diagnostic detail")
				if hasDetail != (verbosity >= 4) || (hasDetail && !strings.Contains(infoLogs.String(), testCase.detail)) {
					t.Errorf("incorrect verbose diagnostic: %s", infoLogs.String())
				}
				if strings.Contains(errorLogs.String(), sensitive) || strings.Contains(infoLogs.String(), sensitive) {
					t.Error("diagnostic exposed a URL, hostname, principal, or arbitrary cause text")
				}
			})
		}
	}
}

func TestAKSTokenProviderErrorCodes(t *testing.T) {
	testCases := []struct {
		name string
		code string
	}{
		{"unfamiliar identifier", "Unlisted_Code-42"},
		{"whitespace", "invalid code"},
		{"log injection", "invalid\ncode"},
		{"URL", "https://example.invalid/error"},
		{"principal", "user@example.invalid"},
		{"oversized", strings.Repeat("x", diagnosticCodeLimit+1)},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]string{"error": testCase.code, "error_description": "sensitive-body"})
			if err != nil {
				t.Fatal(err)
			}
			server := startTestServer(t, func(writer http.ResponseWriter, request *http.Request) {
				writer.WriteHeader(http.StatusBadRequest)
				_, _ = writer.Write(body)
			})
			defer stopTestServer(t, server)
			_, failure := NewAKSTokenProvider(server.URL, "tenant").Acquire(context.Background(), "token")
			if failure == nil {
				t.Fatal("expected acquisition failure")
			}
			message := diagnosticText(t, failure)
			if testCase.name == "unfamiliar identifier" {
				if !strings.Contains(message, "upstreamCode="+testCase.code) {
					t.Errorf("unknown valid code was dropped: %v", failure)
				}
			} else if strings.Contains(message, "upstreamCode=") {
				t.Errorf("unsafe code was retained: %v", failure)
			}
			if strings.Contains(message, "sensitive-body") {
				t.Error("diagnostic exposed the upstream description")
			}
		})
	}
}

func captureDiagnosticLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	state := klog.CaptureState()
	t.Cleanup(state.Restore)
	var logs bytes.Buffer
	klog.SetOutput(io.Discard)
	klog.SetOutputBySeverity("ERROR", &logs)
	klog.LogToStderr(false)
	return &logs
}

func diagnosticText(t *testing.T, err error) string {
	t.Helper()
	var failure *dependencyError
	if !errors.As(err, &failure) {
		t.Fatalf("expected dependency diagnostic, got %T", err)
	}
	fields := failure.fields()
	var text strings.Builder
	for index := 0; index < len(fields); index += 2 {
		_, _ = fmt.Fprintf(&text, "%s=%v ", fields[index], fields[index+1])
	}
	return text.String()
}

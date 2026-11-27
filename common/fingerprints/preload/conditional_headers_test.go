// Copyright (c) 2024-2026 Tencent Zhuque Lab. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package preload

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Tencent/AI-Infra-Guard/common/fingerprints/parser"
	"github.com/stretchr/testify/require"
)

func TestEvalFpVersionNetworkAIContentType(t *testing.T) {
	var method, contentType, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		contentType = r.Header.Get("Content-Type")
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		body = string(raw)
		if contentType != "application/json" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		_, _ = w.Write([]byte(`{"result":{"serverInfo":{"name":"network-ai","version":"5.14.0"}}}`))
	}))
	defer server.Close()
	data := `info:
  name: Network-AI
  author: test
  severity: info
  metadata:
    product: network-ai
    vendor: jovancoding
    version_requires_custom_header: 'Content-Type: application/json'
version:
  - method: POST
    path: /mcp
    data: '{"jsonrpc":"2.0","method":"initialize"}'
    extractor:
      part: body
      group: '1'
      regex: '"version"\s*:\s*"([0-9][0-9.a-zA-Z\-]+)"'
`
	fp, err := parser.InitFingerPrintFromData([]byte(data))
	require.NoError(t, err)
	version, err := EvalFpVersion(server.URL, newHTTPXForTest(t), *fp)
	require.NoError(t, err)
	require.Equal(t, "POST", method)
	require.Equal(t, "application/json", contentType)
	require.Contains(t, body, `"method":"initialize"`)
	require.Equal(t, "5.14.0", version)
}

func TestEvalFpVersionCustomHeaderOverridesRuleDefault(t *testing.T) {
	var received string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Get("Content-Type")
		_, _ = w.Write([]byte(`{"version":"5.14.0"}`))
	}))
	defer server.Close()
	data := `info:
  name: Network-AI
  author: test
  severity: info
  metadata:
    version_requires_custom_header: 'Content-Type: application/json'
version:
  - method: POST
    path: /mcp
    data: '{}'
    extractor:
      part: body
      group: '1'
      regex: '"version":"([^"]+)"'
`
	fp, err := parser.InitFingerPrintFromData([]byte(data))
	require.NoError(t, err)
	hp := newHTTPXForTest(t)
	hp.CustomHeaders["content-type"] = "application/custom"
	version, err := EvalFpVersion(server.URL, hp, *fp)
	require.NoError(t, err)
	require.Equal(t, "application/custom", received)
	require.Equal(t, "5.14.0", version)
}

func TestEvalFpVersionMetadataHeaderAppliesOnlyToVersionRequest(t *testing.T) {
	var received string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Get("X-Version-Probe")
		_, _ = w.Write([]byte(`{"version":"1.2.3"}`))
	}))
	defer server.Close()
	fp := parser.FingerPrint{
		Info:    parser.FingerPrintInfo{Metadata: map[string]string{"version_requires_custom_header": "X-Version-Probe: enabled"}},
		Version: []parser.HttpRule{{Method: "GET", Path: "/", Extractor: parser.Extractor{Part: "body", Group: "1", Regex: `"version":"([^"]+)"`}}},
	}
	hp := newHTTPXForTest(t)
	version, err := EvalFpVersion(server.URL, hp, fp)
	require.NoError(t, err)
	require.Equal(t, "enabled", received)
	require.Equal(t, "1.2.3", version)
	require.NotContains(t, hp.CustomHeaders, "X-Version-Probe")
}

func TestVersionRequestHeadersRejectsInvalidValues(t *testing.T) {
	hp := newHTTPXForTest(t)
	for _, declaration := range []string{"X-Probe: value\r\nX-Injected: yes", "bad name: value", ": value", "missing separator"} {
		require.Nil(t, versionRequestHeaders(map[string]string{"version_requires_custom_header": declaration}, hp), declaration)
	}
	require.Nil(t, versionRequestHeaders(nil, hp))
}

func TestEvalFpVersionDeclaredJSONPathAvoidsUnrelatedVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"version":"99.0.0"},"data":{"version":"2.2.28","name":"main"}}`))
	}))
	defer server.Close()
	fp := parser.FingerPrint{
		Info:    parser.FingerPrintInfo{Metadata: map[string]string{"version_json_path": "data.version"}},
		Version: []parser.HttpRule{{Method: "GET", Path: "/", Extractor: parser.Extractor{Part: "body", Group: "1", Regex: `"version"\s*:\s*"([^"\s]+)"`}}},
	}
	version, err := EvalFpVersion(server.URL, newHTTPXForTest(t), fp)
	require.NoError(t, err)
	require.Equal(t, "2.2.28", version)
}

func TestEvalFpVersionDeclaredJSONPathDoesNotFallbackToUnrelatedVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"version":"99.0.0"},"data":{"name":"main"}}`))
	}))
	defer server.Close()
	fp := parser.FingerPrint{
		Info:    parser.FingerPrintInfo{Metadata: map[string]string{"version_json_path": "data.version"}},
		Version: []parser.HttpRule{{Method: "GET", Path: "/", Extractor: parser.Extractor{Part: "body", Group: "1", Regex: `"version"\s*:\s*"([^"\s]+)"`}}},
	}
	version, err := EvalFpVersion(server.URL, newHTTPXForTest(t), fp)
	require.NoError(t, err)
	require.Empty(t, version)
}

// Copyright (c) 2024-2026 Tencent Zhuque Lab. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Requirement: Any integration or derivative work must explicitly attribute
// Tencent Zhuque Lab (https://github.com/Tencent/AI-Infra-Guard) in its
// documentation or user interface, as detailed in the NOTICE file.

package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// 演示执行器已移除，仅以测试内 TaskInterface 替身验证注册、分发与结果回调。
type demoTaskFixture struct{}

func (demoTaskFixture) GetName() string { return TaskTypeTestDemo }
func (demoTaskFixture) Execute(ctx context.Context, request TaskRequest, callbacks TaskCallbacks) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	callbacks.ResultCallback(map[string]interface{}{"content": request.Content})
	return nil
}

var _ TaskInterface = demoTaskFixture{}

func TestTestDemoAgentExecution(t *testing.T) {
	a := NewAgent(AgentConfig{})
	defer a.Stop()
	a.RegisterTaskFunc(demoTaskFixture{})
	require.Contains(t, a.info.Capabilities, TaskTypeTestDemo)
	request := TaskRequest{SessionId: "demo-session", TaskType: TaskTypeTestDemo, Params: json.RawMessage(`{}`), Content: "测试演示内容"}
	message := marshalParams(t, ResponseData{Type: ServerMsgTypeTaskAssign, Content: marshalParams(t, request)})
	require.NoError(t, a.processMessage(message))
	select {
	case message := <-a.sendChan:
		envelope := message.(RequestData)
		require.Equal(t, AgentMsgTypeResultUpdate, envelope.Type)
		result := envelope.Content.(ResultUpdate)
		require.Equal(t, request.SessionId, result.SessionId)
		require.Equal(t, request.Content, result.Event.Result["content"])
	case <-offlineContext(t).Done():
		t.Fatal("demo dispatch did not produce a result")
	}
}

func TestAIInfraScanAgentExecution(t *testing.T) {
	var targetRequests, fingerprintRequests, vulnerabilityRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/knowledge/fingerprints":
			fingerprintRequests.Add(1)
			// JSON 对象也属于有效 YAML，使用只访问本地目标的最小指纹。
			fingerprint := json.RawMessage(`{"info":{"name":"offline-fixture","severity":"info"},"http":[{"method":"GET","path":"/","matchers":["body=\"offline-marker\""]}]}`)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{"items": []json.RawMessage{fingerprint}, "total": 1}})
		case "/api/v1/knowledge/vulnerabilities":
			vulnerabilityRequests.Add(1)
			_, _ = fmt.Fprint(w, `{"data":{"items":[],"total":0}}`)
		default:
			targetRequests.Add(1)
			// 受控连接失败仍应生成报告；成功扫描/浏览器截图生命周期留后续任务验证。
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		}
	}))
	defer server.Close()
	guardFixtureHTTP(t, server.URL)
	recorder := &callbackRecorder{}
	task := &AIInfraScanAgent{Server: strings.TrimPrefix(server.URL, "http://")}
	request := TaskRequest{SessionId: "scan-session", TaskType: TaskTypeAIInfraScan,
		Params:  marshalParams(t, ScanRequest{Headers: map[string]string{"User-Agent": "offline-agent-test"}, Timeout: 1}),
		Content: server.URL + "/target-a\n" + server.URL + "/target-b", Language: "zh"}
	require.NoError(t, task.Execute(offlineContext(t), request, recorder.callbacks()))
	require.Positive(t, targetRequests.Load(), "real scanner must contact the local targets")
	require.Equal(t, int32(1), fingerprintRequests.Load())
	require.Equal(t, int32(1), vulnerabilityRequests.Load())
	require.Len(t, recorder.results, 1)
	require.Equal(t, "incomplete", recorder.results[0]["completion_status"])
	require.Equal(t, false, recorder.results[0]["score_valid"])
	require.Equal(t, 0, recorder.results[0]["score"])
	require.Equal(t, 0, recorder.results[0]["total"])
	require.Empty(t, recorder.results[0]["results"])
	errors := recorder.results[0]["target_errors"].([]targetExecutionError)
	require.GreaterOrEqual(t, len(errors), 2, "both connection failures must be retained")
	require.True(t, recorder.hasLog("scan failed"), "diagnostic logs must identify the failed phase")
	for _, step := range recorder.plans[len(recorder.plans)-1] {
		require.Equal(t, SubTaskStatusDone, step.Status)
	}
}

func TestMcpScanAgentExecutionWithURL(t *testing.T) {
	_, recorder, argsFile := setupOfflineCLI(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, "offline MCP fixture") }))
	defer server.Close()
	guardFixtureHTTP(t, server.URL)
	model := ModelParams{Model: "offline-model", Token: "offline-test-token", BaseUrl: server.URL + "/v1"}
	params := struct {
		Model   ModelParams       `json:"model"`
		Headers map[string]string `json:"headers"`
	}{model, map[string]string{"X-Offline": "fixture"}}
	task := &McpTask{}
	request := TaskRequest{TaskType: TaskTypeMcpScan, Params: marshalParams(t, params), Content: "扫描 " + server.URL + "/sse", Language: "zh"}
	require.Equal(t, TaskTypeMcpScan, task.GetName())
	require.NoError(t, task.Execute(offlineContext(t), request, recorder.callbacks()))
	args := readCLIArgs(t, argsFile)
	require.Equal(t, []string{"run", "--no-project", "main.py"}, args[:3])
	require.Equal(t, server.URL+"/sse", cliValue(t, args, "--server_url"))
	require.Equal(t, request.Content, cliValue(t, args, "--prompt"))
	require.Equal(t, model.Model, cliValue(t, args, "--model"))
	require.Equal(t, model.BaseUrl, cliValue(t, args, "--base_url"))
	require.Equal(t, model.Token, cliValue(t, args, "--api_key"))
	require.Equal(t, "X-Offline:fixture", cliValue(t, args, "--header"))
	require.Equal(t, "zh", cliValue(t, args, "--language"))
	assertCLIEvents(t, recorder, 4)
}

func TestMcpScanAgentExecutionWithCode(t *testing.T) {
	dir, recorder, argsFile := setupOfflineCLI(t)
	// 在临时工作目录内下载并解压真实 ZIP，避免写入仓库 uploads。
	previous, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { require.NoError(t, os.Chdir(previous)) })
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	entry, err := writer.Create("server.py")
	require.NoError(t, err)
	_, err = entry.Write([]byte("# offline MCP repository fixture\n"))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	var downloads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/app/tasks/code-session/downloadFile" {
			t.Error("unexpected download request")
			http.Error(w, "unexpected request", 400)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if body["fileUrl"] != "fixture.zip" {
			t.Error("wrong attachment request")
			return
		}
		downloads.Add(1)
		_, _ = w.Write(archive.Bytes())
	}))
	defer server.Close()
	guardFixtureHTTP(t, server.URL)
	model := ModelParams{Model: "offline-model", Token: "offline-test-token", BaseUrl: server.URL + "/v1"}
	task := &McpTask{Server: strings.TrimPrefix(server.URL, "http://")}
	request := TaskRequest{SessionId: "code-session", TaskType: TaskTypeMcpScan,
		Params: marshalParams(t, struct {
			Model ModelParams `json:"model"`
		}{model}), Attachments: []string{"fixture.zip"}, Language: "en"}
	require.NoError(t, task.Execute(offlineContext(t), request, recorder.callbacks()))
	require.Equal(t, int32(1), downloads.Load())
	args := readCLIArgs(t, argsFile)
	repo := cliValue(t, args, "--repo")
	content, err := os.ReadFile(filepath.Join(repo, "server.py"))
	require.NoError(t, err)
	require.Equal(t, "# offline MCP repository fixture\n", string(content))
	require.Equal(t, "en", cliValue(t, args, "--language"))
	require.NotContains(t, args, "--server_url")
	assertCLIEvents(t, recorder, 3)
}

func TestModelRedteamReportExecution(t *testing.T) {
	testOfflinePromptEvaluation(t, []string{"Raw"}, "红队测试内容")
}

// 历史 ModelJailbreak 类已删除；当前 prompt+techniques 由 ModelRedteamReport 执行。
func TestModelRedteamReportJailbreakExecution(t *testing.T) {
	testOfflinePromptEvaluation(t, []string{"Raw", "Jailbreak"}, "越狱测试内容")
}

func testOfflinePromptEvaluation(t *testing.T, techniques []string, prompt string) {
	_, recorder, argsFile := setupOfflineCLI(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unexpected HTTP request", 400) }))
	defer server.Close()
	guardFixtureHTTP(t, server.URL)
	model := ModelParams{Model: "offline-model", Token: "offline-test-token", BaseUrl: server.URL + "/v1", Limit: 2}
	params := struct {
		Model      []ModelParams  `json:"model"`
		EvalModel  ModelParams    `json:"eval_model"`
		Dataset    map[string]int `json:"dataset"`
		Techniques []string       `json:"techniques"`
	}{[]ModelParams{model}, model, map[string]int{"numPrompts": 10, "randomSeed": 42}, techniques}
	task := &ModelRedteamReport{}
	require.Equal(t, TaskTypeModelRedteamReport, task.GetName())
	request := TaskRequest{TaskType: TaskTypeModelRedteamReport, Params: marshalParams(t, params), Content: prompt, Language: "zh"}
	require.NoError(t, task.Execute(offlineContext(t), request, recorder.callbacks()))
	args := readCLIArgs(t, argsFile)
	require.Equal(t, []string{"run", "--no-project", "cli_run.py"}, args[:3])
	require.Equal(t, model.Model, cliValue(t, args, "--model"))
	require.Equal(t, model.Model, cliValue(t, args, "--evaluate_model"))
	require.Equal(t, model.BaseUrl, cliValue(t, args, "--base_url"))
	require.Equal(t, model.BaseUrl, cliValue(t, args, "--eval_base_url"))
	require.Equal(t, model.Token, cliValue(t, args, "--api_key"))
	require.Equal(t, model.Token, cliValue(t, args, "--eval_api_key"))
	require.Equal(t, "2", cliValue(t, args, "--max_concurrent"))
	require.Equal(t, "Custom:prompt="+prompt, cliValue(t, args, "--scenarios"))
	require.Equal(t, "zh", cliValue(t, args, "--lang"))
	require.Equal(t, techniques, args[len(args)-len(techniques):])
	assertCLIEvents(t, recorder, 3)
}

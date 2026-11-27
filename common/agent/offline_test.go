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

// 离线夹具通过现有运行时路径配置复用测试可执行文件，真实执行参数构建、
// 子进程和 stdout 解析；只有外部 Python CLI 由受控进程替代。
import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tencent/AI-Infra-Guard/common/utils"
	"github.com/stretchr/testify/require"
)

const offlineCLIEnv = "AIG_AGENT_TEST_CLI"

func init() {
	if os.Getenv(offlineCLIEnv) != "1" {
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "run" {
		return
	}
	data, err := json.Marshal(os.Args[1:])
	if err != nil || os.WriteFile(os.Getenv("AIG_AGENT_TEST_ARGS"), data, 0600) != nil {
		os.Exit(2)
	}
	if probe := os.Getenv("AIG_AGENT_TEST_REPO_PROBE"); probe != "" {
		for i, value := range os.Args {
			if value == "--repo" && i+1 < len(os.Args) {
				content, err := os.ReadFile(filepath.Join(os.Args[i+1], "app.py"))
				if err != nil || os.WriteFile(probe, content, 0600) != nil {
					os.Exit(5)
				}
			}
		}
	}
	if os.Getenv("AIG_AGENT_TEST_FAIL") == "1" {
		os.Exit(9)
	}
	for _, event := range []interface{}{
		CmdContent{Type: AgentMsgTypeNewPlanStep, Content: json.RawMessage(`{"stepId":"1","title":"offline step"}`)},
		CmdContent{Type: AgentMsgTypeStatusUpdate, Content: json.RawMessage(`{"stepId":"1","status":"running","brief":"offline status"}`)},
		CmdContent{Type: AgentMsgTypeToolUsed, Content: json.RawMessage(`{"stepId":"1","tool_id":"offline-tool","status":"done","brief":"offline tool"}`)},
		CmdContent{Type: AgentMsgTypeActionLog, Content: json.RawMessage(`{"stepId":"1","tool_id":"offline-tool","tool_name":"fixture","log":"offline log"}`)},
		CmdContent{Type: AgentMsgTypeResultUpdate, Content: json.RawMessage(`{"fixture":"offline-cli","content":[]}`)},
	} {
		if err := json.NewEncoder(os.Stdout).Encode(event); err != nil {
			os.Exit(3)
		}
	}
	// 等待真实结果回调确认 stdout 已消费，避免 cmd.Wait 与管道读取竞态。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(os.Getenv("AIG_AGENT_TEST_ACK")); err == nil {
			os.Exit(0)
		}
		time.Sleep(10 * time.Millisecond)
	}
	os.Exit(4)
}

type callbackRecorder struct {
	mu                           sync.Mutex
	plans                        [][]SubTask
	results                      []map[string]interface{}
	steps, statuses, tools, logs int
	logMessages                  []string
	errors                       []string
	ack                          string
}

func (r *callbackRecorder) callbacks() TaskCallbacks {
	return TaskCallbacks{
		PlanUpdateCallback: func(tasks []SubTask) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.plans = append(r.plans, append([]SubTask(nil), tasks...))
		},
		ResultCallback: func(result map[string]interface{}) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.results = append(r.results, result)
			if r.ack != "" {
				_ = os.WriteFile(r.ack, []byte("consumed"), 0600)
			}
		},
		NewPlanStepCallback:      func(_, _ string) { r.mu.Lock(); defer r.mu.Unlock(); r.steps++ },
		StepStatusUpdateCallback: func(_, _, _, _, _ string) { r.mu.Lock(); defer r.mu.Unlock(); r.statuses++ },
		ToolUsedCallback:         func(_, _, _ string, _ []Tool) { r.mu.Lock(); defer r.mu.Unlock(); r.tools++ },
		ToolUseLogCallback: func(_, _, _, message string) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.logs++
			r.logMessages = append(r.logMessages, message)
		},
		ErrorCallback: func(message string) { r.mu.Lock(); defer r.mu.Unlock(); r.errors = append(r.errors, message) },
	}
}

func setupOfflineCLI(t *testing.T) (string, *callbackRecorder, string) {
	t.Helper()
	dir := t.TempDir()
	executable, err := os.Executable()
	require.NoError(t, err)
	t.Setenv(offlineCLIEnv, "1")
	t.Setenv(utils.UvBinEnv, executable)
	t.Setenv(utils.McpScanDirEnv, dir)
	t.Setenv(utils.AgentScanDirEnv, dir)
	t.Setenv(utils.PromptSecurityDirEnv, dir)
	argsFile, ack := filepath.Join(dir, "args.json"), filepath.Join(dir, "ack")
	t.Setenv("AIG_AGENT_TEST_ARGS", argsFile)
	t.Setenv("AIG_AGENT_TEST_ACK", ack)
	// 不继承宿主的评估模型配置，所有模型值由测试请求提供。
	for _, key := range []string{"eval_base_url", "eval_api_key", "eval_model"} {
		t.Setenv(key, "")
	}
	return dir, &callbackRecorder{ack: ack}, argsFile
}

func readCLIArgs(t *testing.T, filename string) []string {
	t.Helper()
	data, err := os.ReadFile(filename)
	require.NoError(t, err)
	var args []string
	require.NoError(t, json.Unmarshal(data, &args))
	return args
}

func cliValue(t *testing.T, args []string, flag string) string {
	t.Helper()
	for i, value := range args {
		if value == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	t.Fatalf("missing CLI flag %s", flag)
	return ""
}

func assertCLIEvents(t *testing.T, r *callbackRecorder, steps int) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	require.Len(t, r.results, 1)
	require.Empty(t, r.errors)
	require.Equal(t, "offline-cli", r.results[0]["fixture"])
	require.NotEmpty(t, r.plans)
	require.Len(t, r.plans[0], steps)
	for _, task := range r.plans[len(r.plans)-1] {
		require.Equal(t, SubTaskStatusDone, task.Status)
	}
	require.Equal(t, 1, r.steps)
	require.Equal(t, 1, r.statuses)
	require.Equal(t, 1, r.tools)
	require.Equal(t, 1, r.logs)
}

func marshalParams(t *testing.T, value interface{}) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return data
}

func offlineContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// 只允许访问当前夹具服务器；错误重定向也不能扩展到外部网络。
type fixtureTransport struct {
	host string
	base http.RoundTripper
}

func (f fixtureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host != f.host {
		return nil, fmt.Errorf("offline fixture rejected non-fixture destination")
	}
	return f.base.RoundTrip(request)
}

func guardFixtureHTTP(t *testing.T, serverURL string) {
	t.Helper()
	u, err := url.Parse(serverURL)
	require.NoError(t, err)
	previous := http.DefaultTransport
	transport := &http.Transport{Proxy: nil}
	http.DefaultTransport = fixtureTransport{host: u.Host, base: transport}
	t.Cleanup(func() { http.DefaultTransport = previous; transport.CloseIdleConnections() })
}

func (r *callbackRecorder) hasLog(fragment string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, message := range r.logMessages {
		if strings.Contains(message, fragment) {
			return true
		}
	}
	return false
}

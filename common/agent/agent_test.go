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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"
	"unicode/utf8"

	"testing"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

// TestLargeDataSend 测试发送大字节数据
func TestLargeDataSend(t *testing.T) {
	// 真实本地 WebSocket 服务确认收到注册及完整结果，接收完成即为同步屏障。
	received := make(chan ResultUpdate, 1)
	serverErrors := make(chan error, 1)
	serverDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(serverDone)
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			serverErrors <- err
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		var registration struct {
			Type    string    `json:"type"`
			Content AgentInfo `json:"content"`
		}
		if err = conn.ReadJSON(&registration); err != nil {
			serverErrors <- err
			return
		}
		if registration.Type != AgentMsgTypeRegister || registration.Content.ID != "test-large-data" {
			serverErrors <- fmt.Errorf("unexpected agent registration")
			return
		}
		var message struct {
			Type    string       `json:"type"`
			Content ResultUpdate `json:"content"`
		}
		if err = conn.ReadJSON(&message); err != nil {
			serverErrors <- err
			return
		}
		if message.Type != AgentMsgTypeResultUpdate {
			serverErrors <- fmt.Errorf("unexpected result envelope")
			return
		}
		received <- message.Content
	}))
	defer server.Close()

	agent := NewAgent(AgentConfig{
		ServerURL: "ws" + strings.TrimPrefix(server.URL, "http") + "/api/v1/agents/ws",
		Info: AgentInfo{
			ID:       "test-large-data",
			HostName: "test-host",
			IP:       "127.0.0.1",
			Version:  "0.1",
			Metadata: "",
		},
	})
	defer agent.Stop()
	err := agent.connect()
	require.NoError(t, err)
	senderDone := make(chan struct{})
	go func() { defer close(senderDone); agent.handleSend() }()
	defer func() {
		agent.cancel()
		select {
		case <-senderDone:
		case <-time.After(10 * time.Second):
			t.Error("send loop did not stop")
		}
	}()

	// 创建大数据内容 - 生成约1MB的数据
	largeContent := generateLargeContent(1024 * 1024) // 1MB

	// 创建包含大数据的任务结果
	largeResult := map[string]interface{}{
		"type":        "large_data_test",
		"timestamp":   time.Now().Unix(),
		"data_size":   len(largeContent),
		"content":     largeContent,
		"description": "测试发送大字节数据的能力",
		"metadata": map[string]interface{}{
			"compression": false,
			"encoding":    "utf-8",
			"chunks":      1,
		},
	}

	// 测试序列化大数据
	jsonData, err := json.Marshal(largeResult)
	require.NoError(t, err, "大数据JSON序列化应该成功")
	require.Equal(t, 1024*1024, len(largeContent))
	require.True(t, utf8.ValidString(largeContent))

	dataSize := len(jsonData)
	t.Logf("生成的JSON数据大小: %d bytes (%.2f MB)", dataSize, float64(dataSize)/(1024*1024))

	// 测试通过sendChan发送大数据（模拟真实发送）
	sessionId := "test-session-large-data"

	// 发送大数据
	err = agent.SendTaskResult(sessionId, largeResult)
	require.NoError(t, err, "发送大数据任务结果应该成功")
	select {
	case result := <-received:
		require.Equal(t, sessionId, result.SessionId)
		require.Equal(t, "resultUpdate", result.Event.Type)
		// JSON 解码将数值统一为 float64，再序列化比较完整结构。
		actual, err := json.Marshal(result.Event.Result)
		require.NoError(t, err)
		require.JSONEq(t, string(jsonData), string(actual))
		require.Equal(t, largeContent, result.Event.Result["content"])
	case err := <-serverErrors:
		t.Fatalf("local WebSocket receive failed: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("local WebSocket did not receive the result")
	}
	select {
	case <-serverDone:
	case <-time.After(10 * time.Second):
		t.Fatal("local WebSocket handler did not stop")
	}
}

// generateLargeContent 生成指定大小的大内容
func generateLargeContent(size int) string {
	// 创建基础模板
	template := "这是一段测试数据，用于验证大字节数据的传输能力。包含中文字符以测试编码处理。Data chunk %d. "

	var builder strings.Builder
	builder.Grow(size) // 预分配容量

	chunkCount := 0
	for builder.Len() < size {
		chunk := fmt.Sprintf(template, chunkCount)
		if builder.Len()+len(chunk) > size {
			// 添加剩余字符直到达到目标大小
			remaining := size - builder.Len()
			// 不截断中文 UTF-8 字符；不足一个字符的尾部用 ASCII 补足字节数。
			prefix := chunk[:remaining]
			for !utf8.ValidString(prefix) {
				prefix = prefix[:len(prefix)-1]
			}
			builder.WriteString(prefix)
			builder.WriteString(strings.Repeat("x", remaining-len(prefix)))
			break
		}
		builder.WriteString(chunk)
		chunkCount++
	}

	return builder.String()
}

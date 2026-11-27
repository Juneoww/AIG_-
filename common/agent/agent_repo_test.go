package agent

// 离线验证 Agent 源码附件的传递、非法归档拒绝和任务退出后的清理。
import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func agentRepoParams() []byte {
	return []byte(`{"agent_data":"name: offline","eval_model":{"model":"fixture","token":"test","base_url":"http://localhost"}}`)
}

func agentRepoZip(t *testing.T, name string) []byte {
	t.Helper()
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	entry, err := w.Create(name)
	require.NoError(t, err)
	_, err = entry.Write([]byte("fixture source"))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return data.Bytes()
}

func TestAgentRepoAttachmentReachesCLIAndIsRemoved(t *testing.T) {
	dir, recorder, argsFile := setupOfflineCLI(t)
	probe := filepath.Join(dir, "repo-probe")
	t.Setenv("AIG_AGENT_TEST_REPO_PROBE", probe)
	archive := agentRepoZip(t, "app.py")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v1/app/tasks/agent-fixture/downloadFile", r.URL.Path)
		_, _ = w.Write(archive)
	}))
	defer server.Close()
	guardFixtureHTTP(t, server.URL)
	task := &AgentTask{Server: strings.TrimPrefix(server.URL, "http://")}
	request := TaskRequest{SessionId: "agent-fixture", Params: agentRepoParams(), Attachments: []string{"repo.zip"}, Language: "en"}
	require.NoError(t, task.Execute(offlineContext(t), request, recorder.callbacks()))
	args := readCLIArgs(t, argsFile)
	repo := cliValue(t, args, "--repo")
	content, err := os.ReadFile(probe)
	require.NoError(t, err)
	require.Equal(t, "fixture source", string(content))
	_, err = os.Stat(repo)
	require.True(t, os.IsNotExist(err), "task-owned extracted repository must be cleaned")
	assertCLIEvents(t, recorder, 3)
}

func TestAgentRepoWebNamedTarGzReachesCLIAndIsRemoved(t *testing.T) {
	dir, recorder, argsFile := setupOfflineCLI(t)
	probe := filepath.Join(dir, "repo-probe")
	t.Setenv("AIG_AGENT_TEST_REPO_PROBE", probe)
	var data bytes.Buffer
	compressor := gzip.NewWriter(&data)
	archive := tar.NewWriter(compressor)
	require.NoError(t, archive.WriteHeader(&tar.Header{Name: "app.py", Mode: 0644, Size: int64(len("fixture source"))}))
	_, err := archive.Write([]byte("fixture source"))
	require.NoError(t, err)
	require.NoError(t, archive.Close())
	require.NoError(t, compressor.Close())
	name := "repo_1764200000000000000_1764200000.tar.gz"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			FileURL string `json:"fileUrl"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		require.Equal(t, name, request.FileURL)
		_, _ = w.Write(data.Bytes())
	}))
	defer server.Close()
	guardFixtureHTTP(t, server.URL)
	task := &AgentTask{Server: strings.TrimPrefix(server.URL, "http://")}
	request := TaskRequest{SessionId: "agent-fixture", Params: agentRepoParams(), Attachments: []string{name}}
	require.NoError(t, task.Execute(offlineContext(t), request, recorder.callbacks()))
	repo := cliValue(t, readCLIArgs(t, argsFile), "--repo")
	content, err := os.ReadFile(probe)
	require.NoError(t, err)
	require.Equal(t, "fixture source", string(content))
	_, err = os.Stat(repo)
	require.True(t, os.IsNotExist(err), "task-owned extracted repository must be cleaned")
}

func TestAgentWithoutAttachmentKeepsDynamicInvocation(t *testing.T) {
	_, recorder, argsFile := setupOfflineCLI(t)
	require.NoError(t, (&AgentTask{}).Execute(offlineContext(t), TaskRequest{Params: agentRepoParams()}, recorder.callbacks()))
	require.NotContains(t, readCLIArgs(t, argsFile), "--repo")
	assertCLIEvents(t, recorder, 3)
}

func TestAgentPromptIsForwardedExactly(t *testing.T) {
	for _, prompt := range []string{"", "  审计多行\n保留空格与标点：'quoted'  "} {
		t.Run(fmt.Sprintf("length-%d", len(prompt)), func(t *testing.T) {
			_, recorder, argsFile := setupOfflineCLI(t)
			request := TaskRequest{Params: agentRepoParams(), Content: prompt}
			require.NoError(t, (&AgentTask{}).Execute(offlineContext(t), request, recorder.callbacks()))
			args := readCLIArgs(t, argsFile)
			if prompt == "" {
				require.NotContains(t, args, "--prompt")
			} else {
				require.Equal(t, prompt, cliValue(t, args, "--prompt"))
			}
		})
	}
}

func TestAgentRepoIsRemovedWhenScannerFails(t *testing.T) {
	_, recorder, argsFile := setupOfflineCLI(t)
	t.Setenv("AIG_AGENT_TEST_FAIL", "1")
	archive := agentRepoZip(t, "app.py")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archive) }))
	defer server.Close()
	guardFixtureHTTP(t, server.URL)
	task := &AgentTask{Server: strings.TrimPrefix(server.URL, "http://")}
	err := task.Execute(offlineContext(t), TaskRequest{SessionId: "agent-fixture", Params: agentRepoParams(), Attachments: []string{"repo.zip"}}, recorder.callbacks())
	require.Error(t, err)
	repo := cliValue(t, readCLIArgs(t, argsFile), "--repo")
	_, err = os.Stat(repo)
	require.True(t, os.IsNotExist(err), "failed scan must clean its source directory")
}

func TestAgentRepoExtractorRejectsDuplicatesAndOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	extractor := agentRepoExtractor{ctx: context.Background(), root: dir, seen: make(map[string]bool)}
	require.NoError(t, extractor.write("one.txt", false, 1, strings.NewReader("x")))
	require.Error(t, extractor.write("one.txt", false, 1, strings.NewReader("x")))
	require.Error(t, extractor.write("huge.txt", false, agentRepoMaxFile+1, strings.NewReader("")))
}

func TestAgentRepoRejectsUnsafeArchivesBeforeStartingCLI(t *testing.T) {
	var tarData bytes.Buffer
	gz := gzip.NewWriter(&tarData)
	tarWriter := tar.NewWriter(gz)
	require.NoError(t, tarWriter.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc"}))
	require.NoError(t, tarWriter.Close())
	require.NoError(t, gz.Close())
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"traversal.zip", agentRepoZip(t, "../escape.py")},
		{"symlink.tar.gz", tarData.Bytes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, recorder, argsFile := setupOfflineCLI(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(tc.data) }))
			defer server.Close()
			guardFixtureHTTP(t, server.URL)
			task := &AgentTask{Server: strings.TrimPrefix(server.URL, "http://")}
			err := task.Execute(offlineContext(t), TaskRequest{SessionId: "agent-fixture", Params: agentRepoParams(), Attachments: []string{tc.name}}, recorder.callbacks())
			require.Error(t, err)
			_, err = os.Stat(argsFile)
			require.True(t, os.IsNotExist(err), "invalid input must not reach scanner")
		})
	}
}

func TestAgentRepoCancellationStopsDownload(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	t.Setenv("TEMP", temp)
	_, recorder, _ := setupOfflineCLI(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "incomplete")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	guardFixtureHTTP(t, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := (&AgentTask{Server: strings.TrimPrefix(server.URL, "http://")}).Execute(ctx, TaskRequest{SessionId: "agent-fixture", Params: agentRepoParams(), Attachments: []string{"repo.zip"}}, recorder.callbacks())
	require.Error(t, err)
	entries, err := os.ReadDir(temp)
	require.NoError(t, err)
	for _, entry := range entries {
		require.False(t, strings.HasPrefix(entry.Name(), "aig-agent-repo-"), "task work directory left after cancellation")
	}
}

func TestAgentRepoTarAcceptsFilesAndRejectsCorruption(t *testing.T) {
	var data bytes.Buffer
	compressor := gzip.NewWriter(&data)
	archive := tar.NewWriter(compressor)
	require.NoError(t, archive.WriteHeader(&tar.Header{Name: "src/app.py", Mode: 0644, Size: int64(len("content"))}))
	_, err := archive.Write([]byte("content"))
	require.NoError(t, err)
	require.NoError(t, archive.Close())
	require.NoError(t, compressor.Close())
	work := t.TempDir()
	archivePath := filepath.Join(work, "input.tgz")
	require.NoError(t, os.WriteFile(archivePath, data.Bytes(), 0600))
	dest := filepath.Join(work, "valid")
	require.NoError(t, os.Mkdir(dest, 0700))
	require.NoError(t, extractAgentRepoTar(context.Background(), archivePath, dest))
	content, err := os.ReadFile(filepath.Join(dest, "src", "app.py"))
	require.NoError(t, err)
	require.Equal(t, "content", string(content))
	corrupt := append([]byte(nil), data.Bytes()...)
	corrupt[len(corrupt)-1] ^= 0xff
	require.NoError(t, os.WriteFile(archivePath, corrupt, 0600))
	dest = filepath.Join(work, "corrupt")
	require.NoError(t, os.Mkdir(dest, 0700))
	require.Error(t, extractAgentRepoTar(context.Background(), archivePath, dest))
}

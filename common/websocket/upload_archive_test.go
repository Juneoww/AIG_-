package websocket

import (
	"bytes"
	"mime/multipart"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUploadedTarGzRetainsCompoundSuffix(t *testing.T) {
	config := DefaultFileUploadConfig()
	config.UploadDir = t.TempDir()
	tm := NewTaskManager(nil, nil, nil, config, nil)
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "agent.tar.gz")
	require.NoError(t, err)
	_, err = part.Write([]byte("archive-content"))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	request := httptest.NewRequest("POST", "/", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	opened, header, err := request.FormFile("file")
	require.NoError(t, err)
	require.NoError(t, opened.Close())
	result, err := tm.UploadFile(header, "test")
	require.NoError(t, err)
	parsed, err := url.Parse(result.FileURL)
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(parsed.Path, ".tar.gz"), result.FileURL)
	data, err := os.ReadFile(filepath.Join(config.UploadDir, filepath.Base(parsed.Path)))
	require.NoError(t, err)
	require.Equal(t, "archive-content", string(data))

	_, err = tm.UploadFileChunk("source", "agent.tar.gz", 0, 1, []byte("chunk-content"), "test")
	require.NoError(t, err)
	merged, err := tm.MergeFileChunks("source", "agent.tar.gz", 1, int64(len("chunk-content")), "test")
	require.NoError(t, err)
	parsed, err = url.Parse(merged.FileURL)
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(parsed.Path, ".tar.gz"), merged.FileURL)
}

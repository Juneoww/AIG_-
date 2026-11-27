package agent

// Agent 源码附件解包到任务专属私有目录；仅接受有界的普通文件和目录。
import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	agentRepoMaxArchive = 128 << 20
	agentRepoMaxContent = 512 << 20
	agentRepoMaxFile    = 64 << 20
	agentRepoMaxEntries = 10000
)

type agentRepoContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r agentRepoContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func prepareAgentRepo(ctx context.Context, server, sessionID, attachment string) (repo string, cleanup func() error, resultErr error) {
	parsed, err := url.Parse(attachment)
	if err != nil {
		return "", nil, fmt.Errorf("invalid source attachment: %w", err)
	}
	name := strings.ToLower(parsed.Path)
	if !strings.HasSuffix(name, ".zip") && !strings.HasSuffix(name, ".whl") && !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tgz") {
		return "", nil, fmt.Errorf("source attachment must be a zip, whl, tar.gz or tgz archive")
	}
	work, err := os.MkdirTemp("", "aig-agent-repo-")
	if err != nil {
		return "", nil, err
	}
	removeWork := func() error { return os.RemoveAll(work) }
	cleanup = removeWork
	failed := true
	defer func() {
		if failed {
			if err := removeWork(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("clean up source attachment: %w", err))
			}
		}
	}()
	archivePath := filepath.Join(work, "archive")
	body, err := json.Marshal(map[string]string{"fileUrl": attachment})
	if err != nil {
		return "", nil, err
	}
	endpoint := fmt.Sprintf("http://%s/api/v1/app/tasks/%s/downloadFile", server, url.PathEscape(sessionID))
	timeout := 120 * time.Second
	if raw := os.Getenv("AIG_SERVICE_HTTP_TIMEOUT"); raw != "" {
		timeout, err = time.ParseDuration(raw)
		if err != nil || timeout <= 0 {
			return "", nil, fmt.Errorf("AIG_SERVICE_HTTP_TIMEOUT must be a positive duration")
		}
	}
	downloadCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(downloadCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-APIKey", "zhuque")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("download source attachment: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("download source attachment: HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(archivePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", nil, err
	}
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, agentRepoMaxArchive+1))
	closeErr := f.Close()
	if copyErr != nil {
		return "", nil, fmt.Errorf("download source attachment: %w", copyErr)
	}
	if closeErr != nil {
		return "", nil, closeErr
	}
	if n > agentRepoMaxArchive {
		return "", nil, fmt.Errorf("source archive exceeds size limit")
	}
	repo = filepath.Join(work, "repo")
	if err := os.Mkdir(repo, 0700); err != nil {
		return "", nil, err
	}
	if strings.HasSuffix(name, ".zip") || strings.HasSuffix(name, ".whl") {
		err = extractAgentRepoZip(ctx, archivePath, repo)
	} else {
		err = extractAgentRepoTar(ctx, archivePath, repo)
	}
	if err != nil {
		return "", nil, fmt.Errorf("invalid source archive: %w", err)
	}
	failed = false
	return repo, cleanup, nil
}

type agentRepoExtractor struct {
	ctx     context.Context
	root    string
	seen    map[string]bool
	entries int
	bytes   int64
}

func (e *agentRepoExtractor) target(name string, directory bool, size int64) (string, error) {
	if err := e.ctx.Err(); err != nil {
		return "", err
	}
	e.entries++
	if e.entries > agentRepoMaxEntries || size < 0 || size > agentRepoMaxFile || size > agentRepoMaxContent-e.bytes {
		return "", fmt.Errorf("archive exceeds extraction limits")
	}
	if strings.ContainsAny(name, "\\\x00:") || strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("unsafe archive path")
	}
	clean := path.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, "../") || (clean == "." && !directory) {
		return "", fmt.Errorf("unsafe archive path")
	}
	if clean == "." {
		return e.root, nil
	}
	if e.seen[clean] {
		return "", fmt.Errorf("duplicate archive path")
	}
	e.seen[clean] = true
	e.bytes += size
	return filepath.Join(e.root, filepath.FromSlash(clean)), nil
}

func (e *agentRepoExtractor) write(name string, directory bool, size int64, src io.Reader) error {
	target, err := e.target(name, directory, size)
	if err != nil {
		return err
	}
	if directory {
		return os.MkdirAll(target, 0700)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(agentRepoContextReader{ctx: e.ctx, r: src}, size+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n != size {
		return fmt.Errorf("archive member size mismatch")
	}
	return nil
}

func extractAgentRepoZip(ctx context.Context, source, dest string) error {
	r, err := zip.OpenReader(source)
	if err != nil {
		return err
	}
	defer r.Close()
	e := agentRepoExtractor{ctx: ctx, root: dest, seen: make(map[string]bool)}
	for _, member := range r.File {
		mode := member.Mode()
		if !mode.IsRegular() && !mode.IsDir() {
			return fmt.Errorf("archive contains non-regular file")
		}
		if member.UncompressedSize64 > agentRepoMaxFile {
			return fmt.Errorf("archive member exceeds size limit")
		}
		if mode.IsDir() {
			if err := e.write(member.Name, true, 0, nil); err != nil {
				return err
			}
			continue
		}
		content, err := member.Open()
		if err != nil {
			return err
		}
		err = e.write(member.Name, false, int64(member.UncompressedSize64), content)
		closeErr := content.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func extractAgentRepoTar(ctx context.Context, source, dest string) error {
	f, err := os.Open(source)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(agentRepoContextReader{ctx: ctx, r: gz})
	e := agentRepoExtractor{ctx: ctx, root: dest, seen: make(map[string]bool)}
	for {
		header, err := tr.Next()
		if err == io.EOF {
			const maxTarPadding = 1 << 20
			var padding int64
			padding, err = io.Copy(io.Discard, io.LimitReader(agentRepoContextReader{ctx: ctx, r: gz}, maxTarPadding+1))
			if err != nil {
				return err
			}
			if padding > maxTarPadding {
				return fmt.Errorf("archive trailing data exceeds limit")
			}
			return nil
		}
		if err != nil {
			return err
		}
		switch header.Typeflag {
		case tar.TypeDir:
			err = e.write(header.Name, true, 0, nil)
		case tar.TypeReg, tar.TypeRegA:
			err = e.write(header.Name, false, header.Size, tr)
		default:
			return fmt.Errorf("archive contains non-regular file")
		}
		if err != nil {
			return err
		}
	}
}

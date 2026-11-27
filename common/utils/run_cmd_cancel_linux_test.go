//go:build linux

package utils

// 测试仅启动当前测试拥有的进程，验证取消不会影响无关任务。
import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestRunCmdFixture(t *testing.T) {
	if os.Getenv("AIG_RUN_CMD_FIXTURE") != "1" {
		return
	}
	separator := 0
	for i, arg := range os.Args {
		if arg == "--" {
			separator = i + 1
			break
		}
	}
	if separator == 0 || len(os.Args) < separator+3 {
		os.Exit(2)
	}
	role, ready, marker := os.Args[separator], os.Args[separator+1], os.Args[separator+2]
	switch role {
	case "parent":
		child := exec.Command(os.Args[0], "-test.run=^TestRunCmdFixture$", "--", "child", ready, marker)
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(3)
		}
		_ = child.Wait()
	case "child", "independent":
		if err := os.WriteFile(ready, []byte(role), 0600); err != nil {
			os.Exit(4)
		}
		time.Sleep(1500 * time.Millisecond)
		if err := os.WriteFile(marker, []byte(role), 0600); err != nil {
			os.Exit(5)
		}
	default:
		os.Exit(6)
	}
	os.Exit(0)
}

func waitForFixtureFile(t *testing.T, name string) {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		if _, err := os.Stat(name); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fixture did not start: %s", name)
}

func TestRunCmdCancelStopsProcessGroupWithoutStoppingOtherTask(t *testing.T) {
	t.Setenv("AIG_RUN_CMD_FIXTURE", "1")
	work := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	childReady, childMarker := filepath.Join(work, "child-ready"), filepath.Join(work, "child-finished")
	otherReady, otherMarker := filepath.Join(work, "other-ready"), filepath.Join(work, "other-finished")
	other := exec.Command(executable, "-test.run=^TestRunCmdFixture$", "--", "independent", otherReady, otherMarker)
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _, _ = other.Process.Wait() })
	waitForFixtureFile(t, otherReady)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	finished := make(chan error, 1)
	go func() {
		finished <- RunCmdWithContext(ctx, work, executable, []string{"-test.run=^TestRunCmdFixture$", "--", "parent", childReady, childMarker}, func(string) {})
	}()
	waitForFixtureFile(t, childReady)
	cancel()
	select {
	case err := <-finished:
		if err != context.Canceled {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("cancelled command did not finish")
	}
	if err := other.Wait(); err != nil {
		t.Fatalf("unrelated task was interrupted: %v", err)
	}
	if _, err := os.Stat(otherMarker); err != nil {
		t.Fatalf("unrelated task did not finish: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if data, err := os.ReadFile(childMarker); err == nil {
		t.Fatal(fmt.Sprintf("cancelled descendant kept running: %s", data))
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

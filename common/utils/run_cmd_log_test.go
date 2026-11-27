package utils

// 验证日志不泄漏凭据，而子进程仍收到未经改写的参数。
import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Tencent/AI-Infra-Guard/internal/gologger"
)

func TestRunCmdLogFixture(t *testing.T) {
	if os.Getenv("AIG_RUN_CMD_LOG_FIXTURE") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			fmt.Print(strings.Join(os.Args[i+1:], "|"))
			return
		}
	}
}

func TestRunCmdDoesNotLogArguments(t *testing.T) {
	t.Setenv("AIG_RUN_CMD_LOG_FIXTURE", "1")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logger := gologger.StdLogger.Logrus()
	previous := logger.Out
	var logs bytes.Buffer
	logger.SetOutput(&logs)
	t.Cleanup(func() { logger.SetOutput(previous) })
	args := []string{"-test.run=^TestRunCmdLogFixture$", "--", "-k", "fixture-secret-token", "--prompt", "private prompt"}
	var lines []string
	err = RunCmdWithContext(context.Background(), t.TempDir(), executable, args, func(line string) {
		lines = append(lines, line)
	})
	if err != nil {
		t.Fatal(err)
	}
	if output := strings.Join(lines, "\n"); !strings.Contains(output, "fixture-secret-token") || !strings.Contains(output, "private prompt") {
		t.Fatalf("child did not receive original arguments: %q", output)
	}
	if strings.Contains(logs.String(), "fixture-secret-token") || strings.Contains(logs.String(), "private prompt") {
		t.Fatal("command log exposed private arguments")
	}
	if !strings.Contains(logs.String(), "开始执行命令") {
		t.Fatal("command start was not logged")
	}
}

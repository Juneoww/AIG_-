//go:build linux

package utils

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// 每个扫描命令使用独立进程组；取消时仅终止该组，避免误伤其他任务。
// 主动脱离该组的后代不在此机制的保证范围内。
func configureRunCmdCancellation(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 3 * time.Second
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}

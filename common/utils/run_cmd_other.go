//go:build !linux

package utils

import "os/exec"

// 非 Linux 平台继续使用 Go 的原生子进程取消行为。
func configureRunCmdCancellation(_ *exec.Cmd) {}

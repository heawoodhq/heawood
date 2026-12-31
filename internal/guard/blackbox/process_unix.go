//go:build !windows

package blackbox

import "syscall"

func syscallSignalZero(pid int) error {
	return syscall.Kill(pid, 0)
}

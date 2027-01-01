//go:build windows

package blackbox

import "errors"

func syscallSignalZero(pid int) error {
	return errors.New("process probe unsupported on windows")
}

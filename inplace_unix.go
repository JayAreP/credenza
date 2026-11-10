//go:build !windows

package main

import (
	"os"
	"syscall"
)

// Swap credenzacli for the bootstrap in this terminal. Same script Launch hands
// to Terminal.app - it ends by exec'ing the shell, so exit drops you back to
// whatever ran credenzacli.
func RunInPlace(script string) error {
	return syscall.Exec(script, []string{script}, os.Environ())
}

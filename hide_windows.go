package main

import (
	"os/exec"
	"syscall"
)

// Credenza.exe is a gui program, so every console tool it starts (az, pwsh,
// winget) pops its own window unless told not to. background runs only - the
// launched sessions want their window
func hideWindow(c *exec.Cmd) {
	const createNoWindow = 0x08000000
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

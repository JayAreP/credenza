//go:build !windows

package main

import "os/exec"

func killTree(c *exec.Cmd) error { return c.Process.Kill() }

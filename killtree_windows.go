package main

import (
	"os/exec"
	"strconv"
)

// az.cmd / gcloud.cmd start python as a child, killing the cmd alone leaves it
// polling for the sign-in in the background
func killTree(c *exec.Cmd) error {
	k := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(c.Process.Pid))
	hideWindow(k)
	return k.Run()
}

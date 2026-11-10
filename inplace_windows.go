package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
)

// No exec on windows, so run the session as a child on this console and wait.
// Same command line LaunchTerminal gives Windows Terminal.
func RunInPlace(script string) error {
	cmd := exec.Command(pwshExe(), "-NoExit", "-File", script)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr

	// ctrl+c hits every process on the console. leave it to the shell inside
	signal.Ignore(os.Interrupt)

	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitCode())
	}
	return err
}

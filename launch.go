package main

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Hand the bootstrap script to whatever terminal the OS actually has.
func LaunchTerminal(script string) error {
	switch runtime.GOOS {
	case "darwin":
		app := "Terminal"
		if _, err := os.Stat("/Applications/iTerm.app"); err == nil {
			app = "iTerm"
		}
		return exec.Command("open", "-a", app, script).Run()

	case "windows":
		// -w -1 forces a new window, otherwise wt may hand off to a running
		// instance and our environment goes nowhere
		if path, err := exec.LookPath("wt.exe"); err == nil {
			return exec.Command(path, "-w", "-1", pwshExe(), "-NoExit", "-File", script).Start()
		}
		return exec.Command("cmd", "/c", "start", "", pwshExe(), "-NoExit", "-File", script).Start()

	default:
		for _, t := range [][]string{
			{"gnome-terminal", "--"},
			{"konsole", "-e"},
			{"xfce4-terminal", "-e"},
			{"alacritty", "-e"},
			{"kitty"},
			{"xterm", "-e"},
		} {
			path, err := exec.LookPath(t[0])
			if err != nil {
				continue
			}
			return exec.Command(path, append(t[1:], script)...).Start()
		}
		return errors.New("no terminal emulator found - run the script yourself, path printed above")
	}
}

// Apps started from Finder inherit launchd's PATH - /usr/bin:/bin and not much
// else - so pwsh, az and gcloud all look like they aren't installed. Ask the
// login shell what PATH actually is and adopt it.
func adoptLoginPATH() {
	if runtime.GOOS == "windows" {
		return
	}
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}
	// marker because a noisy .zshrc will happily print into our output
	out := runProbe([]string{shell, "-l", "-c", `printf 'credenza-path=%s\n' "$PATH"`})
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "credenza-path="); ok && v != "" {
			os.Setenv("PATH", v)
			return
		}
	}
}

func pwshExe() string {
	if _, err := exec.LookPath("pwsh.exe"); err == nil {
		return "pwsh.exe"
	}
	return "powershell.exe"
}

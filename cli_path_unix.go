//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const cliLink = "/usr/local/bin/credenzacli"

func GetCLIStatus() CLIStatus {
	st := CLIStatus{Path: cliLink, CanInstall: true}
	self, err := selfPath()
	if err != nil {
		st.Note = err.Error()
		return st
	}
	target, err := filepath.EvalSymlinks(cliLink)
	switch {
	case err != nil:
		st.Note = "not linked yet"
	case target != self:
		st.Note = "points at a different copy: " + target
		st.Version = cliVersion(cliLink)
		// relinking fixes both, so only offer one button
		st.Outdated = cliOutdated(st.Version)
		st.CanInstall = !st.Outdated
	default:
		st.Installed = true
		st.Version = buildVersion
	}
	return st
}

// it's a link to the app, so pointing it here is the update
func UpdateCLI() error { return InstallCLI() }

func writeCLI() error { return errors.New("windows only") }

// mac/linux: symlink to this binary. main() sees the name and runs the cli
func InstallCLI() error {
	self, err := selfPath()
	if err != nil {
		return err
	}

	// without write access the remove fails quietly and symlink says "exists",
	// so exists counts as a permission problem too
	os.Remove(cliLink)
	err = os.Symlink(self, cliLink)
	if err == nil || !errors.Is(err, os.ErrPermission) && !os.IsNotExist(err) && !os.IsExist(err) {
		return err
	}

	// /usr/local/bin is usually root-owned on apple silicon. same trick vs code
	// uses for its `code` command - the system password prompt
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("no permission for %s - run: sudo ln -sf %s %s", cliLink, shq(self), cliLink)
	}
	sh := fmt.Sprintf("mkdir -p /usr/local/bin && ln -sf %s %s", shq(self), cliLink)
	script := fmt.Sprintf("do shell script %q with administrator privileges", sh)
	out, err := exec.Command("osascript", "-e", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}

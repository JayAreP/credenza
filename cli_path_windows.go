package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// credenzacli.exe ships next to Credenza.exe, so "installed" means that folder is
// on the user or system PATH. read it from the registry - this process's own PATH
// is whatever it inherited at launch (from setup, say) and goes stale
func GetCLIStatus() CLIStatus {
	self, err := selfPath()
	if err != nil {
		return CLIStatus{Note: err.Error()}
	}
	dir := filepath.Dir(self)
	cli := filepath.Join(dir, "credenzacli.exe")
	st := CLIStatus{Path: cli, CanInstall: true}

	// if _, err := os.Stat(cli); err != nil {
	// 	st.CanInstall = false
	// 	st.Note = "credenzacli.exe isn't next to Credenza.exe - reinstall with the setup exe"
	// 	return st
	// }
	st.Version = cliVersion(cli)
	st.Outdated = st.Version == "" || cliOutdated(st.Version)
	st.AutoUpdate = st.Outdated && dirWritable(dir)

	if pathHas(userPath(), dir) || pathHas(systemPath(), dir) {
		st.Installed = true
	} else {
		st.Note = "not on PATH yet"
	}
	// an older install earlier on PATH wins over ours
	if first := firstOnPath("credenzacli.exe"); first != "" && normDir(first) != normDir(cli) {
		st.Note = "PATH finds a different copy first: " + first
	}
	return st
}

// system PATH comes before user PATH, same as a new console sees it
func firstOnPath(exe string) string {
	for _, p := range strings.Split(systemPath()+";"+userPath(), ";") {
		if p = strings.Trim(strings.TrimSpace(p), `"`); p == "" {
			continue
		}
		if x, err := registry.ExpandString(p); err == nil {
			p = x
		}
		full := filepath.Join(p, exe)
		if _, err := os.Stat(full); err == nil {
			return full
		}
	}
	return ""
}

func dirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".credenza-*")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

func UpdateCLI() error {
	self, err := selfPath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(self)
	if dirWritable(dir) {
		return writeCLI()
	}

	// Program Files, needs the uac prompt
	ps := fmt.Sprintf("$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath %s -ArgumentList %s -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
		psq(self), psq(writeCLIArg))
	cmd := exec.Command("powershell.exe", "-NoProfile", "-Command", ps)
	hideWindow(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return errors.New(msg)
		}
		return fmt.Errorf("couldn't write credenzacli.exe in %s", dir)
	}
	return nil
}

// Same code in both exes, only the PE subsystem differs. So the cli is a copy of
// this exe marked as a console program.
func writeCLI() error {
	self, err := selfPath()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if err := markConsole(raw); err != nil {
		return err
	}

	cli := filepath.Join(filepath.Dir(self), "credenzacli.exe")
	tmp, old := cli+".new", cli+".old"
	if err := os.WriteFile(tmp, raw, 0o755); err != nil {
		return err
	}
	// windows won't overwrite a running exe but it will rename one
	os.Remove(old)
	if err := os.Rename(cli, old); err != nil && !os.IsNotExist(err) {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, cli); err != nil {
		os.Rename(old, cli)
		return err
	}
	os.Remove(old) // stays if a session is still open, goes next time
	return nil
}

func markConsole(raw []byte) error {
	const gui, console = 2, 3
	if len(raw) < 0x40 {
		return errors.New("not an exe")
	}
	pe := int(binary.LittleEndian.Uint32(raw[0x3c:]))
	// signature 4, file header 20, subsystem is 68 into the optional header
	at := pe + 4 + 20 + 68
	if at+2 > len(raw) || string(raw[pe:pe+4]) != "PE\x00\x00" {
		return errors.New("not an exe")
	}
	if s := binary.LittleEndian.Uint16(raw[at:]); s != gui && s != console {
		return fmt.Errorf("unexpected exe subsystem %d", s)
	}
	binary.LittleEndian.PutUint16(raw[at:], console)
	return nil
}

// same thing the installer's "Add credenzacli to PATH" task does: append the app
// folder to the user PATH, then tell explorer so new consoles pick it up
func InstallCLI() error {
	self, err := selfPath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(self)

	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	cur, _, err := k.GetStringValue("Path")
	if err != nil && err != registry.ErrNotExist {
		return err
	}
	if pathHas(cur, dir) {
		return nil
	}
	next := dir
	if cur = strings.TrimRight(cur, ";"); cur != "" {
		next = cur + ";" + dir
	}
	// expand_sz so %USERPROFILE% style entries already in there keep working
	if err := k.SetExpandStringValue("Path", next); err != nil {
		return err
	}
	broadcastEnvChange()
	return nil
}

func userPath() string {
	return regPath(registry.CURRENT_USER, `Environment`)
}

func systemPath() string {
	return regPath(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`)
}

func regPath(root registry.Key, sub string) string {
	k, err := registry.OpenKey(root, sub, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("Path")
	return v
}

func pathHas(list, dir string) bool {
	want := normDir(dir)
	for _, p := range strings.Split(list, ";") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if x, err := registry.ExpandString(p); err == nil {
			p = x
		}
		if normDir(p) == want {
			return true
		}
	}
	return false
}

func normDir(p string) string {
	return strings.ToLower(strings.TrimRight(filepath.Clean(strings.Trim(p, `"`)), `\`))
}

// WM_SETTINGCHANGE "Environment" - otherwise explorer hands new consoles the old PATH
func broadcastEnvChange() {
	const hwndBroadcast, wmSettingChange, smtoAbortIfHung = 0xffff, 0x001A, 0x0002
	env, _ := syscall.UTF16PtrFromString("Environment")
	var res uintptr
	windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW").Call(
		hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(env)),
		smtoAbortIfHung, 5000, uintptr(unsafe.Pointer(&res)))
}

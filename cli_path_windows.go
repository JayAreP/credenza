package main

import (
	"os"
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

	if _, err := os.Stat(cli); err != nil {
		st.CanInstall = false
		st.Note = "credenzacli.exe isn't next to Credenza.exe - reinstall with the setup exe"
		return st
	}
	if pathHas(userPath(), dir) || pathHas(systemPath(), dir) {
		st.Installed = true
	} else {
		st.Note = "not on PATH yet"
	}
	return st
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

package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed tools.json
var toolsJSON []byte

// The tool list is data so adding one is an edit, not a release.
type Tool struct {
	ID         string   `json:"id"`
	Label      string   `json:"label"`
	Group      string   `json:"group"`
	UsedFor    string   `json:"usedFor"`
	Kind       string   `json:"kind"` // cli | ps | psmodule
	OS         []string `json:"os"`   // empty = everywhere
	Probe      []string `json:"probe"`
	MinVersion string   `json:"minVersion"`
	// per os like install/update. checked with the same tool that installs it
	Latest  map[string]latestSource `json:"latest"`
	Install map[string]string       `json:"install"`
	Update  map[string]string       `json:"update"`
}

// where to look up the newest release. one of these is set
type latestSource struct {
	GitHub    string `json:"github"`
	PSGallery string `json:"psgallery"`
	Brew      string `json:"brew"`
	Cask      bool   `json:"cask"`
	Winget    string `json:"winget"`
	URL       string `json:"url"`
	Match     string `json:"match"`
}

type ToolStatus struct {
	Tool
	Found      bool   `json:"found"`
	Version    string `json:"version"`
	Stale      bool   `json:"stale"` // below minVersion, things will break
	LatestVer  string `json:"latestVer"`
	Outdated   bool   `json:"outdated"` // works, but there's a newer one
	InstallCmd string `json:"installCmd"`
	UpdateCmd  string `json:"updateCmd"`
	// needs a real terminal (sudo, interactive installer)
	Interactive bool `json:"interactive"`
}

func loadTools() ([]Tool, error) {
	var t []Tool
	err := json.Unmarshal(toolsJSON, &t)
	return t, err
}

func (t Tool) cmdFor(m map[string]string) string {
	if c := m[runtime.GOOS]; c != "" {
		return c
	}
	return m["all"]
}

func findTool(id string) (Tool, error) {
	tools, err := loadTools()
	if err != nil {
		return Tool{}, err
	}
	for _, t := range tools {
		if t.ID == id {
			return t, nil
		}
	}
	return Tool{}, fmt.Errorf("unknown tool %q", id)
}

var versionRe = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)

// Probes and latest lookups all run at once - az and gcloud alone take a few
// seconds each to print a version.
func DetectTools() ([]ToolStatus, error) {
	tools, err := loadTools()
	if err != nil {
		return nil, err
	}

	out := []ToolStatus{}
	for _, t := range tools {
		if len(t.OS) > 0 && !slices.Contains(t.OS, runtime.GOOS) {
			continue
		}
		out = append(out, ToolStatus{Tool: t})
	}

	var wg sync.WaitGroup
	for i := range out {
		wg.Add(1)
		go func(st *ToolStatus) {
			defer wg.Done()
			detectOne(st)
		}(&out[i])
	}
	wg.Wait()
	return out, nil
}

func detectOne(st *ToolStatus) {
	t := st.Tool
	var raw string
	switch t.Kind {
	case "psmodule":
		raw = runPS("(Get-Module -ListAvailable " + t.ID + " | Sort-Object Version -Descending | Select-Object -First 1).Version.ToString()")
	case "ps":
		raw = runPS(t.Probe[0])
	default:
		if _, err := exec.LookPath(t.Probe[0]); err == nil {
			raw = runProbe(t.Probe)
		}
	}

	if v := versionRe.FindString(raw); v != "" {
		st.Found = true
		st.Version = v
		st.Stale = compareVersions(v, t.MinVersion) < 0
	}

	st.LatestVer = latestVersion(t)
	if st.Found && st.LatestVer != "" {
		st.Outdated = compareVersions(st.Version, st.LatestVer) < 0
	}

	st.InstallCmd = t.cmdFor(t.Install)
	st.UpdateCmd = t.cmdFor(t.Update)
	if st.UpdateCmd == "" {
		// Install-Module -Force just installs the newest side by side
		st.UpdateCmd = st.InstallCmd
	}
	cmd := st.InstallCmd
	if st.Found {
		cmd = st.UpdateCmd
	}
	st.Interactive = isInteractive(t, cmd)
}

// sudo wants a password and the homebrew installer wants Enter pressed
func isInteractive(t Tool, cmd string) bool {
	return strings.Contains(cmd, "sudo ") || t.ID == "brew" && strings.Contains(cmd, "install.sh") ||
		strings.Contains(cmd, "sdk.cloud.google.com")
}

func runProbe(argv []string) string {
	cmd := exec.Command(argv[0], argv[1:]...)
	hideWindow(cmd)
	done := make(chan struct{})
	var out []byte
	go func() {
		out, _ = cmd.CombinedOutput()
		close(done)
	}()
	select {
	case <-done:
		return string(out)
	case <-time.After(15 * time.Second):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return ""
	}
}

// pwsh, or windows powershell if that's all there is
func psExe() string {
	if _, err := exec.LookPath("pwsh"); err == nil {
		return "pwsh"
	}
	if runtime.GOOS == "windows" {
		return "powershell"
	}
	return ""
}

func runPS(script string) string {
	sh := psExe()
	if sh == "" {
		return ""
	}
	return runProbe([]string{sh, "-NoProfile", "-NonInteractive", "-Command", script})
}

// ---- latest versions ----

// GitHub allows 60 unauthenticated calls an hour, so don't re-ask on every Re-check
var latestCache = struct {
	sync.Mutex
	m map[string]cachedVer
}{m: map[string]cachedVer{}}

type cachedVer struct {
	v  string
	at time.Time
}

func latestVersion(t Tool) string {
	latestCache.Lock()
	c, ok := latestCache.m[t.ID]
	latestCache.Unlock()
	if ok && time.Since(c.at) < 30*time.Minute {
		return c.v
	}

	src, ok := t.Latest[runtime.GOOS]
	if !ok {
		src = t.Latest["all"]
	}
	v := fetchLatest(src)
	if v != "" {
		latestCache.Lock()
		latestCache.m[t.ID] = cachedVer{v, time.Now()}
		latestCache.Unlock()
	}
	return v
}

var (
	brewStableRe = regexp.MustCompile(`"stable":\s*"([^"]+)"`)
	brewCaskRe   = regexp.MustCompile(`"version":\s*"([^"]+)"`)
	wingetVerRe  = regexp.MustCompile(`(?m)^\s*Version:\s*(\S+)`)
)

// brew and winget get asked locally - what they report is what an upgrade
// will actually install
func fetchLatest(src latestSource) string {
	u, match := src.URL, src.Match
	switch {
	case src.Brew != "":
		flag := "--formula"
		re := brewStableRe
		if src.Cask {
			flag, re = "--cask", brewCaskRe
		}
		return firstVersion(re, runProbe([]string{"brew", "info", "--json=v2", flag, src.Brew}))
	case src.Winget != "":
		return firstVersion(wingetVerRe, runProbe([]string{"winget", "show", "--id", src.Winget, "--exact",
			"--accept-source-agreements", "--disable-interactivity"}))
	case src.GitHub != "":
		u = "https://api.github.com/repos/" + src.GitHub + "/releases/latest"
		match = `"tag_name":\s*"[^"\d]*(\d+\.\d+(?:\.\d+)?)`
	case src.PSGallery != "":
		q := url.Values{
			"$filter": {"Id eq '" + src.PSGallery + "' and IsLatestVersion"},
			"$select": {"Version"},
		}
		u = "https://www.powershellgallery.com/api/v2/Packages()?" + q.Encode()
		match = `<d:Version>(\d+\.\d+(?:\.\d+)?)`
	}
	if u == "" || match == "" {
		return ""
	}

	hc := &http.Client{Timeout: 10 * time.Second}
	r, err := hc.Get(u)
	if err != nil {
		return ""
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	m := regexp.MustCompile(match).FindSubmatch(body)
	if m == nil {
		return ""
	}
	return string(m[1])
}

func firstVersion(re *regexp.Regexp, out string) string {
	m := re.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return versionRe.FindString(m[1])
}

// ---- install / update ----

type InstallResult struct {
	Success bool   `json:"success"`
	Command string `json:"command"`
	Output  string `json:"output"`
	// true when it went to a terminal and we can't see how it ended
	InTerminal bool `json:"inTerminal"`
}

// Runs the tool's own install/update command. Non-interactive ones run here so
// a failure can be shown in the UI; sudo and friends go to a terminal.
func InstallTool(id, action string) (InstallResult, error) {
	t, err := findTool(id)
	if err != nil {
		return InstallResult{}, err
	}
	cmd := t.cmdFor(t.Install)
	if action == "update" && t.cmdFor(t.Update) != "" {
		cmd = t.cmdFor(t.Update)
	}
	if cmd == "" {
		return InstallResult{}, fmt.Errorf("no %s command for %s on %s", action, t.Label, runtime.GOOS)
	}
	res := InstallResult{Command: cmd}

	// windows runs everything through powershell anyway, posix only the modules
	usePS := runtime.GOOS == "windows" || t.Kind == "psmodule"
	if usePS && psExe() == "" {
		return res, errors.New("PowerShell 7 is needed first - install pwsh, then retry")
	}

	if isInteractive(t, cmd) {
		script, err := writeInstallScript(t, cmd, usePS)
		if err != nil {
			return res, err
		}
		res.InTerminal = true
		return res, LaunchTerminal(script)
	}

	var c *exec.Cmd
	if usePS {
		// stop on first error so a failed Install-Module actually exits non-zero
		c = exec.Command(psExe(), "-NoProfile", "-NonInteractive", "-Command",
			"$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; "+wingetQuiet(cmd))
	} else {
		c = exec.Command("/bin/sh", "-c", cmd)
	}
	hideWindow(c)
	// no stdin - anything that wants to prompt fails instead of hanging forever
	c.Stdin = nil
	c.Env = append(os.Environ(), "HOMEBREW_NO_ENV_HINTS=1", "NONINTERACTIVE=1")
	out, err := c.CombinedOutput()
	res.Output = cleanOutput(string(out))
	if err != nil {
		res.Output = strings.TrimSpace(res.Output + "\n\n" + err.Error())
		return res, nil
	}
	res.Success = true
	return res, nil
}

// winget stops to ask about source/package agreements with no tty
func wingetQuiet(cmd string) string {
	if !strings.HasPrefix(cmd, "winget ") {
		return cmd
	}
	return cmd + " --accept-source-agreements --accept-package-agreements --disable-interactivity"
}

func writeInstallScript(t Tool, cmd string, usePS bool) (string, error) {
	dir := filepath.Join(rootDir(), "tools")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		body := fmt.Sprintf("Write-Host %s -ForegroundColor DarkGray\n%s\nWrite-Host ''\nWrite-Host 'done - hit Re-check in Credenza'\n",
			psq("> "+cmd), cmd)
		p := filepath.Join(dir, t.ID+".ps1")
		return p, os.WriteFile(p, []byte(body), 0o600)
	}
	run := cmd
	if usePS {
		run = psExe() + " -NoProfile -Command " + shq(cmd)
	}
	body := fmt.Sprintf("#!/bin/sh\necho %s\n%s\necho\necho 'done - hit Re-check in Credenza'\n", shq("> "+cmd), run)
	p := filepath.Join(dir, t.ID+".sh")
	return p, os.WriteFile(p, []byte(body), 0o700)
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// winget and brew draw progress bars with \r - keep what each line ended as,
// and only the tail since the error is always at the bottom
func cleanOutput(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	var lines []string
	for _, ln := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if i := strings.LastIndex(ln, "\r"); i >= 0 {
			ln = ln[i+1:]
		}
		if strings.TrimSpace(ln) != "" {
			lines = append(lines, ln)
		}
	}
	if len(lines) > 60 {
		lines = lines[len(lines)-60:]
	}
	return strings.Join(lines, "\n")
}

func compareVersions(a, b string) int {
	pa, pb := parseVersion(a), parseVersion(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parseVersion(s string) [3]int {
	var v [3]int
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return v
	}
	for i := 0; i < 3; i++ {
		if m[i+1] != "" {
			n, _ := strconv.Atoi(strings.TrimSpace(m[i+1]))
			v[i] = n
		}
	}
	return v
}

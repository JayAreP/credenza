package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// Which shell the session lands in.
const (
	ShellNative = ""     // $SHELL on posix, cmd on windows
	ShellCLI    = "cli"  // same as native, it's what the UI saves
	ShellPwsh   = "pwsh" // force powershell, even on mac/linux
)

// cmd prompt colours, ansi codes
var ansiColor = map[string]string{"cyan": "36", "green": "32", "yellow": "33", "magenta": "35", "red": "31"}

// Build everything a session needs and return the script to hand the terminal.
//
// We generate a script instead of just setting env vars and spawning, because
// none of the default terminals reliably inherit an environment - gnome-terminal
// forwards to gnome-terminal-server, Windows Terminal hands off to an existing
// process, and Terminal.app takes no env from `open`. A script sidesteps all of it.
func WriteBootstrap(v *Vault, ctx *Context) (string, error) {
	// return writeBootstrapFor(v, ctx, ShellNative)
	return writeBootstrapFor(v, ctx, ctx.Shell)
}

// Same session, but the shell is pwsh regardless of platform.
func WriteBootstrapPwsh(v *Vault, ctx *Context) (string, error) {
	return writeBootstrapFor(v, ctx, ShellPwsh)
}

// Everything a session needs, short of the script. The app's own sign-in uses
// this too so it lands in exactly the same dirs and env as the terminal.
type session struct {
	cred *Credential
	dir  string
	env  map[string]string
	act  activation
}

func prepSession(v *Vault, ctx *Context) (*session, error) {
	cred, fields, err := v.CredentialFields(ctx.CredentialID)
	if err != nil {
		return nil, err
	}
	dir, err := prepContextDir(ctx.ID)
	if err != nil {
		return nil, err
	}

	env := redirectEnv(dir)
	env["CREDENZA_CONTEXT"] = ctx.Name
	for k, val := range envFor(cred, ctx, fields) {
		env[k] = val
	}

	act := activationFor(cred, ctx, fields, dir)
	for rel, content := range act.Files {
		if err := writeFile600(filepath.Join(dir, rel), content); err != nil {
			return nil, err
		}
	}

	if ctx.Strict {
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			return nil, err
		}
		env["HOME"] = home
		env["USERPROFILE"] = home
	}
	return &session{cred: cred, dir: dir, env: env, act: act}, nil
}

func writeBootstrapFor(v *Vault, ctx *Context, shell string) (string, error) {
	s, err := prepSession(v, ctx)
	if err != nil {
		return "", err
	}
	dir, env, act := s.dir, s.env, s.act

	if shell != ShellPwsh && runtime.GOOS != "windows" {
		return writePosixBootstrap(dir, ctx, env, act)
	}

	// cli on windows still auths from pwsh, then drops into cmd
	script, err := writePwshBootstrap(dir, ctx, env, act, shell != ShellPwsh)
	if err != nil || runtime.GOOS == "windows" {
		return script, err
	}
	// terminals on mac/linux run a script, they don't know what a .ps1 is - so
	// hand them a stub that execs pwsh against it
	return writePwshStub(dir, script)
}

// The posix side of the PowerShell button. Terminal.app and the linux emulators
// both just run an executable file, so that's what they get.
func writePwshStub(dir, script string) (string, error) {
	exe, err := exec.LookPath("pwsh")
	if err != nil {
		return "", errors.New("pwsh not found on PATH - install PowerShell 7")
	}
	// dot-source rather than -File, otherwise the prompt function dies with the
	// script's scope and the session comes up with no context marker
	body := fmt.Sprintf("#!/bin/sh\nexec %s -NoExit -Command %s\n",
		shq(exe), shq(". "+psq(script)))
	path := filepath.Join(dir, "pwsh.sh")
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		return "", err
	}
	return path, nil
}

// sorted so a regenerated script diffs cleanly
func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func writePosixBootstrap(dir string, ctx *Context, env map[string]string, act activation) (string, error) {
	shellDir := filepath.Join(dir, "shell")
	if err := os.MkdirAll(shellDir, 0o700); err != nil {
		return "", err
	}

	color := ctx.Color
	if color == "" {
		color = "cyan"
	}

	// rc files chain to the user's own so the session still feels like their shell.
	// prompt has to reflect a failed login - a shell that says [prod] while not
	// actually signed in is worse than no marker at all.
	// user rc can stomp our env (export AWS_PROFILE=... is the usual one) so
	// stash it before and put it back after. names only, no values in the file
	var stash, restore strings.Builder
	for _, k := range sortedKeys(env) {
		fmt.Fprintf(&stash, "_credenza_%s=\"$%s\"\n", k, k)
		fmt.Fprintf(&restore, "export %s=\"$_credenza_%s\"; unset _credenza_%s\n", k, k, k)
	}

	zrc := fmt.Sprintf(`%s[ -f "$HOME/.zshrc" ] && source "$HOME/.zshrc"
%sif [ "$CREDENZA_AUTH" = failed ]; then
  PROMPT='%%F{red}[%s: NOT AUTHED]%%f '$PROMPT
else
  PROMPT='%%F{%s}[%s]%%f '$PROMPT
fi
`, stash.String(), restore.String(), ctx.Name, color, ctx.Name)
	if err := writeFile600(filepath.Join(shellDir, ".zshrc"), zrc); err != nil {
		return "", err
	}
	brc := fmt.Sprintf(`%s[ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"
%sif [ "$CREDENZA_AUTH" = failed ]; then
  PS1='[%s: NOT AUTHED] '$PS1
else
  PS1='[%s] '$PS1
fi
`, stash.String(), restore.String(), ctx.Name, ctx.Name)
	if err := writeFile600(filepath.Join(shellDir, "bashrc"), brc); err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# credenza session: %s\n", ctx.Name)
	b.WriteString("# generated on launch - edits get overwritten\n\n")
	fmt.Fprintf(&b, "printf '\\033]0;Credenza: %s\\007'\n\n", ctx.Name)

	for _, k := range sortedKeys(env) {
		fmt.Fprintf(&b, "export %s=%s\n", k, shq(env[k]))
	}

	// Every step has to succeed or the session is not authed. Bailing out of the
	// function stops the follow-on commands producing confusing secondary errors.
	// Output goes to a log - the CLIs dump enormous tracebacks and they bury the
	// one line that actually says what went wrong.
	b.WriteString("\nCREDENZA_AUTH=ok\n")
	if len(act.Posix) > 0 || act.Login != nil {
		fmt.Fprintf(&b, "CREDENZA_LOG=%s\n", shq(filepath.Join(dir, "activation.log")))
		b.WriteString(": > \"$CREDENZA_LOG\"\n\n")
		b.WriteString("credenza_auth() {\n")
		// cached session first. sign-in output stays on the terminal, it has the
		// url and code you need
		if act.Login != nil {
			fmt.Fprintf(&b, "  if ! %s >/dev/null 2>&1; then\n", shJoin(act.Probe))
			b.WriteString("    echo 'credenza: not signed in, starting sign-in' >&2\n")
			fmt.Fprintf(&b, "    %s || return 1\n  fi\n", shJoin(act.Login))
		}
		for _, line := range act.Posix {
			fmt.Fprintf(&b, "  %s >>\"$CREDENZA_LOG\" 2>&1 || return 1\n", line)
		}
		b.WriteString("  return 0\n}\n\n")
		fmt.Fprintf(&b, "echo 'credenza: authenticating %s...' >&2\n", ctx.Name)
		b.WriteString("if ! credenza_auth; then\n  CREDENZA_AUTH=failed\n")
		fmt.Fprintf(&b, "  printf '\\033[1;31m\\ncredenza: AUTH FAILED - this shell is NOT signed in to %s\\033[0m\\n' >&2\n", ctx.Name)
		b.WriteString("  grep -E '^(ERROR|AADSTS)' \"$CREDENZA_LOG\" | head -3 >&2\n")
		b.WriteString("  echo \"full log: $CREDENZA_LOG\" >&2\n  echo >&2\n")
		b.WriteString("fi\nexport CREDENZA_LOG\n")
	}
	b.WriteString("export CREDENZA_AUTH\n")

	// hand off to the user's shell, keeping their rc plus our prompt
	b.WriteString("\ncase \"${SHELL##*/}\" in\n")
	fmt.Fprintf(&b, "  zsh)  export ZDOTDIR=%s; exec zsh -i ;;\n", shq(shellDir))
	fmt.Fprintf(&b, "  bash) exec bash --rcfile %s -i ;;\n", shq(filepath.Join(shellDir, "bashrc")))
	b.WriteString("  *)    exec \"${SHELL:-/bin/sh}\" -i ;;\nesac\n")

	path := filepath.Join(dir, "bootstrap.sh")
	if err := os.WriteFile(path, []byte(b.String()), 0o700); err != nil {
		return "", err
	}
	return path, nil
}

func writePwshBootstrap(dir string, ctx *Context, env map[string]string, act activation, toCmd bool) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "# credenza session: %s\n", ctx.Name)
	b.WriteString("# generated on launch - edits get overwritten\n\n")
	fmt.Fprintf(&b, "$Host.UI.RawUI.WindowTitle = %s\n\n", psq("Credenza: "+ctx.Name))

	for _, k := range sortedKeys(env) {
		fmt.Fprintf(&b, "$env:%s = %s\n", k, psq(env[k]))
	}

	b.WriteString("\n$env:CREDENZA_AUTH = 'ok'\n")
	if len(act.Pwsh) > 0 || act.Login != nil {
		fmt.Fprintf(&b, "$env:CREDENZA_LOG = %s\n", psq(filepath.Join(dir, "activation.log")))
		b.WriteString("Remove-Item $env:CREDENZA_LOG -ErrorAction SilentlyContinue\n")
		fmt.Fprintf(&b, "Write-Host 'credenza: authenticating %s...' -ForegroundColor DarkGray\n", ctx.Name)
		b.WriteString("try {\n")
		if act.Login != nil {
			fmt.Fprintf(&b, "  %s *> $null\n  if ($LASTEXITCODE -ne 0) {\n", psJoin(act.Probe))
			b.WriteString("    Write-Host 'credenza: not signed in, starting sign-in' -ForegroundColor DarkGray\n")
			fmt.Fprintf(&b, "    %s\n    if ($LASTEXITCODE -ne 0) { throw }\n  }\n", psJoin(act.Login))
		}
		for _, line := range act.Pwsh {
			fmt.Fprintf(&b, "  %s *>> $env:CREDENZA_LOG\n  if ($LASTEXITCODE -ne 0) { throw }\n", line)
		}
		b.WriteString("} catch {\n  $env:CREDENZA_AUTH = 'failed'\n")
		fmt.Fprintf(&b, "  Write-Host \"credenza: AUTH FAILED - this shell is NOT signed in to %s\" -ForegroundColor Red\n", ctx.Name)
		b.WriteString("  Select-String -Path $env:CREDENZA_LOG -Pattern '^(ERROR|AADSTS)' -ErrorAction SilentlyContinue |\n")
		b.WriteString("    Select-Object -First 3 | ForEach-Object { Write-Host $_.Line -ForegroundColor Red }\n")
		b.WriteString("  Write-Host \"full log: $env:CREDENZA_LOG\"\n}\n")
	}

	// best effort, keeps a missing Az module from reading as an auth failure
	if len(act.PwshBest) > 0 && !toCmd {
		// Get-Command guard, otherwise a machine with no Az module prints a red
		// "term not recognized" on every launch
		b.WriteString("\nif ($env:CREDENZA_AUTH -eq 'ok' -and (Get-Command Connect-AzAccount -ErrorAction SilentlyContinue)) {\n")
		for _, line := range act.PwshBest {
			fmt.Fprintf(&b, "  %s\n", line)
		}
		b.WriteString("}\n")
	}

	// cmd inherits the env from here. -NoExit is on the pwsh command line so
	// exit hard once cmd closes or the user lands back in pwsh
	if toCmd {
		code := ansiColor[ctx.Color]
		if code == "" {
			code = "36"
		}
		fmt.Fprintf(&b, "\nif ($env:CREDENZA_AUTH -eq 'failed') { $env:PROMPT = %s }\nelse { $env:PROMPT = %s }\n",
			psq("$E[31m["+ctx.Name+": NOT AUTHED]$E[0m $P$G"),
			psq("$E["+code+"m["+ctx.Name+"]$E[0m $P$G"))
		b.WriteString("& cmd.exe /k\n[Environment]::Exit(0)\n")
		path := filepath.Join(dir, "bootstrap.ps1")
		return path, os.WriteFile(path, []byte(b.String()), 0o600)
	}

	color := ctx.Color
	if color == "" {
		color = "Cyan"
	}
	fmt.Fprintf(&b, `
function global:prompt {
  if ($env:CREDENZA_AUTH -eq 'failed') {
    Write-Host ('[%s: NOT AUTHED] ') -NoNewline -ForegroundColor Red
  } else {
    Write-Host ('[%s] ') -NoNewline -ForegroundColor %s
  }
  "$(Get-Location)> "
}
`, ctx.Name, ctx.Name, color)

	path := filepath.Join(dir, "bootstrap.ps1")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// argv back into a command line, quoting only what needs it
var plainArg = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func shJoin(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if plainArg.MatchString(a) {
			out[i] = a
		} else {
			out[i] = shq(a)
		}
	}
	return strings.Join(out, " ")
}

func psJoin(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if plainArg.MatchString(a) {
			out[i] = a
		} else {
			out[i] = psq(a)
		}
	}
	return strings.Join(out, " ")
}

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"
)

const cliUsage = `credenzacli - sign this terminal in to a Credenza context

  credenzacli context NAME   start a signed-in session for NAME in this terminal
  credenzacli ls             list contexts
  credenzacli version

Credentials, contexts and tooling are managed in the Credenza app.
`

// Deliberately small. Anything that adds or changes stored state is UI only.
func runCLI(args []string) int {
	if len(args) == 0 {
		fmt.Print(cliUsage)
		return 0
	}

	var err error
	switch args[0] {
	case "context", "ctx":
		if len(args) < 2 {
			err = errors.New("need a context name - credenzacli ls shows them")
			break
		}
		// unquoted names with spaces still work: credenzacli context FDP PS
		err = cliContext(strings.Join(args[1:], " "))
	case "ls", "list":
		err = cliList()
	case "version", "--version", "-v":
		fmt.Println("credenzacli", buildVersion)
	case "help", "--help", "-h":
		fmt.Print(cliUsage)
	default:
		fmt.Print(cliUsage)
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func step(f string, a ...any) { fmt.Printf("> "+f+"\n", a...) }

// keystore first, passphrase on the tty if the vault was made with one. never
// from a flag or env var
func cliVault() (*Vault, error) {
	step("opening vault %s", vaultPath())
	v, err := OpenVault("")
	if err == nil {
		return v, nil
	}
	if !strings.Contains(err.Error(), "passphrase") {
		return nil, err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, errors.New("vault is passphrase-protected and there's no terminal to ask on")
	}
	fmt.Print("  vault passphrase: ")
	pass, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return nil, err
	}
	return OpenVault(string(pass))
}

// exact id or name first, then case-insensitive. more than one hit is an error
func findContextLoose(v *Vault, ref string) (*Context, error) {
	if c, err := v.FindContext(ref); err == nil {
		return c, nil
	}
	var hits []Context
	for _, c := range v.ListContexts() {
		if strings.EqualFold(c.Name, ref) {
			hits = append(hits, c)
		}
	}
	switch len(hits) {
	case 0:
		return nil, fmt.Errorf("no context named %q - credenzacli ls shows them", ref)
	case 1:
		return &hits[0], nil
	}
	names := []string{}
	for _, h := range hits {
		names = append(names, h.Name+" ("+h.ID+")")
	}
	return nil, fmt.Errorf("%q matches more than one context: %s - use the id", ref, strings.Join(names, ", "))
}

func cliContext(ref string) error {
	v, err := cliVault()
	if err != nil {
		return err
	}
	ctx, err := findContextLoose(v, ref)
	if err != nil {
		return err
	}
	cred, _, err := v.CredentialFields(ctx.CredentialID)
	if err != nil {
		return err
	}

	kind := "service principal"
	if cred.Kind == KindUser {
		kind = "user principal"
	}
	step("context %s -> %s (%s, %s)", ctx.Name, cred.Name, providerLabel(cred.Provider), kind)
	if t := contextTarget(ctx); t != "" {
		step("target %s", t)
	}
	step("shell %s", shellLabelFor(ctx.Shell))
	if ctx.Strict {
		step("strict isolation, HOME moves to the context dir")
	}

	step("writing bootstrap")
	script, err := WriteBootstrap(v, ctx)
	if err != nil {
		return err
	}
	step("  %s", script)

	// if err := LaunchTerminal(script); err != nil {
	// 	return err
	// }
	// step("done - sign-in runs in the new window")
	step("starting %s in this terminal - exit to come back", shellLabelFor(ctx.Shell))
	fmt.Println()
	return RunInPlace(script)
}

func cliList() error {
	v, err := cliVault()
	if err != nil {
		return err
	}
	return printContexts(v)
}

func printContexts(v *Vault) error {
	list := v.ListContexts()
	if len(list) == 0 {
		fmt.Println("no contexts yet - add them in the Credenza app")
		return nil
	}
	fmt.Println()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tCLOUD\tCREDENTIAL\tTARGET\tSHELL")
	for _, c := range list {
		cloud, credName := "?", "?"
		if cred, _, err := v.CredentialFields(c.CredentialID); err == nil {
			cloud, credName = providerLabel(cred.Provider), cred.Name
		}
		t := contextTarget(&c)
		if t == "" {
			t = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.Name, cloud, credName, t, shellLabelFor(c.Shell))
	}
	return w.Flush()
}

func providerLabel(id string) string {
	if p, ok := providers[id]; ok {
		return p.Label
	}
	return id
}

func contextTarget(c *Context) string {
	for _, t := range []string{c.Subscription, c.Project, c.RoleARN, c.Region} {
		if t != "" {
			return t
		}
	}
	return ""
}

func shellLabelFor(s string) string {
	if s == ShellPwsh {
		return "PowerShell"
	}
	return "CLI"
}

// ---- putting credenzacli on PATH, driven from the Tools tab ----

type CLIStatus struct {
	Installed  bool   `json:"installed"`
	Path       string `json:"path"`
	Note       string `json:"note"`
	CanInstall bool   `json:"canInstall"`
}

const cliLink = "/usr/local/bin/credenzacli"

func selfPath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

func GetCLIStatus() CLIStatus {
	// windows: the installer drops credenzacli.exe next to the app and adds it to PATH
	if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("credenzacli.exe"); err == nil {
			return CLIStatus{Installed: true, Path: p}
		}
		return CLIStatus{Note: "the installer adds it to PATH - rerun setup with that option ticked"}
	}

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
	default:
		st.Installed = true
	}
	return st
}

// mac/linux: symlink to this binary. main() sees the name and runs the cli
func InstallCLI() error {
	if runtime.GOOS == "windows" {
		return errors.New("on windows the installer puts credenzacli on PATH")
	}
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

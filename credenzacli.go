package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"
)

const cliUsage = `credenzacli - sign this terminal in to a Credenza context

  credenzacli context NAME   start a signed-in session for NAME in this terminal
  credenzacli ls             list contexts
  credenzacli dump NAME      print a context or credential, secrets in clear text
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
	case "dump":
		if len(args) < 2 {
			err = errors.New("need a context or credential name")
			break
		}
		err = cliDump(strings.Join(args[1:], " "))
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
	pass, err := askPassword("vault passphrase")
	if err != nil {
		return nil, err
	}
	return OpenVault(pass)
}

// prompt goes to stderr so it still shows when stdout is redirected
func askPassword(what string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", fmt.Errorf("%s needed and there's no terminal to ask on", what)
	}
	fmt.Fprintf(os.Stderr, "  %s: ", what)
	pass, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(pass), err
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

func cliDump(ref string) error {
	v, err := cliVault()
	if err != nil {
		return err
	}
	pass := ""
	if v.LockSet() && !v.file.ResetLock {
		if pass, err = askPassword("secrets password"); err != nil {
			return err
		}
	}
	if err := v.CheckLock(pass); err != nil {
		return err
	}
	return dumpAccount(os.Stdout, v, ref)
}

// context name first, then credential. secrets come out in clear text
func dumpAccount(out io.Writer, v *Vault, ref string) error {
	credID := ""
	ctx, ctxErr := findContextLoose(v, ref)
	if ctxErr == nil {
		credID = ctx.CredentialID
	} else {
		id, err := findCredentialID(v, ref)
		if err != nil {
			return err
		}
		if id == "" {
			return fmt.Errorf("%w (no credential by that name either)", ctxErr)
		}
		credID = id
	}

	cred, fields, err := v.CredentialFields(credID)
	if err != nil {
		return err
	}
	row := func(k, val string) {
		if val != "" {
			fmt.Fprintf(out, "%s: %s\n", k, val)
		}
	}

	fmt.Fprintln(out)
	if ctx != nil {
		row("context", ctx.Name)
		row("context_id", ctx.ID)
		row("subscription", ctx.Subscription)
		row("project", ctx.Project)
		row("region", ctx.Region)
		row("role_arn", ctx.RoleARN)
		row("external_id", ctx.ExternalID)
		row("sso_account", ctx.SSOAccountID)
		row("sso_role", ctx.SSORoleName)
		fmt.Fprintln(out)
	}
	row("credential", cred.Name)
	row("credential_id", cred.ID)
	row("provider", cred.Provider)
	row("kind", cred.Kind)
	for _, k := range sortedKeys(fields) {
		row(k, fields[k])
	}
	return nil
}

// blank when nothing matches
func findCredentialID(v *Vault, ref string) (string, error) {
	var exact, loose []string
	for _, c := range v.ListCredentials() {
		if c.ID == ref {
			return c.ID, nil
		}
		if c.Name == ref {
			exact = append(exact, c.ID)
		}
		if strings.EqualFold(c.Name, ref) {
			loose = append(loose, c.ID)
		}
	}
	hits := exact
	if len(hits) == 0 {
		hits = loose
	}
	switch len(hits) {
	case 0:
		return "", nil
	case 1:
		return hits[0], nil
	}
	return "", fmt.Errorf("%q matches more than one credential: %s - use the id", ref, strings.Join(hits, ", "))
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
	Version    string `json:"version"`
	Outdated   bool   `json:"outdated"`
	// update won't need an admin prompt, so the Tools tab just does it
	AutoUpdate bool `json:"autoUpdate"`
}

// what a credenzacli on disk says it is, blank if it won't run
func cliVersion(path string) string {
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	v, ok := strings.CutPrefix(strings.TrimSpace(runProbe([]string{path, "version"})), "credenzacli ")
	if !ok {
		return ""
	}
	return v
}

// current means same stamp as the app. dev builds have no stamp to compare
func cliOutdated(version string) bool {
	return buildVersion != "dev" && version != buildVersion
}

func selfPath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

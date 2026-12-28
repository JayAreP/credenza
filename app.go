package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// Everything the frontend can call. Wails binds the exported methods.
type App struct {
	ctx context.Context
	v   *Vault
}

func NewApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	// try the keystore straight away - on mac/windows this just works and the
	// user never sees an unlock screen
	if v, err := OpenVault(""); err == nil {
		a.v = v
	}
}

type Status struct {
	Exists   bool   `json:"exists"`
	Unlocked bool   `json:"unlocked"`
	Message  string `json:"message"`
}

func (a *App) Status() Status {
	if a.v != nil {
		return Status{Exists: true, Unlocked: true}
	}
	if _, err := os.Stat(vaultPath()); err != nil {
		return Status{}
	}
	// vault is there but wouldn't open on its own - passphrase mode
	return Status{Exists: true, Message: "vault needs a passphrase"}
}

func (a *App) InitVault(passphrase string) error {
	v, err := InitVault(passphrase)
	if err != nil {
		return err
	}
	a.v = v
	return nil
}

func (a *App) Unlock(passphrase string) error {
	v, err := OpenVault(passphrase)
	if err != nil {
		return err
	}
	a.v = v
	return nil
}

func (a *App) vault() (*Vault, error) {
	if a.v == nil {
		return nil, errors.New("vault is locked")
	}
	return a.v, nil
}

func (a *App) Providers() []Provider {
	out := []Provider{}
	for _, id := range []string{"azurerm", "aws", "google", "kubernetes"} {
		out = append(out, providers[id])
	}
	return out
}

func (a *App) Credentials() ([]Credential, error) {
	v, err := a.vault()
	if err != nil {
		return nil, err
	}
	return v.ListCredentials(), nil
}

func (a *App) AddCredential(name, provider, kind string, fields map[string]string) error {
	v, err := a.vault()
	if err != nil {
		return err
	}
	_, err = v.PutCredential(name, provider, kind, fields)
	return err
}

func (a *App) UpdateCredential(id, name string, fields map[string]string) error {
	v, err := a.vault()
	if err != nil {
		return err
	}
	_, err = v.UpdateCredential(id, name, fields)
	return err
}

// Non-secret values only - enough to prefill the edit form without ever handing
// a stored secret back to the UI.
func (a *App) CredentialFields(id string) (map[string]string, error) {
	v, err := a.vault()
	if err != nil {
		return nil, err
	}
	return v.PlainFields(id)
}

// Real auth against the provider. Secrets stay on the Go side.
func (a *App) TestCredential(id string) (TestResult, error) {
	v, err := a.vault()
	if err != nil {
		return TestResult{}, err
	}
	return TestCredential(v, id), nil
}

func (a *App) DeleteCredential(id string) error {
	v, err := a.vault()
	if err != nil {
		return err
	}
	return v.DeleteCredential(id)
}

// Shape of the import file. Keeps secrets out of the UI and out of shell history.
type credImport struct {
	Name     string            `json:"name"`
	Provider string            `json:"provider"`
	Kind     string            `json:"kind"`
	Fields   map[string]string `json:"fields"`
}

// Native file picker -> vault. Nothing is echoed back to the UI.
func (a *App) ImportCredentialFile() (string, error) {
	v, err := a.vault()
	if err != nil {
		return "", err
	}
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title:   "Import credential JSON",
		Filters: []wruntime.FileFilter{{DisplayName: "JSON", Pattern: "*.json"}},
	})
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", nil
	}
	return importCredFile(v, path)
}

func importCredFile(v *Vault, path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var ci credImport
	if err := json.Unmarshal(raw, &ci); err != nil {
		return "", err
	}
	if ci.Kind == "" {
		ci.Kind = KindService
	}
	c, err := v.PutCredential(ci.Name, ci.Provider, ci.Kind, ci.Fields)
	if err != nil {
		return "", err
	}
	return c.Name, nil
}

func (a *App) Contexts() ([]Context, error) {
	v, err := a.vault()
	if err != nil {
		return nil, err
	}
	return v.ListContexts(), nil
}

func (a *App) SaveContext(c Context) error {
	v, err := a.vault()
	if err != nil {
		return err
	}
	_, err = v.PutContext(c)
	return err
}

func (a *App) DeleteContext(id string) error {
	v, err := a.vault()
	if err != nil {
		return err
	}
	return v.DeleteContext(id)
}

func (a *App) PurgeContext(id string) error {
	v, err := a.vault()
	if err != nil {
		return err
	}
	return v.PurgeContext(id)
}

// Write the bootstrap and hand it to the OS terminal.
func (a *App) Launch(id string) error {
	v, err := a.vault()
	if err != nil {
		return err
	}
	ctx, err := v.FindContext(id)
	if err != nil {
		return err
	}
	script, err := WriteBootstrap(v, ctx)
	if err != nil {
		return err
	}
	return LaunchTerminal(script)
}

// Write the script but don't open anything - lets you read what a context will
// do before trusting it.
func (a *App) PreviewContext(id, lockPass string) (string, error) {
	v, err := a.vault()
	if err != nil {
		return "", err
	}
	if err := v.CheckLock(lockPass); err != nil {
		return "", err
	}
	ctx, err := v.FindContext(id)
	if err != nil {
		return "", err
	}
	script, err := WriteBootstrap(v, ctx)
	if err != nil {
		return "", err
	}
	// pwsh on mac/linux returns the exec stub, show the real script
	if filepath.Base(script) == "pwsh.sh" {
		script = filepath.Join(filepath.Dir(script), "bootstrap.ps1")
	}
	body, err := os.ReadFile(script)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func (a *App) Doctor() ([]ToolStatus, error) { return DetectTools() }

// action is install or update. commands only ever come from the embedded tools.json
func (a *App) InstallTool(id, action string) (InstallResult, error) { return InstallTool(id, action) }

func (a *App) VaultLocation() string { return vaultPath() }

// set by the build scripts via -ldflags, yyyyMMdd-HHmmss
var buildVersion = "dev"

func (a *App) Version() string { return buildVersion }

func (a *App) CLIStatus() CLIStatus { return GetCLIStatus() }

func (a *App) InstallCLI() error { return InstallCLI() }

func (a *App) UpdateCLI() error { return UpdateCLI() }

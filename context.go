package main

import (
	"os"
	"path/filepath"
)

const (
	KindService = "service"
	KindUser    = "user"
)

// Who you are. Service principals carry secret material; user principals carry
// nothing but a hint - their token cache is the artifact and it lives in the
// context dir.
type Credential struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Kind     string `json:"kind"`
}

// Where you land. Split from the credential so one principal can serve many
// subscriptions/accounts/projects without duplicating secrets.
type Context struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	CredentialID string `json:"credentialId"`
	Subscription string `json:"subscription,omitempty"`
	Project      string `json:"project,omitempty"`
	Region       string `json:"region,omitempty"`
	RoleARN      string `json:"roleArn,omitempty"`
	ExternalID   string `json:"externalId,omitempty"`
	// aws sso user principals land in one account + permission set
	SSOAccountID string `json:"ssoAccount,omitempty"`
	SSORoleName  string `json:"ssoRole,omitempty"`
	Color        string `json:"color,omitempty"`
	// "cli" (or blank) or "pwsh"
	Shell string `json:"shell,omitempty"`

	// Also override HOME/USERPROFILE. Total isolation, but costs dotfiles and
	// ssh keys inside the session.
	Strict bool `json:"strict,omitempty"`
}

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return h
}

// Vault and context dirs live outside any cloud-synced folder by default.
func rootDir() string {
	if v := os.Getenv("CREDENZA_HOME"); v != "" {
		return v
	}
	return filepath.Join(homeDir(), ".credenza")
}

func vaultPath() string { return filepath.Join(rootDir(), "vault.json") }

func contextDir(id string) string { return filepath.Join(rootDir(), "contexts", id) }

// The redirects that make the whole thing work. Own subdirs rather than .azure /
// .Azure so the linux case-sensitivity difference never comes up.
func redirectEnv(ctxDir string) map[string]string {
	return map[string]string{
		"AZURE_CONFIG_DIR":            filepath.Join(ctxDir, "azure"),
		"AWS_CONFIG_FILE":             filepath.Join(ctxDir, "aws", "config"),
		"AWS_SHARED_CREDENTIALS_FILE": filepath.Join(ctxDir, "aws", "credentials"),
		"CLOUDSDK_CONFIG":             filepath.Join(ctxDir, "gcloud"),
		"KUBECONFIG":                  filepath.Join(ctxDir, "kube", "config"),
	}
}

func prepContextDir(id string) (string, error) {
	dir := contextDir(id)
	for _, sub := range []string{"azure", "aws", "gcloud", "kube"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return "", err
		}
	}
	return dir, nil
}

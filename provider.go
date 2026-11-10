package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

type FieldDef struct {
	Name      string `json:"name"`
	Label     string `json:"label"`
	Sensitive bool   `json:"sensitive"`
	Optional  bool   `json:"optional"`
}

type Provider struct {
	ID     string     `json:"id"`
	Label  string     `json:"label"`
	Fields []FieldDef `json:"fields"`
}

// Same four Anvil models. Sensitivity is declared here rather than guessed from
// the field name the way Anvil does it.
var providers = map[string]Provider{
	"azurerm": {
		ID: "azurerm", Label: "Azure",
		Fields: []FieldDef{
			{Name: "tenant_id", Label: "Tenant ID"},
			{Name: "client_id", Label: "Client ID", Optional: true},
			{Name: "client_secret", Label: "Client Secret", Sensitive: true, Optional: true},
			{Name: "client_certificate_path", Label: "Certificate Path", Optional: true},
		},
	},
	"aws": {
		ID: "aws", Label: "AWS",
		Fields: []FieldDef{
			{Name: "access_key_id", Label: "Access Key ID", Optional: true},
			{Name: "secret_access_key", Label: "Secret Access Key", Sensitive: true, Optional: true},
			{Name: "session_token", Label: "Session Token", Sensitive: true, Optional: true},
			{Name: "sso_start_url", Label: "SSO Start URL", Optional: true},
			{Name: "sso_region", Label: "SSO Region", Optional: true},
		},
	},
	"google": {
		ID: "google", Label: "Google Cloud",
		Fields: []FieldDef{
			{Name: "credentials", Label: "Service Account JSON", Sensitive: true, Optional: true},
		},
	},
	"kubernetes": {
		ID: "kubernetes", Label: "Kubernetes",
		Fields: []FieldDef{
			{Name: "host", Label: "API Server"},
			{Name: "token", Label: "Token", Sensitive: true},
			{Name: "cluster_ca_certificate", Label: "Cluster CA Cert", Optional: true},
		},
	},
}

func (p Provider) isSensitive(field string) bool {
	for _, f := range p.Fields {
		if f.Name == field {
			return f.Sensitive
		}
	}
	return false
}

// What the bootstrap does to bring a context up. Files get written by Go before
// launch (0600, keeps secrets out of the script where we can); the command lists
// go into the generated script.
type activation struct {
	Files map[string]string
	// required - if any of these fail the session is marked unauthenticated
	Posix []string
	Pwsh  []string
	// best effort - Az module may simply not be installed, which isn't a failure
	PwshBest []string
}

// Map credential fields to the env vars terraform providers read. This is Anvil's
// mapping, carried over as-is - it's the half that already worked.
func envFor(c *Credential, ctx *Context, f map[string]string) map[string]string {
	env := map[string]string{}
	add := func(k, v string) {
		if v != "" {
			env[k] = v
		}
	}

	switch c.Provider {
	case "azurerm":
		add("ARM_TENANT_ID", f["tenant_id"])
		add("ARM_CLIENT_ID", f["client_id"])
		add("ARM_CLIENT_SECRET", f["client_secret"])
		add("ARM_CLIENT_CERTIFICATE_PATH", f["client_certificate_path"])
		add("ARM_SUBSCRIPTION_ID", ctx.Subscription)
	case "aws":
		add("AWS_ACCESS_KEY_ID", f["access_key_id"])
		add("AWS_SECRET_ACCESS_KEY", f["secret_access_key"])
		add("AWS_SESSION_TOKEN", f["session_token"])
		add("AWS_REGION", ctx.Region)
		add("AWS_DEFAULT_REGION", ctx.Region)
		if ctx.RoleARN != "" {
			// the config file does the assuming, we just point at the profile
			add("AWS_PROFILE", "credenza")
		}
	case "google":
		add("GOOGLE_CREDENTIALS", f["credentials"])
		add("GOOGLE_PROJECT", ctx.Project)
		add("GOOGLE_REGION", ctx.Region)
	case "kubernetes":
		add("KUBE_HOST", f["host"])
		add("KUBE_TOKEN", f["token"])
		add("KUBE_CLUSTER_CA_CERT_DATA", f["cluster_ca_certificate"])
	}
	return env
}

// Env vars alone only authenticate the aws cli. Everything else needs a real login.
func activationFor(c *Credential, ctx *Context, f map[string]string, ctxDir string) activation {
	a := activation{Files: map[string]string{}}

	switch c.Provider {
	case "azurerm":
		if c.Kind == KindUser {
			line := fmt.Sprintf("az login --tenant %s --use-device-code --only-show-errors", shq(f["tenant_id"]))
			a.Posix = append(a.Posix, line)
			a.Pwsh = append(a.Pwsh, line)
		} else {
			// secret comes from the env we already exported, so it isn't duplicated
			// in the script text. still lands in argv at runtime - same as doing it
			// by hand, which is the bar we set.
			a.Posix = append(a.Posix,
				`az login --service-principal -u "$ARM_CLIENT_ID" -p "$ARM_CLIENT_SECRET" --tenant "$ARM_TENANT_ID" --only-show-errors`)
			a.Pwsh = append(a.Pwsh,
				`az login --service-principal -u $env:ARM_CLIENT_ID -p $env:ARM_CLIENT_SECRET --tenant $env:ARM_TENANT_ID --only-show-errors`)
		}
		if ctx.Subscription != "" {
			line := fmt.Sprintf("az account set --subscription %s", shq(ctx.Subscription))
			a.Posix = append(a.Posix, line)
			a.Pwsh = append(a.Pwsh, fmt.Sprintf("az account set --subscription %s", psq(ctx.Subscription)))
		}
		// Az PowerShell is a separate implementation with its own store. Autosave off
		// keeps its context in the process so it can't leak to ~/.Azure regardless of
		// whether it honors AZURE_CONFIG_DIR.
		a.PwshBest = append(a.PwshBest, "Disable-AzContextAutosave -Scope Process -ErrorAction SilentlyContinue | Out-Null")
		if c.Kind != KindUser {
			a.PwshBest = append(a.PwshBest,
				"$credenzaSp = New-Object System.Management.Automation.PSCredential($env:ARM_CLIENT_ID, (ConvertTo-SecureString $env:ARM_CLIENT_SECRET -AsPlainText -Force))",
				"Connect-AzAccount -ServicePrincipal -Credential $credenzaSp -Tenant $env:ARM_TENANT_ID -ErrorAction SilentlyContinue | Out-Null",
				"Remove-Variable credenzaSp -ErrorAction SilentlyContinue")
		}

	case "aws":
		// profile files rather than an sts call - the cli does the assuming itself
		// and it survives across processes in the session
		cfg := "[default]\n"
		if ctx.Region != "" {
			cfg += "region = " + ctx.Region + "\n"
		}
		creds := ""
		if f["access_key_id"] != "" {
			creds += "[credenza-base]\n"
			creds += "aws_access_key_id = " + f["access_key_id"] + "\n"
			creds += "aws_secret_access_key = " + f["secret_access_key"] + "\n"
			if f["session_token"] != "" {
				creds += "aws_session_token = " + f["session_token"] + "\n"
			}
		}
		if ctx.RoleARN != "" {
			cfg += "\n[profile credenza]\n"
			cfg += "role_arn = " + ctx.RoleARN + "\n"
			cfg += "source_profile = credenza-base\n"
			if ctx.ExternalID != "" {
				cfg += "external_id = " + ctx.ExternalID + "\n"
			}
			if ctx.Region != "" {
				cfg += "region = " + ctx.Region + "\n"
			}
		}
		a.Files[filepath.Join("aws", "config")] = cfg
		if creds != "" {
			a.Files[filepath.Join("aws", "credentials")] = creds
		}
		if c.Kind == KindUser && f["sso_start_url"] != "" {
			line := "aws sso login"
			a.Posix = append(a.Posix, line)
			a.Pwsh = append(a.Pwsh, line)
		}

	case "google":
		if c.Kind == KindUser {
			a.Posix = append(a.Posix, "gcloud auth login --quiet")
			a.Pwsh = append(a.Pwsh, "gcloud auth login --quiet")
		} else if f["credentials"] != "" {
			keyPath := filepath.Join("gcloud", "key.json")
			a.Files[keyPath] = f["credentials"]
			full := filepath.Join(ctxDir, keyPath)
			a.Posix = append(a.Posix, fmt.Sprintf("gcloud auth activate-service-account --key-file=%s --quiet", shq(full)))
			a.Pwsh = append(a.Pwsh, fmt.Sprintf("gcloud auth activate-service-account --key-file=%s --quiet", psq(full)))
		}
		if ctx.Project != "" {
			a.Posix = append(a.Posix, fmt.Sprintf("gcloud config set project %s --quiet", shq(ctx.Project)))
			a.Pwsh = append(a.Pwsh, fmt.Sprintf("gcloud config set project %s --quiet", psq(ctx.Project)))
		}
	}

	return a
}

// single-quote for sh
func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// single-quote for powershell
func psq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

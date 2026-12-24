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
	// "service" or "user" when the field only means something for one kind
	Kind string `json:"kind,omitempty"`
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
			{Name: "client_id", Label: "Client ID", Optional: true, Kind: KindService},
			{Name: "client_secret", Label: "Client Secret", Sensitive: true, Optional: true, Kind: KindService},
			{Name: "client_certificate_path", Label: "Certificate Path", Optional: true, Kind: KindService},
		},
	},
	"aws": {
		ID: "aws", Label: "AWS",
		Fields: []FieldDef{
			{Name: "access_key_id", Label: "Access Key ID", Kind: KindService},
			{Name: "secret_access_key", Label: "Secret Access Key", Sensitive: true, Kind: KindService},
			{Name: "session_token", Label: "Session Token", Sensitive: true, Optional: true, Kind: KindService},
			{Name: "sso_start_url", Label: "Access portal URL", Kind: KindUser},
			{Name: "sso_region", Label: "SSO Region (if not in the URL)", Optional: true, Kind: KindUser},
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

	// user principals only. Probe proves the cached session still works, Login
	// gets a new one. argv, so the app can run them too
	Probe []string
	Login []string
}

// Sign-in for user principals. Login never opens a browser itself, it prints a
// URL (and usually a code) so you pick the browser/profile.
func userAuth(c *Credential, ctx *Context, f map[string]string) (probe, login []string) {
	if c.Kind != KindUser {
		return nil, nil
	}
	switch c.Provider {
	case "azurerm":
		login = []string{"az", "login", "--use-device-code", "--only-show-errors"}
		if f["tenant_id"] != "" {
			login = append(login, "--tenant", f["tenant_id"])
		}
		return []string{"az", "account", "get-access-token", "--output", "none"}, login
	case "aws":
		if f["sso_start_url"] == "" {
			return nil, nil
		}
		// pkce, not device code - with a live portal/idp session in the browser
		// it's one Allow click, no code to confirm
		return []string{"aws", "sts", "get-caller-identity", "--output", "text"},
			[]string{"aws", "sso", "login", "--sso-session", ssoSessionName(c), "--no-browser"}
	case "google":
		return []string{"gcloud", "auth", "print-access-token", "--quiet"},
			[]string{"gcloud", "auth", "login", "--no-launch-browser"}
	}
	return nil, nil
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
		// always set, otherwise an AWS_PROFILE from the user's shell rc wins and
		// points at a profile that doesn't exist in our config
		// if ctx.RoleARN != "" {
		// 	add("AWS_PROFILE", "credenza")
		// }
		if ctx.RoleARN != "" {
			add("AWS_PROFILE", "credenza")
		} else {
			add("AWS_PROFILE", "default")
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
	a.Probe, a.Login = userAuth(c, ctx, f)

	switch c.Provider {
	case "azurerm":
		if c.Kind != KindUser {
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
		// sso: the cli refreshes role creds off the sso token by itself, for as
		// long as the identity center session lasts
		sso := c.Kind == KindUser && f["sso_start_url"] != ""
		ssoRegion := ssoRegionFor(f)
		if ctx.Region != "" {
			cfg += "region = " + ctx.Region + "\n"
		} else if sso {
			cfg += "region = " + ssoRegion + "\n"
		}
		if sso {
			cfg += "sso_session = " + ssoSessionName(c) + "\n"
			if ctx.SSOAccountID != "" {
				cfg += "sso_account_id = " + ctx.SSOAccountID + "\n"
			}
			if ctx.SSORoleName != "" {
				cfg += "sso_role_name = " + ctx.SSORoleName + "\n"
			}
			cfg += "\n[sso-session " + ssoSessionName(c) + "]\n"
			cfg += "sso_start_url = " + normStartURL(f["sso_start_url"]) + "\n"
			cfg += "sso_region = " + ssoRegion + "\n"
			cfg += "sso_registration_scopes = sso:account:access\n"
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
			if sso {
				cfg += "source_profile = default\n"
			} else {
				cfg += "source_profile = credenza-base\n"
			}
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

	case "google":
		if c.Kind != KindUser && f["credentials"] != "" {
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

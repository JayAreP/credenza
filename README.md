# Credenza

A cabinet for cloud credentials. You keep the logins for a pile of Azure tenants, AWS
accounts, GCP projects and Kubernetes clusters in here, and it hands you a terminal
that's already signed in to one of them. Nothing more.

It exists because at some point everyone runs `az account set` in the wrong window
and deletes something in prod. Credenza won't stop you deleting things in prod. It
just makes sure it was the prod you meant.

## What it does

- Stores credentials in an encrypted vault. The key lives in your OS keystore
  (Keychain, Credential Manager, Secret Service), so a copy of the vault file on
  another machine is a file of noise.
- A **context** is one credential pointed at one subscription, account or project.
  Launch one and you get a terminal with the env set, the CLI logins done, and a
  prompt that says where you are. In red, if the login failed. It won't pretend.
- Every session gets its own CLI config dirs (`AZURE_CONFIG_DIR`, `CLOUDSDK_CONFIG`,
  `AWS_CONFIG_FILE`, `KUBECONFIG`). Your normal shell's logins stay out of it, and
  it stays out of theirs. Two contexts open side by side don't share anything.
- Pick CLI or PowerShell per context. CLI is your login shell on mac, cmd on Windows.
- **Test** a credential before you trust it. It does a real sign-in against the
  provider and tells you how that went. Secrets never come back to the UI.
- The **Tools** tab lists every CLI and PowerShell module Credenza leans on, what you
  have, what the latest is, and an install or update button using whatever the vendor
  says to use. It can't make Microsoft ship az on time, but it'll tell you when they did.

## credenzacli

```
credenzacli context "FDP PS"   sign this terminal in to a context
credenzacli ls                 list contexts
credenzacli version
```

`context` starts the context's shell inside the terminal you're already in. `exit`
puts you back where you were, which is more than most things in life offer.

The CLI only uses what's already set up. Adding credentials, contexts or tools is UI
only, on purpose. A CLI that can write secrets ends up in someone's shell history.

- mac: Tools tab > Command line > Install. It symlinks `/usr/local/bin/credenzacli`
  to the app.
- Windows: `credenzacli.exe` is a separate console build that sits next to the app.
  Put that folder on your PATH.

## Building

Needs Go 1.26+ and [Wails v2](https://wails.io) (`go install github.com/wailsapp/wails/v2/cmd/wails@latest`).

mac:

```sh
wails build -ldflags "-X main.buildVersion=$(date +%Y%m%d-%H%M%S)"
# build/bin/Credenza.app
```

Windows (or cross-compiled from a mac):

```sh
wails build -platform windows/amd64 -ldflags "-X main.buildVersion=$(date +%Y%m%d-%H%M%S)"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-X main.buildVersion=$(date +%Y%m%d-%H%M%S)" -o build/bin/credenzacli.exe .
# build/bin/Credenza.exe, build/bin/credenzacli.exe
```

Skip the `-ldflags` and the version shows as `dev`. Nobody will be harmed.

The frontend is plain HTML, CSS and JS in `frontend/dist`, no bundler and no
node_modules. It's embedded into the binary, so UI changes need a rebuild.

## Where things live

- Vault: `~/.credenza/vault.json`
- Per-context CLI state: `~/.credenza/contexts/<id>/`
- `CREDENZA_HOME` moves both.

Uninstalling the app doesn't touch the vault. Delete `~/.credenza` yourself when
you're done with all this.

## Caveats

- The builds aren't signed. macOS will be suspicious the first time (right-click >
  Open), and Windows SmartScreen will make its usual face.
- "Sign out" on a context wipes its cached CLI tokens. It doesn't revoke anything at
  the provider. Rotate the secret if you actually care.
- Secrets are decrypted at launch and handed to the session as env vars, same as you
  would by hand. Anything running in that session can read them. That's how env vars
  work. Credenza can't fix that and isn't going to try.

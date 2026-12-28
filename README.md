# Credenza

Stores your cloud credentials and opens a terminal that's already signed in to the one you pick. Works with Azure, AWS, Google Cloud and Kubernetes, on Windows and macOS.

![Contexts](screenshots/contexts.png)

## Install

Get the setup exe or the dmg (Apple Silicon) from [Releases](https://github.com/JayAreP/credenza/releases/latest).

## How it works

A credential is a login: a service principal, an access key, a service account, or your own account with MFA. A context points it at one subscription, account or project.

Launch a context and you get a terminal with its own CLI config folders. Several can be open at once, and your normal `az`, `aws`, `gcloud` and `kubectl` logins aren't touched. The prompt shows which context you're in, or says NOT AUTHED if the login failed.

Secrets are encrypted in `~/.credenza/vault.json`, with the key in Credential Manager or Keychain. Anything you run in a launched terminal can read that context's credentials.

The lock button on the Credentials tab sets a password that context previews and `credenzacli dump` ask for. It keeps people from browsing your secrets, it isn't extra encryption. Lost it? Close Credenza, set `"resetLockString": true` in `vault.json`, and the app asks for a new one when it opens.

![Credentials](screenshots/credentials.png)

![Signing in with MFA](screenshots/signin.png)

![Tools](screenshots/tools.png)

## Command line

```
credenzacli context "acme-prod"
credenzacli ls
credenzacli dump "acme-prod"
```

`context` signs in the terminal you're already using. Type `exit` to go back. `dump` prints the context and its credential, secrets included, in clear text. On a Mac, install it from the Tools tab first.

## Build

Needs Go 1.26, PowerShell 7 and [Wails v2](https://wails.io). The Windows installer also needs Inno Setup 6.

```powershell
./build-windows-installer.ps1
./build-mac-installer.ps1
```

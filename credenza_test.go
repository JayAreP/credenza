package main

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

// passphrase mode so tests never touch the real OS keystore
const testPass = "correct horse battery staple"

func newTestVault(t *testing.T) *Vault {
	t.Helper()
	t.Setenv("CREDENZA_HOME", t.TempDir())
	v, err := InitVault(testPass)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVaultRoundTrip(t *testing.T) {
	v := newTestVault(t)

	c, err := v.PutCredential("FDP", "azurerm", KindService, map[string]string{
		"tenant_id":     "tid-1",
		"client_id":     "cid-1",
		"client_secret": "shhh",
	})
	if err != nil {
		t.Fatal(err)
	}

	// reopen from disk to prove it survives a restart
	v2, err := OpenVault(testPass)
	if err != nil {
		t.Fatal(err)
	}
	_, fields, err := v2.CredentialFields(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fields["client_secret"] != "shhh" {
		t.Fatalf("secret came back as %q", fields["client_secret"])
	}
	if fields["tenant_id"] != "tid-1" {
		t.Fatalf("plain field came back as %q", fields["tenant_id"])
	}
}

func TestSecretNeverHitsDiskInClear(t *testing.T) {
	v := newTestVault(t)
	if _, err := v.PutCredential("FDP", "azurerm", KindService, map[string]string{
		"tenant_id":     "tid-1",
		"client_secret": "super-secret-value",
	}); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(vaultPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "super-secret-value") {
		t.Fatal("secret is sitting in the vault file in clear text")
	}
	// non-sensitive fields are expected to be readable
	if !strings.Contains(string(raw), "tid-1") {
		t.Fatal("plain field should not be encrypted")
	}
}

// A secret lifted from one credential must not decrypt under another.
func TestSecretIsBoundToItsRecord(t *testing.T) {
	v := newTestVault(t)
	s, err := sealBytes(v.dek, []byte("shhh"), fieldAAD("cred-a", "client_secret", vaultVersion))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openSealed(v.dek, s, fieldAAD("cred-b", "client_secret", vaultVersion)); err == nil {
		t.Fatal("secret decrypted under the wrong credential id")
	}
	if _, err := openSealed(v.dek, s, fieldAAD("cred-a", "session_token", vaultVersion)); err == nil {
		t.Fatal("secret decrypted under the wrong field name")
	}
}

func TestWrongPassphraseFails(t *testing.T) {
	newTestVault(t)
	if _, err := OpenVault("wrong"); err == nil {
		t.Fatal("vault opened with the wrong passphrase")
	}
}

func TestBootstrapRedirectsEveryCLI(t *testing.T) {
	v := newTestVault(t)
	c, err := v.PutCredential("FDP", "azurerm", KindService, map[string]string{
		"tenant_id":     "tid-1",
		"client_id":     "cid-1",
		"client_secret": "shhh",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := v.PutContext(Context{Name: "fdp-prod", CredentialID: c.ID, Subscription: "sub-1"})
	if err != nil {
		t.Fatal(err)
	}

	script, err := WriteBootstrap(v, ctx)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	got := string(body)

	for _, want := range []string{"AZURE_CONFIG_DIR", "CLOUDSDK_CONFIG", "AWS_CONFIG_FILE", "KUBECONFIG"} {
		if !strings.Contains(got, want) {
			t.Errorf("bootstrap is missing %s - that CLI would write to the real home dir", want)
		}
	}
	// every redirect has to land inside the context dir, not ~
	if !strings.Contains(got, contextDir(ctx.ID)) {
		t.Error("redirects don't point at the context dir")
	}
	if !strings.Contains(got, "az login --service-principal") {
		t.Error("no activation step - the shell would come up unauthenticated")
	}
	if !strings.Contains(got, "ARM_SUBSCRIPTION_ID") {
		t.Error("target subscription didn't make it into the env")
	}
}

// A failed login must not leave a shell whose prompt claims it's signed in.
func TestFailedAuthIsNotSilent(t *testing.T) {
	v := newTestVault(t)
	c, err := v.PutCredential("FDP", "azurerm", KindService, map[string]string{
		"tenant_id": "tid-1", "client_id": "cid-1", "client_secret": "wrong",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := v.PutContext(Context{Name: "fdp-prod", CredentialID: c.ID, Subscription: "sub-1"})
	if err != nil {
		t.Fatal(err)
	}
	script, err := WriteBootstrap(v, ctx)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := os.ReadFile(script)
	got := string(body)

	// windows gets bootstrap.ps1 with the prompt inline, posix gets sh + rc files
	guard, failed := "|| return 1", "CREDENZA_AUTH=failed"
	if runtime.GOOS == "windows" {
		guard, failed = "if ($LASTEXITCODE -ne 0) { throw }", "$env:CREDENZA_AUTH = 'failed'"
	}

	if !strings.Contains(got, guard) {
		t.Error("activation steps aren't guarded - a failed login would fall through to the next command")
	}
	if !strings.Contains(got, failed) {
		t.Error("nothing records that auth failed")
	}
	if !strings.Contains(got, "AUTH FAILED") {
		t.Error("failure isn't reported to the user")
	}

	if !strings.Contains(got, "activation.log") {
		t.Error("cli output isn't logged - a python traceback would bury the real error")
	}

	prompt := got
	if runtime.GOOS != "windows" {
		rc, err := os.ReadFile(contextDir(ctx.ID) + "/shell/.zshrc")
		if err != nil {
			t.Fatal(err)
		}
		prompt = string(rc)
	}
	if !strings.Contains(prompt, "NOT AUTHED") {
		t.Error("prompt would still claim the context is live after a failed login")
	}
}

func TestAWSRoleChainWritesProfile(t *testing.T) {
	v := newTestVault(t)
	c, err := v.PutCredential("org-base", "aws", KindService, map[string]string{
		"access_key_id":     "AKIAEXAMPLE",
		"secret_access_key": "wJalrEXAMPLE",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := v.PutContext(Context{
		Name: "prod-acct", CredentialID: c.ID,
		RoleARN: "arn:aws:iam::123456789012:role/Admin", ExternalID: "xyz", Region: "us-east-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WriteBootstrap(v, ctx); err != nil {
		t.Fatal(err)
	}

	cfg, err := os.ReadFile(contextDir(ctx.ID) + "/aws/config")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"role_arn = arn:aws:iam::123456789012:role/Admin", "source_profile = credenza-base", "external_id = xyz"} {
		if !strings.Contains(string(cfg), want) {
			t.Errorf("aws config missing %q", want)
		}
	}
}

func TestSecretsLock(t *testing.T) {
	v := newTestVault(t)
	if !v.file.ResetLock || v.CheckLock("") == nil {
		t.Fatal("new vault should want a password first")
	}
	if err := v.SetLock("", "one"); err != nil {
		t.Fatal(err)
	}
	if v.SetLock("nope", "two") == nil {
		t.Fatal("changed the password without the current one")
	}
	if err := v.SetLock("one", "two"); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(vaultPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"resetLockString": false`) {
		t.Fatal("reset flag should be false once set")
	}
	v, err = OpenVault(testPass)
	if err != nil {
		t.Fatal(err)
	}
	if v.CheckLock("one") == nil || v.CheckLock("") == nil || v.CheckLock("two") != nil {
		t.Fatal("lock check is wrong after reopening")
	}
	app := &App{v: v}
	if _, err := app.PreviewContext("x", "bad"); err != errWrongLock {
		t.Fatalf("preview got past the lock: %v", err)
	}

	// lost password, flag flipped by hand
	flipped := strings.Replace(string(raw), `"resetLockString": false`, `"resetLockString": true`, 1)
	if err := os.WriteFile(vaultPath(), []byte(flipped), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err = OpenVault(testPass); err != nil {
		t.Fatal(err)
	}
	if v.CheckLock("two") == nil {
		t.Fatal("pending reset should block until a new one is set")
	}
	if err := v.SetLock("", "three"); err != nil {
		t.Fatal(err)
	}
	if v.file.ResetLock || v.CheckLock("three") != nil {
		t.Fatal("reset didn't take")
	}

	// vaults from before the lock have neither field
	v.file.Lock = nil
	if v.CheckLock("") != nil {
		t.Fatal("no lock should mean no prompt")
	}
}

func TestDumpShowsSecrets(t *testing.T) {
	v := newTestVault(t)
	c, err := v.PutCredential("FDP", "azurerm", KindService, map[string]string{
		"tenant_id":     "tid-1",
		"client_secret": "shhh",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.PutContext(Context{Name: "fdp-prod", CredentialID: c.ID, Subscription: "sub-1"}); err != nil {
		t.Fatal(err)
	}

	// by context, then by credential
	for ref, wantSub := range map[string]bool{"FDP-prod": true, "fdp": false} {
		var b strings.Builder
		if err := dumpAccount(&b, v, ref); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "client_secret: shhh") || !strings.Contains(b.String(), "tenant_id: tid-1") {
			t.Fatalf("%s is missing fields:\n%s", ref, b.String())
		}
		if strings.Contains(b.String(), "sub-1") != wantSub {
			t.Fatalf("%s subscription wrong:\n%s", ref, b.String())
		}
	}
	if err := dumpAccount(&strings.Builder{}, v, "nope"); err == nil {
		t.Fatal("unknown name should fail")
	}
}

func TestUnknownProviderRejected(t *testing.T) {
	v := newTestVault(t)
	if _, err := v.PutCredential("x", "digitalocean", KindService, nil); err == nil {
		t.Fatal("accepted a provider we don't support")
	}
}

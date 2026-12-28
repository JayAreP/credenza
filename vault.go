package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

const vaultVersion = 1

type field struct {
	Plain  string  `json:"plain,omitempty"`
	Secret *sealed `json:"secret,omitempty"`
}

type storedCred struct {
	Credential
	Fields map[string]field `json:"fields"`
}

type vaultFile struct {
	Version int `json:"version"`
	// only set when we fell back to a passphrase (no os keystore)
	KDF        *kdfParams            `json:"kdf,omitempty"`
	WrappedDEK sealed                `json:"wrappedDek"`
	Creds      map[string]storedCred `json:"credentials"`
	Contexts   map[string]Context    `json:"contexts"`
	Lock       *secretsLock          `json:"lock,omitempty"`
	// flip to true by hand if the password is lost, the app asks for a new one
	ResetLock bool `json:"resetLockString"`
}

type Vault struct {
	path string
	dek  []byte
	file vaultFile
}

var ErrNoVault = errors.New("no vault yet - open the Credenza app to create one")

// Create a vault keyed to this machine. The KEK never leaves the OS keystore, so
// a copied vault.json is inert anywhere else.
func InitVault(passphrase string) (*Vault, error) {
	if _, err := os.Stat(vaultPath()); err == nil {
		return nil, errors.New("vault already exists")
	}
	if err := os.MkdirAll(rootDir(), 0o700); err != nil {
		return nil, err
	}

	var kek []byte
	var kdf *kdfParams
	var err error
	if passphrase == "" {
		kek, err = loadKEK()
		if err != nil {
			return nil, fmt.Errorf("%w (set a passphrase instead)", err)
		}
	} else {
		p, perr := newKDFParams()
		if perr != nil {
			return nil, perr
		}
		kek, err = kekFromPassphrase(passphrase, p)
		if err != nil {
			return nil, err
		}
		kdf = &p
	}

	dek, err := randBytes(32)
	if err != nil {
		return nil, err
	}
	wrapped, err := sealBytes(kek, dek, []byte("credenza/dek"))
	if err != nil {
		return nil, err
	}

	v := &Vault{
		path: vaultPath(),
		dek:  dek,
		file: vaultFile{
			Version:    vaultVersion,
			KDF:        kdf,
			WrappedDEK: wrapped,
			Creds:      map[string]storedCred{},
			Contexts:   map[string]Context{},
			ResetLock:  true, // new install, app asks for one
		},
	}
	return v, v.Save()
}

func OpenVault(passphrase string) (*Vault, error) {
	raw, err := os.ReadFile(vaultPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoVault
		}
		return nil, err
	}
	var f vaultFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("vault is corrupt: %w", err)
	}

	var kek []byte
	if f.KDF != nil {
		if passphrase == "" {
			return nil, errors.New("vault is passphrase-protected")
		}
		kek, err = kekFromPassphrase(passphrase, *f.KDF)
	} else {
		kek, err = loadKEK()
	}
	if err != nil {
		return nil, err
	}

	dek, err := openSealed(kek, f.WrappedDEK, []byte("credenza/dek"))
	if err != nil {
		return nil, errors.New("could not unlock vault - wrong key or the file came from another machine")
	}
	return &Vault{path: vaultPath(), dek: dek, file: f}, nil
}

func (v *Vault) Save() error {
	raw, err := json.MarshalIndent(v.file, "", "  ")
	if err != nil {
		return err
	}
	tmp := v.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, v.path)
}

func (v *Vault) PutCredential(name, providerID, kind string, vals map[string]string) (*Credential, error) {
	p, ok := providers[providerID]
	if !ok {
		return nil, fmt.Errorf("unknown provider %q", providerID)
	}
	if kind != KindService && kind != KindUser {
		return nil, fmt.Errorf("kind must be %q or %q", KindService, KindUser)
	}

	id, err := newID()
	if err != nil {
		return nil, err
	}
	c := storedCred{
		Credential: Credential{ID: id, Name: name, Provider: providerID, Kind: kind},
		Fields:     map[string]field{},
	}
	for k, val := range vals {
		if val == "" {
			continue
		}
		if p.isSensitive(k) {
			s, err := sealBytes(v.dek, []byte(val), fieldAAD(id, k, vaultVersion))
			if err != nil {
				return nil, err
			}
			c.Fields[k] = field{Secret: &s}
		} else {
			c.Fields[k] = field{Plain: val}
		}
	}

	v.file.Creds[id] = c
	return &c.Credential, v.Save()
}

// Edit in place. Keeps the id so contexts pointing at it survive, and keeps the
// provider/kind since changing either would orphan the fields.
//
// A blank sensitive field means "leave it alone" - the UI can't prefill a secret
// it's never allowed to read back, so blank can't mean "clear" for those.
func (v *Vault) UpdateCredential(id, name string, vals map[string]string) (*Credential, error) {
	c, ok := v.file.Creds[id]
	if !ok {
		return nil, fmt.Errorf("no credential %q", id)
	}
	p := providers[c.Provider]

	if name != "" {
		c.Name = name
	}
	fields := map[string]field{}
	for _, def := range p.Fields {
		val := vals[def.Name]
		if val == "" {
			if def.Sensitive {
				if old, had := c.Fields[def.Name]; had {
					fields[def.Name] = old
				}
			}
			continue
		}
		if def.Sensitive {
			sl, err := sealBytes(v.dek, []byte(val), fieldAAD(id, def.Name, vaultVersion))
			if err != nil {
				return nil, err
			}
			fields[def.Name] = field{Secret: &sl}
			continue
		}
		fields[def.Name] = field{Plain: val}
	}
	c.Fields = fields

	v.file.Creds[id] = c
	return &c.Credential, v.Save()
}

// The non-secret half of a credential, for prefilling the edit form. Secrets are
// deliberately not in here - they only ever leave the vault at launch time.
func (v *Vault) PlainFields(id string) (map[string]string, error) {
	c, ok := v.file.Creds[id]
	if !ok {
		return nil, fmt.Errorf("no credential %q", id)
	}
	out := map[string]string{}
	for k, f := range c.Fields {
		if f.Secret == nil {
			out[k] = f.Plain
		}
	}
	return out, nil
}

// Decrypted field values. Only called at launch time.
func (v *Vault) CredentialFields(id string) (*Credential, map[string]string, error) {
	c, ok := v.file.Creds[id]
	if !ok {
		return nil, nil, fmt.Errorf("no credential %q", id)
	}
	out := map[string]string{}
	for k, f := range c.Fields {
		if f.Secret == nil {
			out[k] = f.Plain
			continue
		}
		pt, err := openSealed(v.dek, *f.Secret, fieldAAD(id, k, vaultVersion))
		if err != nil {
			return nil, nil, fmt.Errorf("field %q failed to decrypt: %w", k, err)
		}
		out[k] = string(pt)
	}
	return &c.Credential, out, nil
}

func (v *Vault) ListCredentials() []Credential {
	out := []Credential{}
	for _, c := range v.file.Creds {
		out = append(out, c.Credential)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (v *Vault) DeleteCredential(id string) error {
	if _, ok := v.file.Creds[id]; !ok {
		return fmt.Errorf("no credential %q", id)
	}
	for _, c := range v.file.Contexts {
		if c.CredentialID == id {
			return fmt.Errorf("context %q still uses it", c.Name)
		}
	}
	delete(v.file.Creds, id)
	return v.Save()
}

func (v *Vault) PutContext(c Context) (*Context, error) {
	if _, ok := v.file.Creds[c.CredentialID]; !ok {
		return nil, fmt.Errorf("no credential %q", c.CredentialID)
	}
	if c.Shell != ShellNative && c.Shell != ShellCLI && c.Shell != ShellPwsh {
		return nil, fmt.Errorf("shell must be %q or %q", ShellCLI, ShellPwsh)
	}
	if c.ID == "" {
		id, err := newID()
		if err != nil {
			return nil, err
		}
		c.ID = id
	}
	v.file.Contexts[c.ID] = c
	return &c, v.Save()
}

func (v *Vault) ListContexts() []Context {
	out := []Context{}
	for _, c := range v.file.Contexts {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Accepts an id or a name, since typing ids is miserable.
func (v *Vault) FindContext(ref string) (*Context, error) {
	if c, ok := v.file.Contexts[ref]; ok {
		return &c, nil
	}
	for _, c := range v.file.Contexts {
		if c.Name == ref {
			return &c, nil
		}
	}
	return nil, fmt.Errorf("no context %q", ref)
}

func (v *Vault) DeleteContext(id string) error {
	c, ok := v.file.Contexts[id]
	if !ok {
		return fmt.Errorf("no context %q", id)
	}
	delete(v.file.Contexts, id)
	if err := v.Save(); err != nil {
		return err
	}
	return os.RemoveAll(contextDir(c.ID))
}

// Wipe a context's cached CLI sessions without touching the stored credential.
func (v *Vault) PurgeContext(id string) error {
	if _, ok := v.file.Contexts[id]; !ok {
		return fmt.Errorf("no context %q", id)
	}
	return os.RemoveAll(contextDir(id))
}

func writeFile600(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o600)
}

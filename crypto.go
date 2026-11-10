package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	keyringService = "credenza"
	keyringAccount = "vault-kek"
)

// argon2id params for the passphrase fallback (no OS keystore available)
const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 4
)

// one AEAD blob as it sits in the vault file
type sealed struct {
	Nonce string `json:"nonce"`
	Data  string `json:"data"`
}

type kdfParams struct {
	Salt    string `json:"salt"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
}

func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func newID() (string, error) {
	b, err := randBytes(6)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Encrypt with XChaCha20-Poly1305. aad binds the blob to its record so a secret
// can't be moved between credentials by hand-editing the vault file.
func sealBytes(key, plaintext, aad []byte) (sealed, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return sealed{}, err
	}
	nonce, err := randBytes(aead.NonceSize())
	if err != nil {
		return sealed{}, err
	}
	ct := aead.Seal(nil, nonce, plaintext, aad)
	return sealed{
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		Data:  base64.StdEncoding.EncodeToString(ct),
	}, nil
}

func openSealed(key []byte, s sealed, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(s.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(s.Data)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, errors.New("bad nonce length")
	}
	return aead.Open(nil, nonce, ct, aad)
}

// Binds a secret to the credential + field it belongs to.
func fieldAAD(credID, field string, version int) []byte {
	return []byte(fmt.Sprintf("credenza/v%d/%s/%s", version, credID, field))
}

// Pull the machine-bound KEK from the OS keystore, minting one on first run.
// Never falls back to plaintext - if the keystore is missing (headless linux,
// mostly) the caller switches to passphrase mode instead.
func loadKEK() ([]byte, error) {
	v, err := keyring.Get(keyringService, keyringAccount)
	if err == nil {
		k, derr := base64.StdEncoding.DecodeString(v)
		if derr != nil || len(k) != chacha20poly1305.KeySize {
			return nil, errors.New("key in os keystore is corrupt")
		}
		return k, nil
	}
	if !errors.Is(err, keyring.ErrNotFound) {
		return nil, fmt.Errorf("os keystore unavailable: %w", err)
	}

	k, err := randBytes(chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	if err := keyring.Set(keyringService, keyringAccount, base64.StdEncoding.EncodeToString(k)); err != nil {
		return nil, fmt.Errorf("could not write to os keystore: %w", err)
	}
	return k, nil
}

func newKDFParams() (kdfParams, error) {
	salt, err := randBytes(16)
	if err != nil {
		return kdfParams{}, err
	}
	return kdfParams{
		Salt:    base64.StdEncoding.EncodeToString(salt),
		Time:    argonTime,
		Memory:  argonMemory,
		Threads: argonThreads,
	}, nil
}

func kekFromPassphrase(pass string, p kdfParams) ([]byte, error) {
	salt, err := base64.StdEncoding.DecodeString(p.Salt)
	if err != nil {
		return nil, err
	}
	return argon2.IDKey([]byte(pass), salt, p.Time, p.Memory, p.Threads, chacha20poly1305.KeySize), nil
}

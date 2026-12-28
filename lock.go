package main

import (
	"errors"
)

// Password in front of the preview and credenzacli dump. Keeps nosy hands out,
// it doesn't encrypt anything. the vault key does that.
type secretsLock struct {
	KDF   kdfParams `json:"kdf"`
	Check sealed    `json:"check"`
}

var lockAAD = []byte("credenza/lock")

var errWrongLock = errors.New("wrong secrets password")

func (v *Vault) lockMatches(pass string) bool {
	key, err := kekFromPassphrase(pass, v.file.Lock.KDF)
	if err != nil {
		return false
	}
	_, err = openSealed(key, v.file.Lock.Check, lockAAD)
	return err == nil
}

func (v *Vault) LockSet() bool { return v.file.Lock != nil }

// No lock means nothing to check. A pending reset has to be finished in the app
// first, otherwise flipping the flag would open everything up.
func (v *Vault) CheckLock(pass string) error {
	if v.file.ResetLock {
		return errors.New("secrets password needs setting - open the Credenza app")
	}
	if v.LockSet() && !v.lockMatches(pass) {
		return errWrongLock
	}
	return nil
}

// current only matters when there's a lock and no reset pending
func (v *Vault) SetLock(current, next string) error {
	if next == "" {
		return errors.New("password can't be blank")
	}
	if v.LockSet() && !v.file.ResetLock && !v.lockMatches(current) {
		return errors.New("current password is wrong")
	}
	p, err := newKDFParams()
	if err != nil {
		return err
	}
	key, err := kekFromPassphrase(next, p)
	if err != nil {
		return err
	}
	check, err := sealBytes(key, []byte("ok"), lockAAD)
	if err != nil {
		return err
	}
	oldLock, oldReset := v.file.Lock, v.file.ResetLock
	v.file.Lock, v.file.ResetLock = &secretsLock{KDF: p, Check: check}, false
	if err := v.Save(); err != nil {
		v.file.Lock, v.file.ResetLock = oldLock, oldReset
		return err
	}
	return nil
}

type LockStatus struct {
	Set   bool `json:"set"`
	Reset bool `json:"reset"`
}

func (a *App) LockStatus() (LockStatus, error) {
	v, err := a.vault()
	if err != nil {
		return LockStatus{}, err
	}
	return LockStatus{Set: v.LockSet(), Reset: v.file.ResetLock}, nil
}

func (a *App) SetLock(current, next string) error {
	v, err := a.vault()
	if err != nil {
		return err
	}
	return v.SetLock(current, next)
}

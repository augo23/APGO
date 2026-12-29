//go:build windows

package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// systemKeyStore keeps the key in %ProgramData%\APGO\state.key, encrypted with
// DPAPI for this computer and readable by SYSTEM and Administrators only.
// DPAPI makes a copy of the file useless elsewhere; the permissions keep other
// users of this computer out, which DPAPI's machine scope alone does not.
func systemKeyStore() keyStore {
	// Not %ProgramData%: whatever started this process controls that variable.
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || pd == "" || !windows.GetCurrentProcessToken().IsElevated() {
		return nil
	}
	return dpapiKeyStore{dir: filepath.Join(pd, "APGO")}
}

type dpapiKeyStore struct{ dir string }

// Owner Administrators; full control for SYSTEM and Administrators; nothing
// inherited, so the folder's "Users may read" does not apply.
const stateKeySDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"

func (s dpapiKeyStore) path() string { return filepath.Join(s.dir, "state.key") }

func (s dpapiKeyStore) load() (*sealKey, error) {
	b, err := readPlainStateFile(s.path())
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	if err := s.trustedOwner(); err != nil {
		return nil, err
	}
	_ = s.restrict()
	blob, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s is damaged", s.path())
	}
	raw, err := dpapi(blob, false)
	if err != nil {
		return nil, fmt.Errorf("Windows could not decrypt %s: %v", s.path(), err)
	}
	return newSealKey(raw)
}

// trustedOwner refuses a key file an ordinary user put there before APGO was
// installed: that user would know the key.
func (s dpapiKeyStore) trustedOwner() error {
	sd, err := windows.GetNamedSecurityInfo(s.path(), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !owner.IsWellKnown(windows.WinLocalSystemSid) {
		return fmt.Errorf("%s does not belong to Administrators — ignoring it", s.path())
	}
	return nil
}

// restrict puts the permissions back: the desktop app resets everything in this
// folder to the folder's own when it installs a new client.
func (s dpapiKeyStore) restrict() error {
	sd, err := windows.SecurityDescriptorFromString(stateKeySDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(s.path(), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func (s dpapiKeyStore) save(k *sealKey) error {
	if err := mkdirAllNoLink(s.dir, 0o755); err != nil {
		return err
	}
	blob, err := dpapi(k.raw[:], true)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(stateKeySDDL)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	tmp := s.path() + ".new"
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	p, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), tmp)
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(blob))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.path())
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return writePlainNoFollow(s.path()+".id", []byte(k.ID()+"\n"), 0o644)
}

// dpapi encrypts or decrypts with a key only this Windows installation has.
func dpapi(in []byte, protect bool) ([]byte, error) {
	if len(in) == 0 {
		return nil, errors.New("nothing to do")
	}
	src := windows.DataBlob{Size: uint32(len(in)), Data: &in[0]}
	var dst windows.DataBlob
	const flags = windows.CRYPTPROTECT_LOCAL_MACHINE | windows.CRYPTPROTECT_UI_FORBIDDEN
	var err error
	if protect {
		err = windows.CryptProtectData(&src, nil, nil, 0, nil, flags, &dst)
	} else {
		err = windows.CryptUnprotectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dst)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(dst.Data)))
	return append([]byte(nil), unsafe.Slice(dst.Data, dst.Size)...), nil
}

//go:build windows

package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// newUserKeyStore keeps the key in ~/.apgo/state.key encrypted with DPAPI, which
// ties it to this Windows account: a copy of the folder is useless elsewhere.
func newUserKeyStore() userKeyStore {
	return dpapiUserStore{path: filepath.Join(appDir(), "state.key")}
}

type dpapiUserStore struct{ path string }

func (s dpapiUserStore) load() (*sealKey, error) {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s is damaged", s.path)
	}
	raw, err := userDPAPI(blob, false)
	if err != nil {
		return nil, fmt.Errorf("Windows could not decrypt %s: %v", s.path, err)
	}
	return newSealKey(raw)
}

func (s dpapiUserStore) save(k *sealKey) error {
	blob, err := userDPAPI(k.raw[:], true)
	if err != nil {
		return err
	}
	return putAppFile(s.path, []byte(base64.StdEncoding.EncodeToString(blob)), 0o600, nil)
}

func userDPAPI(in []byte, protect bool) ([]byte, error) {
	if len(in) == 0 {
		return nil, errors.New("nothing to do")
	}
	src := windows.DataBlob{Size: uint32(len(in)), Data: &in[0]}
	var dst windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dst)
	} else {
		err = windows.CryptUnprotectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dst)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(dst.Data)))
	return append([]byte(nil), unsafe.Slice(dst.Data, dst.Size)...), nil
}

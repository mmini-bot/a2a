package delegationcaller

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

func encodePrivateKey(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func loadProtectedKey(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrStagedConflict, path)
	}
	if _, err := secretfile.Check(path, secretfile.Key); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrStagedConflict, path, err)
	}
	priv, err := identity.LoadEd25519(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrStagedConflict, path, err)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: %s is not an Ed25519 key", ErrStagedConflict, path)
	}
	return priv, nil
}

func loadOrCreateStagedKey(dataDir, agent string) (priv ed25519.PrivateKey, created bool, err error) {
	nextPath := CallerNextKeyPath(dataDir, agent)
	pubPath := CallerNextPubPath(dataDir, agent)
	if fi, lerr := os.Lstat(nextPath); lerr == nil {
		if fi.IsDir() {
			return nil, false, fmt.Errorf("%w: %s is a directory", ErrStagedConflict, nextPath)
		}
		priv, err = loadProtectedKey(nextPath)
		if err != nil {
			return nil, false, err
		}
		if err := checkStagedPub(pubPath, priv); err != nil {
			return nil, false, err
		}
		return priv, false, nil
	} else if !os.IsNotExist(lerr) {
		return nil, false, lerr
	}
	if _, lerr := os.Lstat(pubPath); lerr == nil {
		return nil, false, fmt.Errorf("%w: %s exists without its staged private key %s", ErrStagedConflict, pubPath, nextPath)
	} else if !os.IsNotExist(lerr) {
		return nil, false, lerr
	}
	if err := os.MkdirAll(keysDir(dataDir), 0o700); err != nil {
		return nil, false, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	pemBytes, err := encodePrivateKey(priv)
	if err != nil {
		return nil, false, err
	}
	if _, err := secretfile.CreateExclusive(nextPath, pemBytes, 0o600, secretfile.Key); err != nil {
		if errors.Is(err, os.ErrExist) {
			// A concurrent request won the exclusive creation: verify and reuse.
			existing, lerr := loadProtectedKey(nextPath)
			if lerr != nil {
				return nil, false, lerr
			}
			if err := checkStagedPub(pubPath, existing); err != nil {
				return nil, false, err
			}
			return existing, false, nil
		}
		return nil, false, err
	}
	if faultAfterNextKey != nil {
		if ferr := faultAfterNextKey(); ferr != nil {
			return nil, false, ferr
		}
	}
	_ = pub
	return priv, true, nil
}

func checkStagedPub(pubPath string, priv ed25519.PrivateKey) error {
	raw, err := os.ReadFile(pubPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	want := identity.SignKeyString(priv.Public().(ed25519.PublicKey))
	got := strings.TrimSpace(string(raw))
	pub, err := identity.ParseSignKey(got)
	if err != nil || identity.SignKeyString(pub) != want {
		return fmt.Errorf("%w: %s does not match the staged private key", ErrStagedConflict, pubPath)
	}
	return nil
}

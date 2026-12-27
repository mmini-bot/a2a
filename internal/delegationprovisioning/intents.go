package delegationprovisioning

import (
	"crypto/ed25519"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/delegationintents"
)

func intentsPaths(dataDir string) (dir, cp string) {
	return filepath.Join(dataDir, "state", "delegation-intents"),
		filepath.Join(dataDir, "protected", "delegation-intents.head")
}

func createIntentsStore(dataDir string, priv ed25519.PrivateKey) error {
	dir, cp := intentsPaths(dataDir)
	if err := ensureProtectedDir(dataDir); err != nil {
		return err
	}
	s, err := delegationintents.Create(dir, cp, priv)
	if err != nil {
		return err
	}
	return s.Close()
}

func inspectIntentsStore(dataDir string, priv ed25519.PrivateKey) (exists, genesis bool, digest string, err error) {
	dir, cp := intentsPaths(dataDir)
	dirExists := lstatExists(dir)
	cpExists := lstatExists(cp)
	if !dirExists && !cpExists {
		return false, false, "", nil
	}
	seq, err := delegationintents.InspectGenesis(dir, cp, priv)
	if err != nil {
		if os.IsNotExist(err) {
			return true, false, "", err
		}
		return true, false, "", err
	}
	return true, seq == 0, delegationintents.GenesisDigest, nil
}

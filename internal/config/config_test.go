package config

import "testing"

func TestDefaultDataDirPerOS(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		if DefaultDataDir(goos) == "" {
			t.Errorf("no data dir for %s", goos)
		}
	}
}

package main

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
)

func ResponderTokenPath(flagPath, envPath, dataDir string) string {
	if flagPath != "" {
		return flagPath
	}
	if envPath != "" {
		return envPath
	}
	return filepath.Join(dataDir, "run", "api.token")
}

func ResponderBearer(request *http.Request, flagPath, dataDir string) error {
	request.Header.Del("Authorization")
	path := ResponderTokenPath(flagPath, os.Getenv("A2A_TOKEN_FILE"), dataDir)
	raw, err := os.ReadFile(path)
	if err != nil {
		return errors.New("cannot read bearer file")
	}
	token := bytes.TrimSpace(raw)
	if len(token) == 0 {
		return errors.New("empty bearer file")
	}
	for _, octet := range token {
		if octet <= 32 || octet >= 127 {
			return errors.New("invalid bearer file")
		}
	}
	request.Header.Set("Authorization", "Bearer "+string(token))
	return nil
}

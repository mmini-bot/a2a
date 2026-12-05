package main

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestResponderTokenPrecedence(t *testing.T) {
	root := t.TempDir()
	flag := filepath.Join(root, "flag")
	env := filepath.Join(root, "env")
	legacy := filepath.Join(root, "run", "api.token")
	t.Setenv("A2A_TOKEN_FILE", env)
	if ResponderTokenPath(flag, env, root) != flag ||
		ResponderTokenPath("", env, root) != env ||
		ResponderTokenPath("", "", root) != legacy {
		t.Fatal("precedence")
	}
	if err := os.WriteFile(env, []byte{65, 10}, 0600); err != nil {
		t.Fatal("fixture setup")
	}
	request := &http.Request{Header: make(http.Header)}
	if ResponderBearer(request, "", root) != nil || request.Header.Get("Authorization") == "" {
		t.Fatal("selected file was not used")
	}
	if ResponderBearer(request, flag, root) == nil || request.Header.Get("Authorization") != "" {
		t.Fatal("selected unreadable file must fail closed")
	}
}

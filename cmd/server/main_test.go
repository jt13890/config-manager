package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestServerNames(t *testing.T) {
	for _, tc := range []struct {
		configured, url string
		want            []string
	}{
		{"localhost,127.0.0.1", "https://cm.example.com:8443", []string{"localhost", "127.0.0.1", "cm.example.com"}},
		{"localhost", "https://localhost:8443", []string{"localhost"}},
		{"localhost", "https://[fd00::1]:8443", []string{"localhost", "fd00::1"}},
	} {
		if got := serverNames(tc.configured, tc.url); !slices.Equal(got, tc.want) {
			t.Error(tc.url, got)
		}
	}
}

func TestInitSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "password")
	if err := initSecret(path); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(path)
	if err != nil || len(first) != 49 {
		t.Fatal(len(first), err)
	}
	if err := initSecret(path); err != nil {
		t.Fatal(err)
	}
	if second, err := os.ReadFile(path); err != nil || string(second) != string(first) {
		t.Error("the secret changed:", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o444 {
		t.Error(info.Mode(), err)
	}
}

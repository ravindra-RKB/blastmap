package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func set(t *testing.T, change map[string]string) {
	t.Helper()
	key := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(key, []byte("not checked here"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, e := range os.Environ() {
		if k, _, _ := strings.Cut(e, "="); strings.HasPrefix(k, "BLASTMAP_") {
			t.Setenv(k, "")
		}
	}
	env := map[string]string{
		"BLASTMAP_DATABASE_URL": "postgres://u:db-password@h/db", "BLASTMAP_APP_CLIENT_ID": "id", "BLASTMAP_APP_CLIENT_SECRET": "s3cr3t",
		"BLASTMAP_APP_PRIVATE_KEY_FILE": key, "BLASTMAP_WEBHOOK_SECRET": "h00k", "BLASTMAP_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
	for k, v := range change {
		env[k] = v
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
}

func TestLoad(t *testing.T) {
	set(t, nil)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.URL != "http://localhost:8080" || c.APIURL != "https://api.github.com" || c.Fixer != nil || len(c.EncryptionKey) != 32 {
		t.Errorf("%+v", c)
	}
	for _, tt := range []struct {
		name   string
		change map[string]string
		want   string
	}{
		{"short key", map[string]string{"BLASTMAP_ENCRYPTION_KEY": "c2hvcnQ="}, "32 random bytes"},
		{"no key file", map[string]string{"BLASTMAP_APP_PRIVATE_KEY_FILE": "does-not-exist"}, "BLASTMAP_APP_PRIVATE_KEY_FILE"},
		{"clear text", map[string]string{"BLASTMAP_URL": "http://blastmap.example"}, "must use https"},
		{"clear text API", map[string]string{"BLASTMAP_GITHUB_API_URL": "http://ghe.example/api/v3"}, "must use https"},
		{"not an address", map[string]string{"BLASTMAP_URL": "javascript:alert(1)"}, "not a web address"},
		{"fixer without key", map[string]string{"BLASTMAP_FIXER_CLIENT_ID": "x"}, "BLASTMAP_FIXER_PRIVATE_KEY_FILE is not set"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			set(t, tt.change)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v", err)
			}
		})
	}
	t.Run("all problems at once", func(t *testing.T) {
		set(t, map[string]string{"BLASTMAP_WEBHOOK_SECRET": "", "BLASTMAP_APP_CLIENT_ID": ""})
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "WEBHOOK_SECRET") || !strings.Contains(err.Error(), "CLIENT_ID") {
			t.Errorf("err = %v", err)
		}
		if strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "db-password") {
			t.Error("the error shows a secret")
		}
	})
}

func TestReadFile(t *testing.T) {
	set(t, map[string]string{"BLASTMAP_URL": "https://already.example", "BLASTMAP_LISTEN": ""})
	name := filepath.Join(t.TempDir(), "x.env")
	write := func(s string) {
		if err := os.WriteFile(name, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("\ufeff# comment\r\nBLASTMAP_URL=https://file.example\r\n\r\nBLASTMAP_LISTEN = \"127.0.0.1:1\"\r\n")
	if err := ReadFile(name); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("BLASTMAP_URL") != "https://already.example" || os.Getenv("BLASTMAP_LISTEN") != "127.0.0.1:1" {
		t.Error(os.Getenv("BLASTMAP_URL"), os.Getenv("BLASTMAP_LISTEN"))
	}
	for _, bad := range []string{"PATH=/evil", "hunter2"} {
		write(bad)
		if err := ReadFile(name); err == nil || strings.Contains(err.Error(), bad) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// Package config reads server settings from the environment.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"blastmap/internal/ghapi"
)

// App holds the credentials of one GitHub App.
type App struct {
	ClientID     string
	ClientSecret ghapi.Secret
	Key          ghapi.Secret // PEM
}

// Config is everything the server and the worker need.
type Config struct {
	DatabaseURL   ghapi.Secret
	App           App
	Fixer         *App // nil when the optional second app is not set up
	WebhookSecret ghapi.Secret
	EncryptionKey []byte // 32 bytes
	URL           string // public address, without a slash at the end
	Listen        string
	APIURL        string
	WebURL        string
}

// ReadFile adds the settings of a file with NAME=value lines to the environment.
// Variables that are already set win.
func ReadFile(name string) error {
	data, err := os.ReadFile(name) //nolint:gosec // the operator names this file
	if err != nil {
		return err
	}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || !strings.HasPrefix(k, "BLASTMAP_") {
			return fmt.Errorf("%s line %d: expected BLASTMAP_NAME=value", name, i+1) // never print the line, it may hold a secret
		}
		v = strings.TrimSpace(v)
		if n := len(v); n >= 2 && (v[0] == '"' || v[0] == '\'') && v[n-1] == v[0] {
			v = v[1 : n-1]
		}
		if os.Getenv(k) == "" {
			if err := os.Setenv(k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// DatabaseURL reads only the address of the database.
func DatabaseURL() (ghapi.Secret, error) {
	v := os.Getenv("BLASTMAP_DATABASE_URL")
	if v == "" {
		return "", errors.New("BLASTMAP_DATABASE_URL is not set")
	}
	return ghapi.Secret(v), nil
}

// Load reads and checks all settings. It reports every problem at once.
func Load() (*Config, error) {
	var bad []string
	get := func(name, def string) string {
		if v := os.Getenv(name); v != "" {
			return v
		}
		if def == "" {
			bad = append(bad, name+" is not set")
		}
		return def
	}
	key := func(prefix string) ghapi.Secret {
		file := get(prefix+"_PRIVATE_KEY_FILE", "")
		if file == "" {
			return ""
		}
		b, err := os.ReadFile(file) //nolint:gosec // the operator names this file
		if err != nil {
			bad = append(bad, prefix+"_PRIVATE_KEY_FILE: "+err.Error())
		}
		return ghapi.Secret(b)
	}
	c := &Config{
		DatabaseURL:   ghapi.Secret(get("BLASTMAP_DATABASE_URL", "")),
		App:           App{ClientID: get("BLASTMAP_APP_CLIENT_ID", ""), ClientSecret: ghapi.Secret(get("BLASTMAP_APP_CLIENT_SECRET", "")), Key: key("BLASTMAP_APP")},
		WebhookSecret: ghapi.Secret(get("BLASTMAP_WEBHOOK_SECRET", "")),
		URL:           strings.TrimSuffix(get("BLASTMAP_URL", "http://localhost:8080"), "/"),
		Listen:        get("BLASTMAP_LISTEN", "127.0.0.1:8080"),
		APIURL:        strings.TrimSuffix(get("BLASTMAP_GITHUB_API_URL", ghapi.DefaultBase), "/"),
		WebURL:        strings.TrimSuffix(get("BLASTMAP_GITHUB_WEB_URL", "https://github.com"), "/"),
	}
	if os.Getenv("BLASTMAP_FIXER_CLIENT_ID") != "" {
		c.Fixer = &App{ClientID: get("BLASTMAP_FIXER_CLIENT_ID", ""), Key: key("BLASTMAP_FIXER")}
	}
	if raw := get("BLASTMAP_ENCRYPTION_KEY", ""); raw != "" {
		k, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(k) != 32 {
			bad = append(bad, "BLASTMAP_ENCRYPTION_KEY must be 32 random bytes in base64")
		}
		c.EncryptionKey = k
	}
	for name, v := range map[string]string{"BLASTMAP_URL": c.URL, "BLASTMAP_GITHUB_API_URL": c.APIURL, "BLASTMAP_GITHUB_WEB_URL": c.WebURL} {
		u, err := url.Parse(v)
		if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
			bad = append(bad, name+" is not a web address")
			continue
		}
		// Tokens and cookies must not cross a network in clear text.
		if h := u.Hostname(); u.Scheme == "http" && h != "localhost" && h != "127.0.0.1" && h != "::1" && os.Getenv("BLASTMAP_ALLOW_HTTP") != "1" {
			bad = append(bad, fmt.Sprintf("%s must use https (BLASTMAP_ALLOW_HTTP=1 allows http inside a private network)", name))
		}
	}
	if len(bad) > 0 {
		return nil, errors.New("settings are not complete:\n  " + strings.Join(bad, "\n  "))
	}
	return c, nil
}

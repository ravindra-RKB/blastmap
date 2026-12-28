package ghapi

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// App authenticates as a GitHub App.
type App struct {
	id   string
	key  *rsa.PrivateKey
	base string
	http *http.Client
	now  func() time.Time

	mu      sync.Mutex
	clients map[int64]*Client
}

// NewApp returns an app. id is the client id or the app id, and key is the
// PEM file that GitHub generated.
func NewApp(base, id string, key []byte, hc *http.Client) (*App, error) {
	if id == "" {
		return nil, errors.New("the GitHub App id is empty")
	}
	k, err := parseKey(key)
	if err != nil {
		return nil, err
	}
	a := &App{id: id, key: k, base: base, http: hc, now: time.Now, clients: map[int64]*Client{}}
	if _, err := New(base, nil, hc); err != nil {
		return nil, err
	}
	return a, nil
}

func parseKey(data []byte) (*rsa.PrivateKey, error) {
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, errors.New("the GitHub App private key is not a PEM file")
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if rk, ok := k.(*rsa.PrivateKey); ok && err == nil {
		return rk, nil
	}
	return nil, errors.New("the GitHub App private key is not an RSA key")
}

// Token returns a short-lived JWT that proves we are the app. It implements
// TokenSource.
// https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app
func (a *App) Token(context.Context) (Secret, error) {
	now := a.now()
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(9 * time.Minute).Unix(), "iss": a.id,
	})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	head := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(head))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return Secret(head + "." + enc.EncodeToString(sig)), nil
}

// Client calls the API as the app itself, for example to list installations.
func (a *App) Client() *Client {
	c, err := New(a.base, a, a.http)
	if err != nil {
		panic(err) // NewApp checked the address
	}
	return c
}

// Installation returns a client for one installation. Its token is renewed when
// needed and lives only in memory.
func (a *App) Installation(id int64) *Client {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.clients[id]; ok {
		return c
	}
	c, err := New(a.base, &installationToken{app: a, id: id}, a.http)
	if err != nil {
		panic(err) // NewApp checked the address
	}
	a.clients[id] = c
	return c
}

// OrgInstallation returns the installation of this app on an org.
func (a *App) OrgInstallation(ctx context.Context, org string) (int64, error) {
	in, err := Get[Installation](ctx, a.Client(), "orgs/"+url.PathEscape(org)+"/installation")
	return in.ID, err
}

// ForRepo returns a client whose token works for a single repo and has only the
// given permissions. The token is not shared or kept.
func (a *App) ForRepo(installation, repo int64, permissions map[string]string) *Client {
	c, err := New(a.base, &installationToken{app: a, id: installation, scope: map[string]any{
		"repository_ids": []int64{repo}, "permissions": permissions,
	}}, a.http)
	if err != nil {
		panic(err) // NewApp checked the address
	}
	return c
}

type installationToken struct {
	app     *App
	id      int64
	scope   any // nil means everything that the installation allows
	mu      sync.Mutex
	token   Secret
	expires time.Time
}

// Token implements TokenSource.
func (t *installationToken) Token(ctx context.Context) (Secret, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" && t.app.now().Before(t.expires.Add(-5*time.Minute)) {
		return t.token, nil
	}
	out, err := Send[struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}](ctx, t.app.Client(), http.MethodPost, fmt.Sprintf("app/installations/%d/access_tokens", t.id), t.scope)
	if err != nil {
		return "", fmt.Errorf("get installation token: %w", err)
	}
	if out.Token == "" {
		return "", errors.New("GitHub returned an empty installation token")
	}
	t.token, t.expires = Secret(out.Token), out.ExpiresAt
	return t.token, nil
}

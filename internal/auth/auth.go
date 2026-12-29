package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"blastmap/internal/config"
	"blastmap/internal/ghapi"
	"blastmap/internal/store"
	"blastmap/internal/store/db"
)

const (
	sessionCookie = "blastmap_session"
	stateCookie   = "blastmap_login"
	sessionLife   = 7 * 24 * time.Hour
	stateLife     = 10 * time.Minute
)

// Auth handles login, sessions and access.
type Auth struct {
	cfg   *config.Config
	store *store.Store
	seal  *Sealer
	log   *slog.Logger
	http  *http.Client

	mu     sync.Mutex
	access map[int64]*access // by GitHub user id
	// AccessTTL is how long a list of repos from GitHub is trusted. A person who
	// loses access on GitHub loses it here after at most this time.
	AccessTTL time.Duration
}

// New returns an Auth.
func New(cfg *config.Config, st *store.Store, log *slog.Logger) (*Auth, error) {
	seal, err := NewSealer(cfg.EncryptionKey)
	if err != nil {
		return nil, err
	}
	return &Auth{
		cfg: cfg, store: st, seal: seal, log: log, http: &http.Client{Timeout: 20 * time.Second}, access: map[int64]*access{}, AccessTTL: 5 * time.Minute,
	}, nil
}

func hash(id string) []byte {
	h := sha256.Sum256([]byte(id))
	return h[:]
}

func (a *Auth) cookie(name, value, path string, life time.Duration) *http.Cookie {
	c := &http.Cookie{ //nolint:gosec // Secure is off only for http://localhost, config.Load refuses other http addresses
		Name: name, Value: value, Path: path, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(life.Seconds()),
		Secure: strings.HasPrefix(a.cfg.URL, "https://"),
	}
	if value == "" {
		c.MaxAge = -1
	}
	return c
}

func (a *Auth) redirectURL() string { return a.cfg.URL + "/auth/callback" }

// Login sends the browser to GitHub.
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	// GitHub sends the browser back to the configured address. Somebody who
	// opened another name of this server, such as 127.0.0.1 instead of
	// localhost, would come back without the cookie, so the login starts there.
	// Once is enough: behind a proxy the names may never be equal.
	if u, err := url.Parse(a.cfg.URL); err == nil && !strings.EqualFold(u.Host, r.Host) && !r.URL.Query().Has("moved") {
		http.Redirect(w, r, a.cfg.URL+"/auth/login?moved=1", http.StatusFound)
		return
	}
	state := base64.RawURLEncoding.EncodeToString(random(24))
	verifier := base64.RawURLEncoding.EncodeToString(random(32))
	sum := sha256.Sum256([]byte(verifier))
	http.SetCookie(w, a.cookie(stateCookie, state+"."+verifier, "/auth", stateLife))
	q := url.Values{
		"client_id": {a.cfg.App.ClientID}, "redirect_uri": {a.redirectURL()}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, a.cfg.WebURL+"/login/oauth/authorize?"+q.Encode(), http.StatusFound)
}

// Callback receives the browser back from GitHub and creates a session.
func (a *Auth) Callback(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, a.cookie(stateCookie, "", "/auth", 0))
	c, err := r.Cookie(stateCookie)
	if err != nil {
		http.Error(w, "The login took too long or cookies are blocked. Please try again.", http.StatusBadRequest)
		return
	}
	state, verifier, _ := strings.Cut(c.Value, ".")
	q := r.URL.Query()
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(q.Get("state"))) != 1 {
		http.Error(w, "The login was started somewhere else. Please try again.", http.StatusBadRequest)
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		http.Error(w, "GitHub did not confirm the login.", http.StatusForbidden)
		return
	}
	if err := a.signIn(w, r, q.Get("code"), verifier); err != nil {
		a.log.Error("login", "error", err)
		http.Error(w, "The login failed. Please try again.", http.StatusBadGateway)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *Auth) signIn(w http.ResponseWriter, r *http.Request, code, verifier string) error {
	ctx := r.Context()
	t, err := a.exchange(ctx, url.Values{"code": {code}, "redirect_uri": {a.redirectURL()}, "code_verifier": {verifier}})
	if err != nil {
		return err
	}
	c, err := ghapi.New(a.cfg.APIURL, ghapi.Static(t.access), a.http)
	if err != nil {
		return err
	}
	u, err := ghapi.Get[ghapi.Account](ctx, c, "user")
	if err != nil {
		return err
	}
	if u.ID == 0 {
		return errors.New("GitHub returned no user")
	}
	// A new id for every login, so an id from before the login is worthless.
	id := base64.RawURLEncoding.EncodeToString(random(32))
	h := hash(id)
	err = a.store.InsertSession(ctx, db.InsertSessionParams{
		IDHash: h, GithubID: u.ID, Login: u.Login, AccessToken: a.seal.Seal(t.access, place(h, "access")),
		RefreshToken: a.sealOptional(t.refresh, place(h, "refresh")), TokenExpiresAt: t.expires, ExpiresAt: time.Now().Add(sessionLife),
	})
	if err != nil {
		return err
	}
	a.forget(u.ID)
	http.SetCookie(w, a.cookie(sessionCookie, id, "/", sessionLife))
	return nil
}

func place(h []byte, column string) string { return fmt.Sprintf("sessions/%x/%s", h, column) }

func (a *Auth) sealOptional(t ghapi.Secret, place string) []byte {
	if t == "" {
		return nil
	}
	return a.seal.Seal(t, place)
}

type tokens struct {
	access, refresh ghapi.Secret
	expires         *time.Time
}

// exchange calls GitHub's token endpoint.
// https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app
func (a *Auth) exchange(ctx context.Context, form url.Values) (*tokens, error) {
	form.Set("client_id", a.cfg.App.ClientID)
	form.Set("client_secret", a.cfg.App.ClientSecret.Reveal())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.WebURL+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, errors.New("GitHub could not be reached for the login")
	}
	defer resp.Body.Close() //nolint:errcheck // only read from
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("GitHub's answer to the login is not JSON (status %d)", resp.StatusCode)
	}
	if out.AccessToken == "" {
		return nil, fmt.Errorf("GitHub refused the login: %.60q", out.Error)
	}
	t := &tokens{access: ghapi.Secret(out.AccessToken), refresh: ghapi.Secret(out.RefreshToken)}
	if out.ExpiresIn > 0 {
		at := time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
		t.expires = &at
	}
	return t, nil
}

// Session is a signed-in person.
type Session struct {
	UserID int64
	Login  string
	row    db.Session
}

// ErrNoSession means that the person has to sign in.
var ErrNoSession = errors.New("not signed in")

// Session reads the cookie of a request.
func (a *Auth) Session(r *http.Request) (*Session, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, ErrNoSession
	}
	row, err := a.store.SessionByHash(r.Context(), hash(c.Value))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoSession
	} else if err != nil {
		return nil, err
	}
	return &Session{UserID: row.GithubID, Login: row.Login, row: row}, nil
}

// Logout ends the session.
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if err := a.store.DeleteSession(r.Context(), hash(c.Value)); err != nil {
			http.Error(w, "The session could not be ended. Please try again.", http.StatusInternalServerError)
			return
		}
	}
	http.SetCookie(w, a.cookie(sessionCookie, "", "/", 0))
	w.WriteHeader(http.StatusNoContent)
}

// open decrypts a stored token. When the key was replaced, or the row was
// changed, the session is useless and ends, so that the person can sign in again.
func (a *Auth) open(ctx context.Context, s *Session, data []byte, column string) (ghapi.Secret, error) {
	t, err := a.seal.Open(data, place(s.row.IDHash, column))
	if err != nil {
		a.log.Warn("a session could not be decrypted and was ended", "login", s.Login)
		return "", errors.Join(ErrNoSession, a.store.DeleteSession(ctx, s.row.IDHash))
	}
	return t, nil
}

// token returns a valid user token and renews it when it is about to expire.
func (a *Auth) token(ctx context.Context, s *Session) (ghapi.Secret, error) {
	h := s.row.IDHash
	if s.row.TokenExpiresAt == nil || time.Until(*s.row.TokenExpiresAt) > 2*time.Minute {
		return a.open(ctx, s, s.row.AccessToken, "access")
	}
	if s.row.RefreshToken == nil {
		return "", ErrNoSession
	}
	old, err := a.open(ctx, s, s.row.RefreshToken, "refresh")
	if err != nil {
		return "", err
	}
	t, err := a.exchange(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {old.Reveal()}})
	if err != nil {
		// A refresh token works once. Perhaps a parallel request just used it.
		if row, rerr := a.store.SessionByHash(ctx, h); rerr == nil && row.TokenExpiresAt != nil && row.TokenExpiresAt.After(*s.row.TokenExpiresAt) {
			s.row = row
			return a.open(ctx, s, row.AccessToken, "access")
		}
		return "", errors.Join(ErrNoSession, err)
	}
	return t.access, a.store.UpdateSessionTokens(ctx, db.UpdateSessionTokensParams{
		IDHash: h, AccessToken: a.seal.Seal(t.access, place(h, "access")), RefreshToken: a.sealOptional(t.refresh, place(h, "refresh")), TokenExpiresAt: t.expires,
	})
}

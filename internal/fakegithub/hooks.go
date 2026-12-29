package fakegithub

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"time"
)

// Webhooks sends events to a URL from now on. onError may be nil.
func (s *Server) Webhooks(target, secret string, onError func(error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hookURL, s.hookSecret, s.hookErr = target, secret, onError
}

// Emit sends an event for a repo or an org, signed like GitHub signs it.
// extra is merged into the payload.
func (s *Server) Emit(event, action string, account *Account, r *Repo, extra map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emit(event, action, account, r, extra)
}

func (s *Server) emit(event, action string, account *Account, r *Repo, extra map[string]any) {
	p := obj{"action": action, "sender": obj{"login": "someone"}}
	for id, in := range s.insts {
		if in.account.ID == account.ID && (p["installation"] == nil || id < p["installation"].(obj)["id"].(int64)) {
			p["installation"] = obj{"id": id}
		}
	}
	if r != nil {
		p["repository"] = repoJSON(r, "")
	}
	for k, v := range extra {
		p[k] = v
	}
	if s.hookURL == "" {
		return
	}
	body, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	s.deliveries++
	id := fmt.Sprintf("%08x-0000-4000-8000-%s", s.deliveries, randomHex(6))
	target, secret, onErr := s.hookURL, s.hookSecret, s.hookErr
	s.hooks.Go(func() {
		if err := Deliver(target, secret, event, id, body); err != nil && onErr != nil {
			onErr(err)
		}
	})
}

// EmitPush sends a push event for the head of a branch.
func (s *Server) EmitPush(r *Repo, branch string) {
	s.Emit("push", "", r.Owner, r, map[string]any{"ref": "refs/heads/" + branch, "after": s.Ref(r, "refs/heads/"+branch)})
}

// WaitHooks waits until every event was delivered.
func (s *Server) WaitHooks() { s.hooks.Wait() }

// Deliver sends one signed webhook request.
func Deliver(target, secret, event, id string, body []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-GitHub-Delivery", id)
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(m.Sum(nil)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to save
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook %s: %s", event, resp.Status)
	}
	return nil
}

func escape(s string) string { return url.QueryEscape(s) }

var page1 = template.Must(template.New("login").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Fake GitHub</title>
<style>body{font:16px system-ui;max-width:28rem;margin:4rem auto;padding:0 1rem}a{display:block;padding:.6rem .8rem;margin:.4rem 0;border:1px solid #bbb;border-radius:6px;color:inherit;text-decoration:none}a:hover{background:#f3f3f3}</style>
<h1>Fake GitHub</h1><p>This is test data, not github.com. Sign in as:</p>
{{range .}}<a href="{{.Href}}">{{.Login}}</a>{{end}}</html>`))

func loginPage(w http.ResponseWriter, r *http.Request, s *Server) {
	type item struct{ Login, Href string }
	var list []item
	for _, a := range s.accounts {
		if a.Org {
			continue
		}
		q := r.URL.Query()
		q.Set("login", a.Login)
		list = append(list, item{a.Login, "?" + q.Encode()})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Login < list[j].Login })
	q := r.URL.Query()
	q.Set("cancel", "1")
	list = append(list, item{"Cancel", "?" + q.Encode()})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = page1.Execute(w, list)
}

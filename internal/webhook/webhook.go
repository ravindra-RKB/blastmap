// Package webhook receives GitHub events.
//
// A delivery is checked, recorded once and turned into a sync job. Nothing in
// the payload is written to the graph. The signature covers only the body, so
// the event name and the delivery id could be changed by someone who captured
// an old delivery. All they could cause is one more read of the current state.
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"blastmap/internal/ghapi"
	"blastmap/internal/orgsync"
	"blastmap/internal/store"
	"blastmap/internal/store/db"
)

// MaxBody is GitHub's own limit for a payload.
const MaxBody = 25 << 20

// Handler receives webhooks.
type Handler struct {
	Store  *store.Store
	Secret ghapi.Secret
	Log    *slog.Logger
	// Delay lets a burst of events become one job.
	Delay time.Duration
}

var deliveryID = regexp.MustCompile(`^[0-9a-fA-F-]{8,64}$`)

// Sign returns the signature header value for a body.
func Sign(secret ghapi.Secret, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret.Reveal()))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func (h *Handler) verify(header string, body []byte) bool {
	return h.Secret != "" && hmac.Equal([]byte(header), []byte(Sign(h.Secret, body)))
}

type payload struct {
	Action       string `json:"action"`
	Ref          string `json:"ref"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
	Repository *struct {
		ID            int64  `json:"id"`
		DefaultBranch string `json:"default_branch"`
	} `json:"repository"`
	PullRequest *struct {
		Number int `json:"number"`
	} `json:"pull_request"`
	CheckSuite *struct {
		HeadSHA string `json:"head_sha"`
	} `json:"check_suite"`
	SHA string `json:"sha"` // of a commit status
}

// Nearly all payloads are small. Anybody can send a body, and it has to be read
// before its signature can be checked, so only a few large ones may be in
// memory at the same time.
const smallBody = 1 << 20

func (h *Handler) read(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	src := http.MaxBytesReader(w, r.Body, MaxBody)
	body, err := io.ReadAll(io.LimitReader(src, smallBody))
	if err != nil || len(body) < smallBody {
		return body, err
	}
	select {
	case large <- struct{}{}:
		defer func() { <-large }()
	case <-time.After(10 * time.Second):
		return nil, errors.New("too many large deliveries")
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	rest, err := io.ReadAll(src)
	return append(body, rest...), err
}

var large = make(chan struct{}, 4)

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := h.read(w, r)
	if err != nil {
		http.Error(w, "body is too large or incomplete", http.StatusRequestEntityTooLarge)
		return
	}
	if !h.verify(r.Header.Get("X-Hub-Signature-256"), body) {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	event, id := r.Header.Get("X-GitHub-Event"), r.Header.Get("X-GitHub-Delivery")
	if event == "" || !deliveryID.MatchString(id) {
		http.Error(w, "missing event or delivery id", http.StatusBadRequest)
		return
	}
	var p payload
	if err := json.Unmarshal(body, &p); err != nil {
		http.Error(w, "body is not JSON", http.StatusBadRequest)
		return
	}
	status, note := http.StatusAccepted, "queued"
	// The delivery and its job are saved together. If queueing fails, GitHub can
	// deliver again and the id is not blocked.
	err = h.Store.Tx(r.Context(), func(q *db.Queries) error {
		n, err := q.InsertDelivery(r.Context(), db.InsertDeliveryParams{DeliveryID: strings.ToLower(id), Event: event})
		if err != nil {
			return err
		}
		if n == 0 {
			status, note = http.StatusOK, "already received"
			return nil
		}
		used, err := h.queue(q, r, event, &p)
		if !used {
			note = "ignored"
		}
		return err
	})
	if err != nil {
		h.Log.Error("webhook", "event", event, "delivery", id, "error", err)
		http.Error(w, "could not save the delivery", http.StatusInternalServerError)
		return
	}
	h.Log.Info("webhook", "event", event, "action", p.Action, "delivery", id, "result", note)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, note+"\n")
}

func (h *Handler) queue(q *db.Queries, r *http.Request, event string, p *payload) (bool, error) {
	ctx := r.Context()
	if event == "installation" {
		return true, orgsync.QueueInstallations(ctx, q)
	}
	org, err := q.OrgByInstallation(ctx, p.Installation.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		// Perhaps an installation event was lost.
		return true, orgsync.QueueInstallations(ctx, q)
	} else if err != nil {
		return false, err
	}
	switch event {
	case "installation_repositories", "organization", "team", "team_add", "membership":
		return true, orgsync.QueueOrg(ctx, q, org.ID)
	case "repository":
		if p.Repository != nil {
			if err := orgsync.QueueRepo(ctx, q, org.ID, p.Repository.ID, h.Delay); err != nil {
				return true, err
			}
		}
		// Names, visibility and the repo list are part of the org graph.
		return true, orgsync.QueueOrg(ctx, q, org.ID)
	case "push":
		if p.Repository == nil || p.Ref != "refs/heads/"+p.Repository.DefaultBranch {
			return false, nil
		}
		return true, orgsync.QueueRepo(ctx, q, org.ID, p.Repository.ID, h.Delay)
	case "member":
		if p.Repository == nil {
			return false, nil
		}
		return true, orgsync.QueueRepo(ctx, q, org.ID, p.Repository.ID, h.Delay)
	case "pull_request", "pull_request_review":
		if p.Repository == nil || p.PullRequest == nil {
			return false, nil
		}
		return true, orgsync.QueuePull(ctx, q, org.ID, p.Repository.ID, p.PullRequest.Number, h.Delay)
	case "check_suite", "status":
		sha := p.SHA
		if p.CheckSuite != nil {
			sha = p.CheckSuite.HeadSHA
		}
		if p.Repository == nil || sha == "" {
			return false, nil
		}
		numbers, err := q.PullsByHead(ctx, db.PullsByHeadParams{OrgID: org.ID, GithubID: p.Repository.ID, HeadSha: sha})
		if err != nil {
			return true, err
		}
		for _, n := range numbers {
			if err := orgsync.QueuePull(ctx, q, org.ID, p.Repository.ID, int(n), h.Delay); err != nil {
				return true, err
			}
		}
		return len(numbers) > 0, nil
	}
	return false, nil
}

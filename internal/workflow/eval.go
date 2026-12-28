package workflow

import "strings"

// Tri is a three-valued boolean.
type Tri int

// Three-valued results. Unknown means the condition depends on something we
// cannot see.
const (
	Unknown Tri = iota
	True
	False
)

// Guard describes why an outside attacker cannot satisfy a condition.
type Guard string

// Guard kinds.
const (
	GuardNone        Guard = ""
	GuardSameRepo    Guard = "same-repo"   // only branches of this repo, not forks
	GuardAssociation Guard = "association" // author must be a member or collaborator
	GuardActor       Guard = "actor"       // a specific account
	GuardLabel       Guard = "label"       // a maintainer must add a label
	GuardMerged      Guard = "merged"      // a maintainer must merge first
	GuardEvent       Guard = "event"       // not reachable by this event
)

// Reach reports whether an outside attacker can satisfy the condition when the
// workflow is started by event. When the answer is False, the guard says why.
// An empty condition is True.
func Reach(cond, event string) (Tri, Guard) {
	if strings.TrimSpace(cond) == "" {
		return True, GuardNone
	}
	e, err := ParseCondition(cond)
	if err != nil || e == nil {
		return Unknown, GuardNone
	}
	ev := &evaluator{event: event}
	return ev.eval(e)
}

type evaluator struct{ event string }

func (ev *evaluator) eval(e *Expr) (Tri, Guard) {
	switch e.Op {
	case OpLit:
		if e.Kind == LitBool {
			return tri(e.Name == "true"), GuardNone
		}
		return Unknown, GuardNone
	case OpNot:
		// Not(guarded) means "everyone except the trusted group": reachable.
		r, _ := ev.eval(e.Args[0])
		switch r {
		case True:
			return False, GuardEvent
		case False:
			return True, GuardNone
		}
		return Unknown, GuardNone
	case OpBin:
		return ev.bin(e)
	case OpRef:
		switch e.Name {
		case "github.event.pull_request.merged":
			return False, GuardMerged
		case "github.event.pull_request.head.repo.fork":
			return True, GuardNone
		case "github.event.issue.pull_request":
			return True, GuardNone
		}
	case OpCall:
		return ev.call(e)
	}
	return Unknown, GuardNone
}

func (ev *evaluator) bin(e *Expr) (Tri, Guard) {
	a, b := e.Args[0], e.Args[1]
	switch e.Name {
	case "&&":
		ra, ga := ev.eval(a)
		rb, gb := ev.eval(b)
		// Prefer reporting a hard guard over a label or merge guard.
		if ra == False && (rb != False || !soft(ga)) {
			return False, ga
		}
		if rb == False {
			return False, gb
		}
		if ra == True && rb == True {
			return True, GuardNone
		}
		return Unknown, GuardNone
	case "||":
		ra, ga := ev.eval(a)
		rb, gb := ev.eval(b)
		if ra == True || rb == True {
			return True, GuardNone
		}
		if ra == False && rb == False {
			if soft(gb) {
				return False, gb // the easier way in decides
			}
			return False, ga
		}
		return Unknown, GuardNone
	case "==", "!=":
		r, g := ev.equal(a, b)
		if e.Name == "==" {
			return r, g
		}
		switch r {
		case True:
			return False, GuardEvent
		case False:
			return True, GuardNone
		}
	}
	return Unknown, GuardNone
}

func soft(g Guard) bool { return g == GuardLabel || g == GuardMerged }

func (ev *evaluator) equal(a, b *Expr) (Tri, Guard) {
	if a.Op == OpLit && b.Op == OpRef {
		a, b = b, a
	}
	if a.Op != OpRef {
		return Unknown, GuardNone
	}
	if b.Op == OpRef {
		x, y := a.Name, b.Name
		if y != "github.repository" {
			x, y = y, x
		}
		if y == "github.repository" && isForkRepoRef(x) {
			return False, GuardSameRepo
		}
		return Unknown, GuardNone
	}
	if b.Op != OpLit {
		return Unknown, GuardNone
	}
	lit := strings.ToLower(b.Name)
	switch {
	case a.Name == "github.event_name":
		if lit == ev.event {
			return True, GuardNone
		}
		return False, GuardEvent
	case isForkRepoRef(a.Name):
		return False, GuardSameRepo // compared with a fixed repo name
	case a.Name == "github.event.pull_request.head.repo.fork":
		if lit == "true" {
			return True, GuardNone
		}
		return False, GuardSameRepo
	case a.Name == "github.event.pull_request.merged":
		if lit == "true" {
			return False, GuardMerged
		}
		return True, GuardNone
	case strings.HasSuffix(a.Name, ".author_association"):
		return association(lit)
	case isActorRef(a.Name):
		return False, GuardActor
	case a.Name == "github.event.label.name":
		return False, GuardLabel
	case a.Name == "github.event.workflow_run.event":
		// The attacker chooses a pull request event.
		if strings.HasPrefix(lit, "pull_request") {
			return Unknown, GuardNone
		}
		return False, GuardEvent
	}
	return Unknown, GuardNone
}

func association(lit string) (Tri, Guard) {
	switch lit {
	case "owner", "member", "collaborator":
		return False, GuardAssociation
	}
	return Unknown, GuardNone // contributor, none, ...
}

func (ev *evaluator) call(e *Expr) (Tri, Guard) {
	switch e.Name {
	case "always", "success":
		return True, GuardNone
	case "contains":
		if len(e.Args) != 2 {
			return Unknown, GuardNone
		}
		hay, needle := e.Args[0], e.Args[1]
		if hay.Op == OpRef && strings.HasPrefix(hay.Name, "github.event.") && strings.Contains(hay.Name, "labels") {
			return False, GuardLabel
		}
		if needle.Op == OpRef {
			text := hay.literalText()
			switch {
			case text == "":
			case strings.HasSuffix(needle.Name, ".author_association"):
				lower := strings.ToLower(text)
				if !strings.Contains(lower, "contributor") && !strings.Contains(lower, "none") && !strings.Contains(lower, "first_time") {
					return False, GuardAssociation
				}
			case isActorRef(needle.Name):
				return False, GuardActor
			case needle.Name == "github.event_name":
				want := ev.event
				if strings.HasPrefix(strings.TrimSpace(text), "[") {
					want = `"` + want + `"`
				}
				return tri(strings.Contains(strings.ToLower(text), want)), guardIfAbsent(text, want)
			}
		}
	}
	return Unknown, GuardNone
}

func guardIfAbsent(text, want string) Guard {
	if strings.Contains(strings.ToLower(text), want) {
		return GuardNone
	}
	return GuardEvent
}

// literalText returns the text of 'x' or fromJSON('x').
func (e *Expr) literalText() string {
	if e.Op == OpLit {
		return e.Name
	}
	if e.Op == OpCall && e.Name == "fromjson" && len(e.Args) == 1 && e.Args[0].Op == OpLit {
		return e.Args[0].Name
	}
	return ""
}

func isForkRepoRef(s string) bool {
	switch s {
	case "github.event.pull_request.head.repo.full_name",
		"github.event.workflow_run.head_repository.full_name",
		"github.event.pull_request.head.repo.owner.login",
		"github.event.pull_request.head.user.login",
		"github.event.workflow_run.head_repository.owner.login":
		return true
	}
	return false
}

func isActorRef(s string) bool {
	switch s {
	case "github.actor", "github.triggering_actor", "github.actor_id",
		"github.event.sender.login", "github.event.pull_request.user.login",
		"github.event.comment.user.login", "github.event.issue.user.login",
		"github.event.workflow_run.actor.login":
		return true
	}
	return false
}

func tri(b bool) Tri {
	if b {
		return True
	}
	return False
}

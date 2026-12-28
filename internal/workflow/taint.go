package workflow

import "strings"

// Audience says who can start a workflow with a given event, and whether the
// run has the repository's token and secrets.
type Audience int

// Audiences, from least to most dangerous.
const (
	// AudienceTrusted needs write access to the repository.
	AudienceTrusted Audience = iota
	// AudienceSandboxed can be started from a fork, but GitHub gives such runs
	// a read-only token and no secrets.
	AudienceSandboxed
	// AudienceAnyone can be started by any GitHub user and runs with the
	// repository's token and secrets.
	AudienceAnyone
)

// EventAudience classifies an event.
func EventAudience(event string) Audience {
	switch event {
	case "pull_request_target", "issue_comment", "issues", "discussion", "discussion_comment", "workflow_run", "fork", "watch":
		return AudienceAnyone
	case "pull_request", "pull_request_review", "pull_request_review_comment":
		return AudienceSandboxed
	}
	return AudienceTrusted
}

// untrusted lists context values that an outside user controls as free text,
// with the events that fill them. Numeric ids, SHAs and logins are left out:
// they cannot carry shell syntax.
// Source: https://docs.github.com/en/actions/concepts/security/script-injections
var untrusted = []struct {
	path   string
	events []string
}{
	{"github.event.issue.title", []string{"issues", "issue_comment"}},
	{"github.event.issue.body", []string{"issues", "issue_comment"}},
	{"github.event.comment.body", []string{"issue_comment", "discussion_comment", "pull_request_review_comment"}},
	{"github.event.discussion.title", []string{"discussion", "discussion_comment"}},
	{"github.event.discussion.body", []string{"discussion", "discussion_comment"}},
	{"github.event.review.body", []string{"pull_request_review"}},
	{"github.event.pull_request.title", prEvents},
	{"github.event.pull_request.body", prEvents},
	{"github.event.pull_request.head.ref", prEvents},
	{"github.event.pull_request.head.label", prEvents},
	{"github.event.pull_request.head.repo.default_branch", prEvents},
	{"github.event.pull_request.head.repo.description", prEvents},
	{"github.event.pull_request.head.repo.homepage", prEvents},
	{"github.head_ref", prEvents},
	{"github.event.workflow_run.head_branch", []string{"workflow_run"}},
	{"github.event.workflow_run.display_title", []string{"workflow_run"}},
	{"github.event.workflow_run.head_commit.message", []string{"workflow_run"}},
	{"github.event.workflow_run.head_commit.author.name", []string{"workflow_run"}},
	{"github.event.workflow_run.head_commit.author.email", []string{"workflow_run"}},
	{"github.event.workflow_run.head_repository.description", []string{"workflow_run"}},
	{"github.event.workflow_run.pull_requests.*.head.ref", []string{"workflow_run"}},
	{"github.event.head_commit.message", []string{"push"}},
	{"github.event.head_commit.author.name", []string{"push"}},
	{"github.event.head_commit.author.email", []string{"push"}},
	{"github.event.commits.*.message", []string{"push"}},
	{"github.event.commits.*.author.name", []string{"push"}},
	{"github.event.commits.*.author.email", []string{"push"}},
}

var prEvents = []string{"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"}

// UntrustedEvents returns the events under which the reference holds text that
// an outside user wrote. The result is empty for trusted references.
func UntrustedEvents(ref string) []string {
	whole := strings.HasSuffix(ref, ".**")
	ref = strings.TrimSuffix(ref, ".**")
	set := map[string]bool{}
	for _, u := range untrusted {
		if pathMatch(u.path, ref) || whole && strings.HasPrefix(u.path, ref+".") {
			for _, e := range u.events {
				set[e] = true
			}
		}
	}
	return sortedKeys(set)
}

// pathMatch compares dotted paths. "*" matches any one segment on either side,
// and numeric indexes match "*".
func pathMatch(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	if len(as) != len(bs) {
		return false
	}
	for i := range as {
		if as[i] != bs[i] && as[i] != "*" && bs[i] != "*" {
			return false
		}
	}
	return true
}

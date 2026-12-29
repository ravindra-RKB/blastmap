package ghapi

import "time"

// The parts of GitHub's documented responses that we use.

// Account is a user or an organization.
type Account struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Type  string `json:"type"` // User, Organization or Bot
}

// Installation is one installation of the app.
type Installation struct {
	ID          int64      `json:"id"`
	Account     Account    `json:"account"`
	SuspendedAt *time.Time `json:"suspended_at"`
}

// Permissions are what the caller, a team or a person can do in a repo.
type Permissions struct {
	Admin    bool `json:"admin"`
	Maintain bool `json:"maintain"`
	Push     bool `json:"push"`
	Triage   bool `json:"triage"`
	Pull     bool `json:"pull"`
}

// Repository is a repository.
type Repository struct {
	ID            int64       `json:"id"`
	Name          string      `json:"name"`
	FullName      string      `json:"full_name"`
	Owner         Account     `json:"owner"`
	Private       bool        `json:"private"`
	Archived      bool        `json:"archived"`
	DefaultBranch string      `json:"default_branch"`
	Permissions   Permissions `json:"permissions"`
}

// Team is a team.
type Team struct {
	ID     int64  `json:"id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	Parent *Team  `json:"parent"`
}

// Collaborator is a person with access to a repo.
type Collaborator struct {
	Account
	Permissions Permissions `json:"permissions"`
	RoleName    string      `json:"role_name"`
}

// SecretName is all that GitHub ever shows of a secret.
type SecretName struct {
	Name       string `json:"name"`
	Visibility string `json:"visibility"`
}

// Environment is a deployment environment.
type Environment struct {
	Name            string `json:"name"`
	ProtectionRules []struct {
		Type string `json:"type"` // required_reviewers, wait_timer or branch_policy
	} `json:"protection_rules"`
}

// PullRequest is a pull request.
type PullRequest struct {
	Number    int       `json:"number"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	State     string    `json:"state"`
	Draft     bool      `json:"draft"`
	User      Account   `json:"user"`
	Mergeable *bool     `json:"mergeable"` // only when one is read by number; null while GitHub works it out
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Head      PullSide  `json:"head"`
	Base      PullSide  `json:"base"`

	RequestedReviewers []Account `json:"requested_reviewers"`
	RequestedTeams     []Team    `json:"requested_teams"`
}

// PullSide is the head or the base of a pull request.
type PullSide struct {
	Ref  string      `json:"ref"`
	SHA  string      `json:"sha"`
	Repo *Repository `json:"repo"` // null when the fork was deleted
}

// PullFile is one changed file.
type PullFile struct {
	Name     string `json:"filename"`
	Previous string `json:"previous_filename"`
	Status   string `json:"status"` // added, removed, modified, renamed, copied, changed or unchanged
	SHA      string `json:"sha"`    // of the content
}

// Review is a review of a pull request.
type Review struct {
	User   Account `json:"user"`
	State  string  `json:"state"` // APPROVED, CHANGES_REQUESTED, COMMENTED, DISMISSED or PENDING
	Commit string  `json:"commit_id"`
}

// CheckRun is one check of a commit.
type CheckRun struct {
	Name       string `json:"name"`
	Status     string `json:"status"` // completed, or one of several words for "not yet"
	Conclusion string `json:"conclusion"`
}

// CommitStatus is the older form of a check.
type CommitStatus struct {
	Context string `json:"context"`
	State   string `json:"state"` // success, pending, failure or error
}

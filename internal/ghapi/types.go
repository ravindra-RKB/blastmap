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

// Package workflow parses GitHub Actions workflow and action files.
//
// Input is hostile: every entry point enforces size, depth and node limits and
// returns problems instead of panicking. The package does no I/O.
package workflow

// KV is a mapping entry with the position of its value.
type KV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Line  int    `json:"line"`
	// firstLine is the line on which the first character of Value sits, or 0
	// when lines inside Value cannot be mapped back to the file exactly.
	firstLine int
}

// LineAt returns the file line of the byte offset inside Value.
func (kv KV) LineAt(offset int) int { return lineAt(kv.Value, offset, kv.Line, kv.firstLine) }

// Trigger is one event under "on:".
type Trigger struct {
	Event    string   `json:"event"`
	Types    []string `json:"types,omitempty"`
	Branches []string `json:"branches,omitempty"`
	Line     int      `json:"line"`
}

// Permissions is a "permissions:" block.
type Permissions struct {
	// All is "read-all", "write-all", or empty.
	All    string            `json:"all,omitempty"`
	Scopes map[string]string `json:"scopes,omitempty"`
	Lines  map[string]int    `json:"-"`
	Line   int               `json:"line"`
}

// Workflow is a parsed workflow file.
type Workflow struct {
	Path        string
	Name        string
	Triggers    []Trigger
	Permissions *Permissions
	Env         []KV
	Jobs        []*Job
	// CallInputs are the inputs declared under on.workflow_call.
	CallInputs []string
	Problems   []Problem
}

// Job is one entry under "jobs:".
type Job struct {
	ID              string
	Name            string
	Line            int
	If              string
	IfLine          int
	RunsOn          []string
	Needs           []string
	Permissions     *Permissions
	Env             []KV
	Environment     string
	EnvironmentLine int
	Matrix          map[string][]string
	HasMatrix       bool
	MatrixDynamic   bool
	Steps           []*Step
	Outputs         []KV

	// Reusable workflow call.
	Uses           string
	UsesLine       int
	UsesComment    string
	With           []KV
	Secrets        []KV
	SecretsInherit bool
	SecretsLine    int

	// Credentials and env of containers and services.
	ContainerValues []KV
	ContainerImage  string
	ContainerLine   int
}

// Step is one entry under "steps:".
type Step struct {
	Index int
	ID    string
	Name  string
	Line  int
	If    string

	Uses        string
	UsesLine    int
	UsesComment string
	With        []KV

	Run        string
	RunLine    int
	runFirst   int
	Shell      string
	WorkingDir string

	Env []KV
}

// RunLineAt maps a byte offset inside Run to a file line.
func (s *Step) RunLineAt(offset int) int { return lineAt(s.Run, offset, s.RunLine, s.runFirst) }

// Input returns the value of a with: key, matched without regard to case.
func (s *Step) Input(name string) (KV, bool) {
	for _, kv := range s.With {
		if equalFold(kv.Key, name) {
			return kv, true
		}
	}
	return KV{}, false
}

// Action is a parsed action.yml.
type Action struct {
	Path     string
	Name     string
	Using    string // composite, node24, docker, ...
	Image    string
	Inputs   map[string]string // name to default value
	Steps    []*Step
	Problems []Problem
}

// Problem is something that could not be analyzed.
type Problem struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

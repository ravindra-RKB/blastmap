# METADATA
# title: Job token has more permissions than its steps need
# description: |
#   A write scope is granted that no recognized step uses. The rule compares the
#   permissions block with a table of what well-known actions and gh commands
#   need. It stays silent when any step is unknown.
# custom:
#   id: excessive-permissions
#   help: Remove the scope, or set it only on the job that needs it.
package blastmap.rules.excessive_permissions

import rego.v1

jobs := [n | some n in input.nodes; n.kind == "job"; n.props.permissions.known; not n.props.permissions.assumed]

# Jobs governed by the same permissions block.
block[[n.repo, n.props.permissions.file, n.props.permissions.line]] contains n.key if some n in jobs

job[n.key] := n if some n in jobs

writes(n, scope) if n.props.permissions.scopes[scope].access == "write"

decided(n, scope) if {
	n.props.needs.unknown == ""
	not n.props.needs.undecided[scope]
}

decided(n, scope) if n.props.needs.scopes[scope]

needed(n, scope) if n.props.needs.scopes[scope]

# Scopes of a block that every governed job is known not to need.
unused[id] contains scope if {
	some id, keys in block
	some key in keys
	some scope, _ in job[key].props.permissions.scopes
	writes(job[key], scope)
	every k in keys {
		decided(job[k], scope)
		not needed(job[k], scope)
	}
}

finding contains f if {
	some id, scopes in unused
	keys := sort([k | some k in block[id]])
	n := job[keys[0]]
	list := sort([s | some s in scopes])
	f := {
		"node": n.key,
		"confidence": "inferred",
		"reason": "based on a table of what known actions and commands need",
		"evidence": [{"repo": n.repo, "file": n.props.permissions.file, "line": id[2]}],
		"message": sprintf("write access to %s is granted, but no step appears to use it", [concat(", ", list)]),
		"scopes": list,
	}
}

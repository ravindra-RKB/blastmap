# METADATA
# title: Secret is exposed to an unpinned third-party action
# description: |
#   A job that receives a secret also runs a third-party action by tag or
#   branch. Every step of a job runs on the same machine as the secret, so the
#   action can read it even if the secret is not passed to it.
# custom:
#   id: secret-exposed-to-unpinned-action
#   help: Pin the action to a commit, or move it to a job that does not use the secret.
package blastmap.rules.secret_exposed

import rego.v1

secrets_of[job] contains e.dst if {
	some e in input.edges
	e.kind == "reads_secret"
	job := e.src
}

names[n.key] := n.name if {
	some n in input.nodes
	n.kind == "secret"
}

finding contains f if {
	some e in input.edges
	e.kind == "uses_action"
	e.props.third_party
	not e.props.pinned
	not e.props.tag_only
	not e.props.same_source
	secrets := secrets_of[e.src]
	list := concat(", ", sort([names[s] | some s in secrets]))
	f := {
		"edge": e.id,
		"targets": sort([s | some s in secrets]),
		"message": sprintf("%s runs in a job that receives %s", [e.props.uses, list]),
	}
}

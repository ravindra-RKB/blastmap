# METADATA
# title: Third-party action is not pinned to a commit
# description: |
#   The action is referenced by a tag or branch, and the workflow is not covered
#   by actions.lock. Whoever can move that tag runs code in this job.
# custom:
#   id: unpinned-action
#   help: Pin the action to a full commit SHA with the version in a comment, or lock the workflow with "gh actions-lock".
package blastmap.rules.unpinned_action

import rego.v1

finding contains f if {
	some e in input.edges
	e.kind == "uses_action"
	e.props.third_party
	not e.props.pinned
	not e.props.container
	not e.props.nested
	not e.props.tag_only
	f := {"edge": e.id, "message": sprintf("%s can change without a change in this repository", [e.props.uses])}
}

# An action that is itself fine can call another one by tag.
finding contains f if {
	some e in input.edges
	e.kind == "uses_action"
	e.props.third_party
	not e.props.pinned
	e.props.nested
	not e.props.same_source
	f := {"edge": e.id, "message": sprintf("%s calls %s, which is not pinned", [e.props.via, e.props.uses])}
}

# Some reusable workflows refuse to run when they are called by commit.
finding contains f if {
	some e in input.edges
	e.kind == "uses_action"
	e.props.third_party
	e.props.tag_only
	f := {"edge": e.id, "note": true, "message": sprintf("%s has to be used by tag, its project does not allow commits here", [e.props.uses])}
}

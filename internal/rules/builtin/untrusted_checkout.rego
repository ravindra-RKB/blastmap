# METADATA
# title: Pull request code runs with the repository's privileges
# description: |
#   The workflow starts on an event that any GitHub user can cause and that has
#   access to secrets. It checks out code from the pull request and then runs it.
# custom:
#   id: untrusted-checkout
#   help: Use the pull_request event, or split the workflow so that the privileged part never runs code from the pull request.
package blastmap.rules.untrusted_checkout

import rego.v1

finding contains f if {
	some e in input.edges
	e.kind == "injects_into"
	e.props.via == "untrusted-checkout"
	e.grants != "none"
	f := {"edge": e.id, "message": sprintf("%s fetches pull request code (%s), then runs: %s", [e.props.event, e.props.how, e.props.runs])}
}

finding contains f if {
	some e in input.edges
	e.kind == "injects_into"
	e.props.via == "untrusted-checkout"
	e.grants == "none"
	f := {"edge": e.id, "note": true, "message": sprintf("%s fetches pull request code (%s): %s", [e.props.event, e.props.how, e.reason])}
}

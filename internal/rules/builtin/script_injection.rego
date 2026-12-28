# METADATA
# title: Untrusted text is pasted into a script
# description: |
#   GitHub replaces the expression before the shell starts, so text such as a
#   pull request title becomes part of the program.
# custom:
#   id: script-injection
#   help: Pass the value through an environment variable and use "$NAME" in the script.
package blastmap.rules.script_injection

import rego.v1

finding contains f if {
	some e in input.edges
	e.kind == "injects_into"
	e.props.via == "script-injection"
	e.grants != "none"
	f := {"edge": e.id, "message": sprintf("%s is written by an outside user and becomes part of a script", [e.props.expression])}
}

finding contains f if {
	some e in input.edges
	e.kind == "injects_into"
	e.props.via == "script-injection"
	e.grants == "none"
	f := {"edge": e.id, "note": true, "message": sprintf("%s becomes part of a script, but %s", [e.props.expression, e.reason])}
}

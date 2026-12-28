package rules

import (
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
)

// allowed is the complete list of functions that rules can call. It is an
// allowlist: a function added to OPA later stays blocked until it is reviewed.
// There is no network (http.send, net.*), no environment (opa.runtime), no
// clock, no randomness, and nothing that builds very large strings on request.
var allowed = []string{
	// operators
	"eq", "equal", "neq", "lt", "lte", "gt", "gte", "assign",
	"plus", "minus", "mul", "div", "rem", "abs", "round", "ceil", "floor", "and", "or",
	"internal.member_2", "internal.member_3", "internal.print",
	// aggregates and collections
	"count", "sum", "product", "max", "min", "sort", "intersection", "union",
	"array.concat", "array.slice", "array.reverse",
	"object.get", "object.keys", "object.remove", "object.filter", "object.subset", "object.union",
	// strings
	"concat", "contains", "startswith", "endswith", "indexof", "lower", "upper", "replace", "split", "sprintf", "substring",
	"trim", "trim_left", "trim_prefix", "trim_right", "trim_suffix", "trim_space", "format_int", "strings.reverse", "strings.count",
	"strings.any_prefix_match", "strings.any_suffix_match", "regex.match", "regex.is_valid", "glob.match", "to_number",
	// types
	"is_array", "is_boolean", "is_null", "is_number", "is_object", "is_set", "is_string", "type_name",
	"semver.compare", "semver.is_valid",
}

// Capabilities returns the restricted OPA capabilities.
var Capabilities = sync.OnceValue(func() *ast.Capabilities {
	full := ast.CapabilitiesForThisVersion()
	ok := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		ok[a] = true
	}
	kept := full.Builtins[:0:0]
	for _, b := range full.Builtins {
		if ok[b.Name] {
			kept = append(kept, b)
		}
	}
	full.Builtins = kept
	full.AllowNet = []string{} // empty means none; nil would mean any
	return full
})

package proof

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
)

// PolicyDigest hashes the typed policy with sorted map keys, ignoring JSON whitespace.
func PolicyDigest(p Policy) string {
	data, _ := json.Marshal(p) // Policy contains only strings, integers, slices and maps.
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data))
}

// RulesDigest identifies the exact embedded decision rules.
func RulesDigest() string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(decisionPolicy)))
}

// ValidateRevisions rejects incomplete or ambiguous evidence identifiers.
func ValidateRevisions(p Policy) error {
	for _, field := range []struct{ name, value string }{
		{"policyRevision", p.PolicyRevision}, {"advisoryRevision", p.AdvisoryRevision},
	} {
		if !revisionPattern.MatchString(field.value) {
			return fmt.Errorf("%s must be a nonempty revision identifier (up to 128 characters)", field.name)
		}
	}
	return nil
}

var revisionPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:/+-]{0,127}$`)

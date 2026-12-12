package remediation

import rego.v1

decision := {"state": "unknown", "reasons": sort(input.invalid)} if {
	count(input.invalid) > 0
} else := {"state": "open", "reasons": sort(array.concat(input.affected, input.gaps))} if {
	count(input.affected) > 0
} else := {"state": "unknown", "reasons": sort(input.gaps)} if {
	count(input.gaps) > 0
} else := {"state": "verified", "reasons": []}

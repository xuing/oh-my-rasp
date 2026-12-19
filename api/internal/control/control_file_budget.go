package control

// The daemon installs the policy it pulls by writing it into the control file
// the agents read, as one JSON string member of the control document, and the
// agents ignore a control file larger than MaxControlFileBytes. A policy version
// is accepted only when the document an agent pulls for it fits that file on
// the fullest host the daemon is budgeted for, so that every daemon can install
// every version the API stores.
//
// The bytes the file spends on a policy are not its length: each quote and
// backslash of the document is escaped once more inside the string, so a rules
// document made of backslashes costs four bytes a backslash (two in compact
// JSON, doubled again).
const (
	// MaxControlFileBytes is the largest control document the agents read. It
	// mirrors max_control_bytes of
	// java-agent/contracts/agent-daemon/control/limits.properties, which is
	// daemon/src/control.rs MAX_CONTROL_BYTES; a test compares the two.
	MaxControlFileBytes = 1 << 20

	// ControlFileEnvelopeBytes is what the daemon writes around the policy: the
	// control_envelope_bytes of the same file. daemon/src/contract_tests.rs
	// measures the fullest host with the daemon's own writer and fails when the
	// file is not that measure rounded up to a KiB; a test here compares this
	// constant with the file.
	ControlFileEnvelopeBytes = 32 << 10

	// PolicyDocumentEnvelopeBytes is what the pulled document holds besides its
	// rules, escaped as the control file escapes it: the policy id, a version
	// of ten digits, the status, the canary percentage, two timestamps with a
	// nine-digit fraction, the default application configuration with a
	// complete decision model, the encoder's newline. Application settings an
	// operator stored beyond those defaults are not bounded here; the daemon
	// refuses a control file that does not fit, whatever the API accepted. A
	// test measures the document the server really serves.
	PolicyDocumentEnvelopeBytes = 2 << 10

	// MaxEscapedRulesBytes is what the rules of a version may cost in the
	// control file.
	MaxEscapedRulesBytes = MaxControlFileBytes - ControlFileEnvelopeBytes - PolicyDocumentEnvelopeBytes
)

// EscapedRulesBytes is what the encoded rules cost inside the control file's
// string: their length, plus one byte for each quote and backslash.
func EscapedRulesBytes(encoded []byte) int {
	escaped := len(encoded)
	for _, b := range encoded {
		if b == '"' || b == '\\' {
			escaped++
		}
	}
	return escaped
}

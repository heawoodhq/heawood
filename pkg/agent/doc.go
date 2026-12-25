// Package agent lets coding agents check a change before they make it. It is a
// guardrail against mistakes, not a security boundary: it reads the command an
// agent proposes, and a command can be written so that it is not seen.
package agent

package iam

// Decision is the outcome of evaluating a request.
type Decision int

// Decisions, from least to most permitted.
const (
	// ImplicitDeny: nothing allows it, or the permissions boundary doesn't.
	ImplicitDeny Decision = iota
	// ExplicitDeny: an unconditional deny applies.
	ExplicitDeny
	// ConditionalAllow: allowed only by statements with conditions.
	ConditionalAllow
	// Allowed by at least one unconditional statement.
	Allowed
)

func (d Decision) String() string {
	return [...]string{"ImplicitDeny", "ExplicitDeny", "ConditionalAllow", "Allow"}[d]
}

// Allows reports whether the request can succeed.
func (d Decision) Allows() bool { return d == Allowed || d == ConditionalAllow }

// Sourced is a statement and where it came from.
type Sourced struct {
	Source    string
	Statement *Statement
}

// Result is a decision and the statements that led to it.
type Result struct {
	Decision Decision
	Evidence []Sourced
}

// Policies are the statements that apply to one principal.
type Policies struct {
	Identity []Sourced
	// Boundary applies only if HasBoundary is set.
	Boundary    []Sourced
	HasBoundary bool
}

// Evaluate asks whether the principal could perform an action on a resource.
// It takes the worst case: conditional allows count and conditional denies,
// which may not apply, are ignored. SCPs, RCPs, session policies and resource
// policies are not considered.
func (p *Policies) Evaluate(action, resource string) Result {
	matching := func(statements []Sourced, effect Effect) []Sourced {
		var out []Sourced
		for _, s := range statements {
			st := s.Statement
			if st.Effect != effect || (effect == Deny && st.Conditional()) {
				continue
			}
			if st.MatchesAction(action) && st.MatchesResource(resource) {
				out = append(out, s)
			}
		}
		return out
	}
	if denies := matching(p.Identity, Deny); len(denies) > 0 {
		return Result{ExplicitDeny, denies}
	}
	allows := matching(p.Identity, Allow)
	if len(allows) == 0 {
		return Result{Decision: ImplicitDeny}
	}
	if p.HasBoundary {
		if denies := matching(p.Boundary, Deny); len(denies) > 0 {
			return Result{ExplicitDeny, denies}
		}
		bounded := matching(p.Boundary, Allow)
		if len(bounded) == 0 {
			return Result{Decision: ImplicitDeny}
		}
		if allConditional(bounded) {
			return Result{ConditionalAllow, allows}
		}
	}
	if allConditional(allows) {
		return Result{ConditionalAllow, allows}
	}
	return Result{Allowed, allows}
}

func allConditional(statements []Sourced) bool {
	for _, s := range statements {
		if !s.Statement.Conditional() {
			return false
		}
	}
	return true
}

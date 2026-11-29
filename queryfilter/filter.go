// Package queryfilter compiles owner-bound predicates without knowing service
// wire DTOs, marketplace fields, SQL, permissions or business units.
package queryfilter

import (
	"errors"
	"math/big"
	"regexp"
	"slices"
	"strings"
)

type Kind uint8

const (
	Text Kind = iota
	Number
	Identifiers
)

type Operator string

const (
	Equal        Operator = "eq"
	NotEqual     Operator = "ne"
	Contains     Operator = "contains"
	NotContains  Operator = "not_contains"
	Greater      Operator = "gt"
	GreaterEqual Operator = "gte"
	Less         Operator = "lt"
	LessEqual    Operator = "lte"
	IsNull       Operator = "is_null"
	NotNull      Operator = "not_null"
)

var ErrInvalid = errors.New("invalid filter plan")
var ErrValue = errors.New("invalid typed filter value")
var decimalPattern = regexp.MustCompile(`^-?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)$`)

// Field is a binding supplied by an owner, not a business-field registry.
type Field struct {
	Kind      Kind
	Operators []Operator
	Sortable  bool
}
type Predicate struct {
	Field    string
	Operator Operator
	Value    string
}
type Group struct {
	Any        bool
	Predicates []Predicate
}
type Sort struct {
	Field      string
	Descending bool
}
type Spec struct {
	Predicates []Predicate
	Groups     []Group
	Sort       []Sort
}

// Value keeps NULL separate from an empty string and from zero. Identifiers use
// Items for membership and Scalar for their owner-defined display/sort value.
type Value struct {
	Scalar *string
	Items  []string
}
type Lookup func(string) Value

type compiledPredicate struct {
	predicate Predicate
	kind      Kind
	folded    string
	number    *big.Rat
}
type compiledGroup struct {
	any        bool
	predicates []compiledPredicate
}
type compiledSort struct {
	sort Sort
	kind Kind
}
type Plan struct {
	predicates []compiledPredicate
	groups     []compiledGroup
	sorts      []compiledSort
}

func numeric(value string) (*big.Rat, error) {
	if len(value) == 0 || len(value) > 128 || !decimalPattern.MatchString(value) {
		return nil, ErrValue
	}
	n, ok := new(big.Rat).SetString(value)
	if !ok {
		return nil, ErrValue
	}
	return n, nil
}

// Compile copies its inputs. Changing the caller's registry/spec afterwards
// cannot alter an admitted plan. Owners retain their stricter wire/unit limits.
func Compile(fields map[string]Field, spec Spec) (*Plan, error) {
	if len(spec.Predicates) > 256 || len(spec.Groups) > 64 || len(spec.Sort) > 32 {
		return nil, ErrInvalid
	}
	plan := &Plan{}
	count := len(spec.Predicates)
	compile := func(in Predicate) (compiledPredicate, error) {
		f, ok := fields[in.Field]
		if !ok || in.Field == "" || len(in.Field) > 256 || f.Kind > Identifiers || !slices.Contains(f.Operators, in.Operator) || len(in.Value) > 8192 {
			return compiledPredicate{}, ErrInvalid
		}
		out := compiledPredicate{predicate: in, kind: f.Kind, folded: strings.ToLower(in.Value)}
		switch in.Operator {
		case IsNull, NotNull, Contains, NotContains:
		case Equal, NotEqual, Greater, GreaterEqual, Less, LessEqual:
			if f.Kind == Identifiers && in.Operator != Equal && in.Operator != NotEqual {
				return out, ErrInvalid
			}
			if f.Kind == Number {
				var err error
				out.number, err = numeric(in.Value)
				if err != nil {
					return out, ErrInvalid
				}
			}
		default:
			return out, ErrInvalid
		}
		return out, nil
	}
	for _, in := range spec.Predicates {
		p, err := compile(in)
		if err != nil {
			return nil, err
		}
		plan.predicates = append(plan.predicates, p)
	}
	for _, in := range spec.Groups {
		count += len(in.Predicates)
		if len(in.Predicates) == 0 || count > 256 {
			return nil, ErrInvalid
		}
		g := compiledGroup{any: in.Any}
		for _, in := range in.Predicates {
			p, err := compile(in)
			if err != nil {
				return nil, err
			}
			g.predicates = append(g.predicates, p)
		}
		plan.groups = append(plan.groups, g)
	}
	seen := map[string]bool{}
	for _, in := range spec.Sort {
		f, ok := fields[in.Field]
		if !ok || in.Field == "" || len(in.Field) > 256 || !f.Sortable || f.Kind > Identifiers || seen[in.Field] {
			return nil, ErrInvalid
		}
		seen[in.Field] = true
		plan.sorts = append(plan.sorts, compiledSort{sort: in, kind: f.Kind})
	}
	return plan, nil
}

func (p *compiledPredicate) match(value Value) (bool, error) {
	if p.predicate.Operator == IsNull {
		return value.Scalar == nil, nil
	}
	if p.predicate.Operator == NotNull {
		return value.Scalar != nil, nil
	}
	if value.Scalar == nil {
		return false, nil
	}
	op := p.predicate.Operator
	if p.kind == Identifiers {
		matched := false
		for _, id := range value.Items {
			if op == Contains || op == NotContains {
				matched = strings.Contains(strings.ToLower(id), p.folded)
			} else {
				matched = id == p.predicate.Value
			}
			if matched {
				break
			}
		}
		if len(value.Items) == 0 {
			return false, nil
		}
		if op == NotEqual || op == NotContains {
			return !matched, nil
		}
		return matched, nil
	}
	if op == Contains || op == NotContains {
		matched := strings.Contains(strings.ToLower(*value.Scalar), p.folded)
		return matched == (op == Contains), nil
	}
	comparison := 0
	if p.kind == Number {
		n, err := numeric(*value.Scalar)
		if err != nil {
			return false, err
		}
		comparison = n.Cmp(p.number)
	} else {
		comparison = strings.Compare(strings.ToLower(*value.Scalar), p.folded)
	}
	switch op {
	case Equal:
		return comparison == 0, nil
	case NotEqual:
		return comparison != 0, nil
	case Greater:
		return comparison > 0, nil
	case GreaterEqual:
		return comparison >= 0, nil
	case Less:
		return comparison < 0, nil
	case LessEqual:
		return comparison <= 0, nil
	}
	return false, ErrInvalid
}

func (p *Plan) Matches(lookup Lookup) (bool, error) {
	if p == nil || lookup == nil {
		return false, ErrInvalid
	}
	for _, term := range p.predicates {
		ok, err := term.match(lookup(term.predicate.Field))
		if err != nil || !ok {
			return false, err
		}
	}
	for _, g := range p.groups {
		matched := !g.any
		for _, term := range g.predicates {
			ok, err := term.match(lookup(term.predicate.Field))
			if err != nil {
				return false, err
			}
			if g.any && ok {
				matched = true
				break
			}
			if !g.any && !ok {
				matched = false
				break
			}
		}
		if !matched {
			return false, nil
		}
	}
	return true, nil
}

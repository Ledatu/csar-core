package queryfilter

import (
	"context"
	"errors"
	"testing"
)

func scalar(s string) Value { return Value{Scalar: &s} }
func registry() map[string]Field {
	return map[string]Field{
		"name":   {Kind: Text, Operators: []Operator{Equal, NotEqual, Contains, NotContains, IsNull, NotNull}, Sortable: true},
		"amount": {Kind: Number, Operators: []Operator{Equal, NotEqual, Greater, GreaterEqual, Less, LessEqual, IsNull, NotNull}, Sortable: true},
		"ids":    {Kind: Identifiers, Operators: []Operator{Equal, NotEqual, Contains, NotContains, IsNull, NotNull}, Sortable: true},
	}
}

func TestTypedPredicatesExactNumbersIdentifiersAndNull(t *testing.T) {
	for _, test := range []struct {
		name      string
		predicate Predicate
		value     Value
		want      bool
	}{
		{"decimal precision", Predicate{"amount", Greater, "9007199254740993.123456788"}, scalar("9007199254740993.123456789"), true},
		{"zero", Predicate{"amount", Equal, "0"}, scalar("0.000"), true},
		{"null is not zero", Predicate{"amount", Equal, "0"}, Value{}, false},
		{"negative does not match null", Predicate{"name", NotEqual, "something"}, Value{}, false},
		{"unicode", Predicate{"name", Contains, "СУМК"}, scalar("Красная сумка"), true},
		{"exact identifier case", Predicate{"ids", Equal, "abc"}, Value{Scalar: scalar("ABC").Scalar, Items: []string{"ABC"}}, false},
		{"no bridge across aliases", Predicate{"ids", Contains, "12 34"}, Value{Scalar: scalar("12 34").Scalar, Items: []string{"12", "34"}}, false},
		{"negative all aliases", Predicate{"ids", NotContains, "12"}, Value{Scalar: scalar("12 34").Scalar, Items: []string{"12", "34"}}, false},
		{"empty is known text", Predicate{"name", IsNull, ""}, scalar(""), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, err := Compile(registry(), Spec{Predicates: []Predicate{test.predicate}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := p.Matches(func(string) Value { return test.value })
			if err != nil || got != test.want {
				t.Fatal(got, err)
			}
		})
	}
}

func TestImmutableGroupsStableSortAndCancellation(t *testing.T) {
	type row struct {
		id           string
		name, amount Value
	}
	rows := []row{{"b", scalar("Сумка"), scalar("1.000000001")}, {"a", scalar("Сумка"), scalar("1.000000001")}, {"c", scalar("other"), Value{}}}
	fields := registry()
	spec := Spec{Groups: []Group{{Any: true, Predicates: []Predicate{{"name", Equal, "сумка"}, {"amount", IsNull, ""}}}}, Sort: []Sort{{Field: "amount", Descending: true}}}
	plan, err := Compile(fields, spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Groups[0].Predicates[0].Value = "changed"
	delete(fields, "name")
	lookup := func(row row, key string) Value {
		if key == "name" {
			return row.name
		}
		return row.amount
	}
	result, err := Select(context.Background(), plan, rows, lookup, func(r row) string { return r.id })
	if err != nil || len(result) != 3 || result[0].id != "a" || result[1].id != "b" || result[2].id != "c" {
		t.Fatal(result, err)
	}
	if rows[0].id != "b" {
		t.Fatal("source was mutated")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = Select(ctx, plan, rows, lookup, func(r row) string { return r.id }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestRejectsUnboundFieldsMalformedNumbersAndOperators(t *testing.T) {
	for _, spec := range []Spec{
		{Predicates: []Predicate{{"unknown", Equal, "0"}}},
		{Predicates: []Predicate{{"amount", Equal, "NaN"}}},
		{Predicates: []Predicate{{"amount", Equal, "1e1000000"}}},
		{Groups: []Group{{Any: true}}},
		{Sort: []Sort{{Field: "name"}, {Field: "name"}}},
	} {
		if _, err := Compile(registry(), spec); !errors.Is(err, ErrInvalid) {
			t.Fatal(spec, err)
		}
	}
	plan, err := Compile(registry(), Spec{Predicates: []Predicate{{"amount", Greater, "0"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = plan.Matches(func(string) Value { return scalar("invalid") }); !errors.Is(err, ErrValue) {
		t.Fatal(err)
	}
}

func TestSingleRowStillValidatesNumericSortValue(t *testing.T) {
	plan, err := Compile(registry(), Spec{Sort: []Sort{{Field: "amount"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Select(context.Background(), plan, []string{"x"}, func(string, string) Value { return scalar("NaN") }, func(s string) string { return s })
	if !errors.Is(err, ErrValue) {
		t.Fatal(err)
	}
}

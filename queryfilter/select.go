package queryfilter

import (
	"context"
	"slices"
	"strings"
)

func compare(a, b *string, kind Kind) (int, error) {
	if a == nil {
		if b == nil {
			return 0, nil
		}
		return -1, nil
	}
	if b == nil {
		return 1, nil
	}
	if kind == Number {
		x, err := numeric(*a)
		if err != nil {
			return 0, err
		}
		y, err := numeric(*b)
		if err != nil {
			return 0, err
		}
		return x.Cmp(y), nil
	}
	return strings.Compare(strings.ToLower(*a), strings.ToLower(*b)), nil
}

// Select never mutates the source slice. NULL sorts first ascending and last
// descending; the exact owner identity breaks ties independently of direction.
func Select[T any](ctx context.Context, plan *Plan, rows []T, lookup func(T, string) Value, identity func(T) string) ([]T, error) {
	if plan == nil || lookup == nil || identity == nil {
		return nil, ErrInvalid
	}
	out := []T{}
	for i, row := range rows {
		if i%64 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		ok, err := plan.Matches(func(key string) Value { return lookup(row, key) })
		if err != nil {
			return nil, err
		}
		if ok {
			// Validate sort keys even for a one-row cohort, where a sort
			// comparator would never run.
			for _, order := range plan.sorts {
				value := lookup(row, order.sort.Field)
				if order.kind == Number && value.Scalar != nil {
					if _, err := numeric(*value.Scalar); err != nil {
						return nil, err
					}
				}
			}
			out = append(out, row)
		}
	}
	var sortErr error
	slices.SortStableFunc(out, func(a, b T) int {
		if sortErr != nil {
			return 0
		}
		for _, order := range plan.sorts {
			c, err := compare(lookup(a, order.sort.Field).Scalar, lookup(b, order.sort.Field).Scalar, order.kind)
			if err != nil {
				sortErr = err
				return 0
			}
			if c != 0 {
				if order.sort.Descending {
					return -c
				}
				return c
			}
		}
		return strings.Compare(identity(a), identity(b))
	})
	if sortErr != nil {
		return nil, sortErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

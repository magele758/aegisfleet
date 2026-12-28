package runbook

import (
	"encoding/json"
	"math/big"
	"reflect"
	"strconv"
	"strings"

	"github.com/magele758/aegisfleet/internal/domain"
)

// closedOps is the complete predicate operator set.
var closedOps = map[string]bool{
	"eq": true, "ne": true, "gt": true, "gte": true, "lt": true,
	"lte": true, "in": true, "not-in": true, "exists": true,
}

// EvaluatePredicates reports whether every predicate in a non-empty group holds
// against the authenticated_probe facts. It fails closed: a missing, unavailable,
// non-scalar, or differently typed fact makes its predicate false.
func EvaluatePredicates(group PredicateGroup, facts []domain.EvidenceFact) bool {
	for _, p := range group.All {
		if !evaluate(p, facts) {
			return false
		}
	}
	return len(group.All) > 0
}

// evaluate requires at least one trusted fact for p.Field, and all of them to satisfy p.
func evaluate(p Predicate, facts []domain.EvidenceFact) bool {
	if !closedOps[p.Op] || (p.SourceTrust != "" && p.SourceTrust != domain.TrustAuthenticatedProbe) {
		return false
	}
	field := normalizeField(p.Field)
	matched := false
	for _, f := range facts {
		if f.SourceTrust != domain.TrustAuthenticatedProbe || normalizeField(f.Field) != field {
			continue
		}
		if f.Unavailable || !holds(p.Op, f.Value, p.Value) {
			return false
		}
		matched = true
	}
	return matched
}

func normalizeField(field string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(field)), "evidence.")
}

func holds(op string, actual, expected any) bool {
	got := scalar(actual)
	if got == nil {
		return false
	}
	switch op {
	case "exists":
		return true
	case "in", "not-in":
		list := reflect.ValueOf(expected)
		if (list.Kind() != reflect.Slice && list.Kind() != reflect.Array) || list.Len() == 0 {
			return false
		}
		found := false
		for i := range list.Len() {
			c, ok := compare(got, scalar(list.Index(i).Interface()))
			if !ok {
				return false
			}
			found = found || c == 0
		}
		return found == (op == "in")
	}

	c, ok := compare(got, scalar(expected))
	if !ok {
		return false
	}
	switch op {
	case "eq":
		return c == 0
	case "ne":
		return c != 0
	}
	if _, numeric := got.(*big.Rat); !numeric {
		return false
	}
	switch op {
	case "gt":
		return c > 0
	case "gte":
		return c >= 0
	case "lt":
		return c < 0
	case "lte":
		return c <= 0
	}
	return false
}

// scalar normalizes v to *big.Rat, string, or bool. It returns nil for anything
// else, including NaN and Inf.
func scalar(v any) any {
	if n, ok := v.(json.Number); ok {
		return number(string(n))
	}
	switch rv := reflect.ValueOf(v); {
	case rv.Kind() == reflect.String:
		return rv.String()
	case rv.Kind() == reflect.Bool:
		return rv.Bool()
	case rv.CanInt():
		return new(big.Rat).SetInt64(rv.Int())
	case rv.CanUint():
		return new(big.Rat).SetUint64(rv.Uint())
	case rv.CanFloat():
		// Shortest decimal form, so float 0.1 equals json.Number "0.1".
		return number(strconv.FormatFloat(rv.Float(), 'g', -1, rv.Type().Bits()))
	}
	return nil
}

func number(s string) any {
	if r, ok := new(big.Rat).SetString(s); ok {
		return r
	}
	return nil
}

// compare orders two scalars; zero means equal. ok is false on a type mismatch.
func compare(a, b any) (c int, ok bool) {
	switch x := a.(type) {
	case *big.Rat:
		if y, ok := b.(*big.Rat); ok {
			return x.Cmp(y), true
		}
	case string:
		if y, ok := b.(string); ok {
			return strings.Compare(x, y), true
		}
	case bool:
		if y, ok := b.(bool); ok {
			if x == y {
				return 0, true
			}
			return 1, true
		}
	}
	return 0, false
}

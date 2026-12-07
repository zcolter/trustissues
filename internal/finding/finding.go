// Package finding holds the result type shared by every analyzer.
package finding

import (
	"fmt"
	"sort"
	"strings"
)

type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var names = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return names[s]
}

func ParseSeverity(v string) (Severity, error) {
	for i, n := range names {
		if strings.EqualFold(v, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want one of %s)", v, strings.Join(names, ", "))
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

type Finding struct {
	RuleID   string            `json:"rule_id"`
	Severity Severity          `json:"severity"`
	Title    string            `json:"title"`
	Target   string            `json:"target"`
	Detail   string            `json:"detail"`
	Location string            `json:"location,omitempty"`
	Line     int               `json:"line,omitempty"`
	Fix      string            `json:"fix,omitempty"`
	Evidence map[string]string `json:"evidence,omitempty"`
}

// Sort orders findings worst first, then by target and rule for stable output.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		if fs[i].Target != fs[j].Target {
			return fs[i].Target < fs[j].Target
		}
		return fs[i].RuleID < fs[j].RuleID
	})
}

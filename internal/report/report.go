// Package report renders findings as text, JSON, or SARIF 2.1.0.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/zcolter/trustissues/internal/finding"
)

var Formats = []string{"json", "sarif", "text"}

func Write(w io.Writer, format string, fs []finding.Finding, scanned int, version string) error {
	finding.Sort(fs)
	switch format {
	case "text":
		return text(w, fs, scanned)
	case "json":
		return writeJSON(w, map[string]any{"scanned": scanned, "findings": nonNil(fs)})
	case "sarif":
		return writeJSON(w, sarif(fs, scanned, version))
	}
	return fmt.Errorf("unknown format %q", format)
}

func nonNil(fs []finding.Finding) []finding.Finding {
	if fs == nil {
		return []finding.Finding{}
	}
	return fs
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func text(w io.Writer, fs []finding.Finding, scanned int) error {
	if len(fs) == 0 {
		_, err := fmt.Fprintf(w, "trustissues: no findings (%d scanned)\n", scanned)
		return err
	}
	var b strings.Builder
	counts := map[finding.Severity]int{}
	for _, f := range fs {
		counts[f.Severity]++
		where := f.Target
		if f.Line > 0 {
			where = fmt.Sprintf("%s:%d", f.Target, f.Line)
		}
		fmt.Fprintf(&b, "%-8s %s  %s\n", strings.ToUpper(f.Severity.String()), f.RuleID, where)
		fmt.Fprintf(&b, "         %s\n         %s\n", f.Title, f.Detail)
		if f.Fix != "" {
			fmt.Fprintf(&b, "         fix: %s\n", f.Fix)
		}
		b.WriteString("\n")
	}
	var parts []string
	for s := finding.Critical; s >= finding.Info; s-- {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	fmt.Fprintf(&b, "%d findings (%s) across %d scanned\n", len(fs), strings.Join(parts, ", "), scanned)
	_, err := io.WriteString(w, b.String())
	return err
}

var (
	sarifLevel = map[finding.Severity]string{
		finding.Critical: "error", finding.High: "error", finding.Medium: "warning",
		finding.Low: "note", finding.Info: "note",
	}
	securitySeverity = map[finding.Severity]float64{
		finding.Critical: 9.5, finding.High: 8.0, finding.Medium: 5.5, finding.Low: 3.0, finding.Info: 0,
	}
)

func sarif(fs []finding.Finding, scanned int, version string) map[string]any {
	type rule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription map[string]string `json:"shortDescription"`
		Help             map[string]string `json:"help"`
		Properties       map[string]any    `json:"properties"`
		sev              finding.Severity
	}
	rules := map[string]*rule{}
	results := []map[string]any{}
	for _, f := range fs {
		r, ok := rules[f.RuleID]
		if !ok {
			help := f.Fix
			if help == "" {
				help = f.Title
			}
			r = &rule{ID: f.RuleID, Name: f.RuleID, ShortDescription: map[string]string{"text": f.Title},
				Help: map[string]string{"text": help}, sev: f.Severity}
			rules[f.RuleID] = r
		}
		if f.Severity > r.sev {
			r.sev = f.Severity
		}

		logical := []map[string]string{{"name": f.Target, "kind": "resource"}}
		var loc map[string]any
		if f.Location != "" && !strings.HasPrefix(f.Location, "aws:") {
			phys := map[string]any{"artifactLocation": map[string]string{"uri": f.Location}}
			if f.Line > 0 {
				phys["region"] = map[string]int{"startLine": f.Line}
			}
			loc = map[string]any{"physicalLocation": phys}
			if f.Target != f.Location {
				loc["logicalLocations"] = logical
			}
		} else {
			loc = map[string]any{"logicalLocations": logical}
		}
		results = append(results, map[string]any{
			"ruleId":    f.RuleID,
			"level":     sarifLevel[f.Severity],
			"message":   map[string]string{"text": f.Title + ": " + f.Detail},
			"locations": []any{loc},
		})
	}

	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ruleList := make([]*rule, 0, len(ids))
	for _, id := range ids {
		r := rules[id]
		r.Properties = map[string]any{
			"security-severity": strconv.FormatFloat(securitySeverity[r.sev], 'f', 1, 64),
			"tags":              []string{"security"},
		}
		ruleList = append(ruleList, r)
	}

	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "trustissues",
				"version":        version,
				"informationUri": "https://github.com/zcolter/trustissues",
				"rules":          ruleList,
			}},
			"results":    results,
			"properties": map[string]int{"scanned": scanned},
		}},
	}
}

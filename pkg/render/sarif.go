package render

import (
	"encoding/json"
	"io"
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/rules"
)

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	ShortDescription sarifText         `json:"shortDescription"`
	Properties       map[string]string `json:"properties"`
}

type sarifResult struct {
	RuleID       string            `json:"ruleId"`
	Level        string            `json:"level"`
	Message      sarifText         `json:"message"`
	Locations    []sarifLocation   `json:"locations"`
	Fingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	Physical struct {
		Artifact struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
	Logical []struct {
		Name string `json:"fullyQualifiedName"`
	} `json:"logicalLocations"`
}

// The score GitHub ranks by, and SARIF's level, for each severity.
var sarifSeverity = map[rules.Severity][2]string{
	rules.Critical: {"9.5", "error"}, rules.High: {"8.0", "error"}, rules.Medium: {"5.5", "warning"},
	rules.Low: {"3.0", "note"}, rules.Info: {"1.0", "note"},
}

// SARIF writes findings in the format code scanning tools read. Findings are
// about cloud resources, not lines of code, so each is placed at the top of
// file, the file that was checked.
func SARIF(w io.Writer, version, file string, findings []rules.Finding) error {
	ruleList, results := []sarifRule{}, []sarifResult{}
	for _, f := range findings {
		level := sarifSeverity[f.Severity]
		if !slices.ContainsFunc(ruleList, func(r sarifRule) bool { return r.ID == f.Rule }) {
			ruleList = append(ruleList, sarifRule{f.Rule, sarifText{f.Title}, map[string]string{"security-severity": level[0]}})
		}
		var message strings.Builder
		message.WriteString(f.Title + ": " + Clean(f.Name) + ". " + Clean(f.Detail) + "\n")
		if f.Path != nil {
			Path(&message, Plain, "", *f.Path)
		}
		message.WriteString("Fix: " + Clean(f.Fix.Summary))
		location := sarifLocation{}
		location.Physical.Artifact.URI = file
		location.Physical.Region.StartLine = 1
		location.Logical = append(location.Logical, struct {
			Name string `json:"fullyQualifiedName"`
		}{string(f.Resource)})
		results = append(results, sarifResult{f.Rule, level[1], sarifText{message.String()}, []sarifLocation{location}, map[string]string{"heawood/v1": f.Key()}})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "heawood", "version": version, "informationUri": "https://github.com/heawoodhq/heawood", "rules": ruleList}},
			"results": results,
		}},
	})
}

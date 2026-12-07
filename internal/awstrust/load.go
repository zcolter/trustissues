package awstrust

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type roleRecord struct {
	RoleName                 string          `json:"RoleName"`
	Arn                      string          `json:"Arn"`
	AssumeRolePolicyDocument json.RawMessage `json:"AssumeRolePolicyDocument"`
}

func fromRecord(rec roleRecord, source string) (Role, bool, error) {
	if len(rec.AssumeRolePolicyDocument) == 0 {
		return Role{}, false, nil
	}
	p, err := ParsePolicy(rec.AssumeRolePolicyDocument)
	if err != nil {
		return Role{}, false, fmt.Errorf("%s: role %s: %w", source, rec.RoleName, err)
	}
	arn := rec.Arn
	if arn == "" {
		arn = rec.RoleName
	}
	return Role{Name: rec.RoleName, ARN: arn, Policy: p, Source: source}, true, nil
}

// RolesFromJSON understands a bare trust policy, `aws iam get-role`, `list-roles`,
// `get-account-authorization-details` output, or a JSON array of any of those.
func RolesFromJSON(data []byte, source string) ([]Role, error) {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "[") {
		var items []json.RawMessage
		if err := json.Unmarshal(data, &items); err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}
		var out []Role
		for _, it := range items {
			rs, err := RolesFromJSON(it, source)
			if err != nil {
				return nil, err
			}
			out = append(out, rs...)
		}
		return out, nil
	}

	var doc struct {
		Statement      json.RawMessage `json:"Statement"`
		Role           *roleRecord     `json:"Role"`
		Roles          []roleRecord    `json:"Roles"`
		RoleDetailList []roleRecord    `json:"RoleDetailList"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	if len(doc.Statement) > 0 {
		p, err := ParsePolicy(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}
		name := strings.TrimSuffix(filepath.Base(source), filepath.Ext(source))
		return []Role{{Name: name, ARN: name, Policy: p, Source: source}}, nil
	}

	recs := append(append([]roleRecord{}, doc.Roles...), doc.RoleDetailList...)
	if doc.Role != nil {
		recs = append(recs, *doc.Role)
	}
	var out []Role
	for _, rec := range recs {
		r, ok, err := fromRecord(rec, source)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, r)
		}
	}
	return out, nil
}

// RolesFromPath loads one file, or every *.json file under a directory.
func RolesFromPath(path string) ([]Role, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	files := []string{path}
	if info.IsDir() {
		files = nil
		err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.EqualFold(filepath.Ext(p), ".json") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		sort.Strings(files)
	}
	var out []Role
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		rs, err := RolesFromJSON(data, f)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

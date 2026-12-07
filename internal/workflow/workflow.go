// Package workflow finds GitHub Actions patterns that hand OIDC tokens or secrets to
// untrusted code.
package workflow

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/zcolter/trustissues/internal/finding"
)

var (
	trustedOwners     = map[string]bool{"actions": true, "github": true}
	untrustedTriggers = []string{"issue_comment", "issues", "pull_request_target", "workflow_run"}
	sha               = regexp.MustCompile(`^[0-9a-f]{40}$`)
	untrustedExpr     = regexp.MustCompile(`\$\{\{\s*(` +
		`github\.event\.(issue|pull_request|discussion)\.(title|body)` +
		`|github\.event\.(comment|review|review_comment|discussion_comment)\.body` +
		`|github\.event\.pull_request\.head\.(ref|label)` +
		`|github\.event\.(head_commit|workflow_run\.head_commit)\.(message|author\.(email|name))` +
		`|github\.event\.commits\[?[^\]\s]*\]?\.(message|author\.(email|name))` +
		`|github\.event\.workflow_run\.head_branch` +
		`|github\.event\.pages\[?[^\]\s]*\]?\.page_name` +
		`|github\.head_ref` +
		`)\s*\}\}`)
	prHeadRef = regexp.MustCompile(`github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/`)
)

type ctx struct {
	path  string
	lines []string
	out   []finding.Finding
}

func (c *ctx) lineOf(needle string) int {
	for i, l := range c.lines {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	return 0
}

func (c *ctx) add(rule string, sev finding.Severity, title, detail, fix, needle string, ev map[string]string) {
	f := finding.Finding{
		RuleID: rule, Severity: sev, Title: title, Detail: detail, Fix: fix,
		Target: c.path, Location: c.path, Evidence: ev,
	}
	if needle != "" {
		f.Line = c.lineOf(needle)
	}
	c.out = append(c.out, f)
}

func triggers(doc map[string]any) map[string]bool {
	on, ok := doc["on"]
	if !ok {
		on = doc["true"]
	}
	out := map[string]bool{}
	switch t := on.(type) {
	case string:
		out[t] = true
	case []any:
		for _, x := range t {
			out[fmt.Sprint(x)] = true
		}
	case map[string]any:
		for k := range t {
			out[k] = true
		}
	}
	return out
}

func grantsIDToken(perms any) bool {
	switch p := perms.(type) {
	case string:
		return p == "write-all"
	case map[string]any:
		return p["id-token"] == "write"
	}
	return false
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func (c *ctx) pinning(uses string) {
	if strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://") || !strings.Contains(uses, "@") {
		return
	}
	at := strings.LastIndex(uses, "@")
	target, ref := uses[:at], uses[at+1:]
	owner, _, _ := strings.Cut(target, "/")
	if trustedOwners[strings.ToLower(owner)] || sha.MatchString(ref) {
		return
	}
	c.add("PGW004", finding.Medium, "Third-party action not pinned to a commit SHA",
		fmt.Sprintf("%q follows a tag or branch that the action's owner can move. A compromised or retagged release runs with this workflow's token and secrets.", uses),
		"Pin to the full 40-character commit SHA and keep the tag in a comment.", uses, map[string]string{"uses": uses})
}

// Analyze checks one workflow file's contents.
func Analyze(text, path string) []finding.Finding {
	c := &ctx{path: path, lines: strings.Split(text, "\n")}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		c.add("PGW000", finding.Info, "Workflow could not be parsed", err.Error(), "", "", nil)
		return c.out
	}
	if doc == nil {
		return nil
	}

	trig := triggers(doc)
	var untrusted []string
	for _, t := range untrustedTriggers {
		if trig[t] {
			untrusted = append(untrusted, t)
		}
	}
	wfPerms, hasWfPerms := doc["permissions"]
	jobs := asMap(doc["jobs"])
	names := make([]string, 0, len(jobs))
	for n := range jobs {
		names = append(names, n)
	}
	sort.Strings(names)

	if grantsIDToken(wfPerms) && len(jobs) > 1 {
		c.add("PGW003", finding.Low, "id-token: write granted to every job",
			"Setting id-token: write at the workflow level lets every job mint cloud credentials, not just the one that deploys.",
			"Move id-token: write to the job that needs it.", "id-token", nil)
	}
	if !hasWfPerms {
		for _, n := range names {
			if _, ok := asMap(jobs[n])["permissions"]; !ok {
				c.add("PGW005", finding.Low, "No explicit GITHUB_TOKEN permissions",
					"Without a permissions block the token gets the repository or organization default, which is write access on older settings.",
					"Add a top-level `permissions: contents: read` and grant more per job.", "jobs:", nil)
				break
			}
		}
	}

	for _, name := range names {
		job := asMap(jobs[name])
		if job == nil {
			continue
		}
		perms, ok := job["permissions"]
		if !ok {
			perms = wfPerms
		}
		if uses, ok := job["uses"].(string); ok {
			c.pinning(uses)
		}
		if len(untrusted) > 0 && grantsIDToken(perms) {
			c.add("PGW002", finding.High, "OIDC token available to a workflow triggered by untrusted events",
				fmt.Sprintf("Job %q can mint cloud credentials and runs on %s, which outside contributors can trigger.", name, strings.Join(untrusted, ", ")),
				"Split the deploy into a separate workflow that only runs on push to protected branches or on a protected environment.",
				name+":", map[string]string{"job": name})
		}

		steps, _ := job["steps"].([]any)
		for _, raw := range steps {
			step := asMap(raw)
			if step == nil {
				continue
			}
			uses, _ := step["uses"].(string)
			with := asMap(step["with"])
			if uses != "" {
				c.pinning(uses)
				if trig["pull_request_target"] && strings.HasPrefix(strings.ToLower(uses), "actions/checkout@") &&
					prHeadRef.MatchString(str(with["ref"])) {
					sev := finding.High
					if grantsIDToken(perms) {
						sev = finding.Critical
					}
					c.add("PGW001", sev, "pull_request_target checks out pull request code",
						fmt.Sprintf("Job %q runs with the base repository's secrets and token, then checks out the PR author's code. Any build or test step executes it.", name),
						"Use the pull_request trigger for code from forks, or never run checked-out PR code in a pull_request_target job.",
						"ref:", map[string]string{"job": name})
				}
			}
			scripts := []string{str(step["run"])}
			if strings.HasPrefix(strings.ToLower(uses), "actions/github-script@") {
				scripts = append(scripts, str(with["script"]))
			}
			for _, s := range scripts {
				for _, m := range untrustedExpr.FindAllString(s, -1) {
					c.add("PGW006", finding.High, "Untrusted input interpolated into a script",
						fmt.Sprintf("Job %q pastes %s straight into a script. Anyone who controls that text (a PR title, branch name, comment) can run commands.", name, m),
						"Pass it through an env: variable and reference the variable in the script instead.",
						m, map[string]string{"job": name, "expression": m})
				}
			}
		}
	}
	return c.out
}

// Files returns the workflow files under a repo root, a workflows directory, or a file.
func Files(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{root}, nil
	}
	base := root
	if wf := filepath.Join(root, ".github", "workflows"); isDir(wf) {
		base = wf
	}
	var out []string
	err = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		ext := strings.ToLower(filepath.Ext(p))
		if !d.IsDir() && (ext == ".yml" || ext == ".yaml") {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func isDir(p string) bool {
	i, err := os.Stat(p)
	return err == nil && i.IsDir()
}

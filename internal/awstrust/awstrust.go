// Package awstrust finds GitHub Actions OIDC trust policies on IAM roles that let the
// wrong workflows assume them.
package awstrust

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/zcolter/trustissues/internal/finding"
)

const GitHubIssuer = "token.actions.githubusercontent.com"

var (
	webIdentityActions = map[string]bool{"sts:assumerolewithwebidentity": true, "sts:*": true, "*": true}
	ownerKeys          = []string{"repository_owner", "repository_owner_id"}
	repoKeys           = []string{"repository", "repository_id"}
	subjectKeys        = append(append([]string{"sub"}, ownerKeys...), repoKeys...)
)

type Role struct {
	Name   string
	ARN    string
	Policy Policy
	Source string
}

type Policy struct {
	Statements []Statement
}

type Statement struct {
	Effect    string
	Principal any
	Action    any
	Condition map[string]map[string]any
}

// ParsePolicy accepts a trust policy as JSON bytes, a JSON string, or the URL-encoded
// form the IAM API returns.
func ParsePolicy(raw json.RawMessage) (Policy, error) {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		if decoded, err := url.QueryUnescape(asString); err == nil && strings.HasPrefix(strings.TrimSpace(decoded), "{") {
			asString = decoded
		}
		raw = json.RawMessage(asString)
	}
	var doc struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Policy{}, fmt.Errorf("trust policy: %w", err)
	}
	var stmts []Statement
	if len(doc.Statement) > 0 && doc.Statement[0] == '{' {
		var one Statement
		if err := json.Unmarshal(doc.Statement, &one); err != nil {
			return Policy{}, fmt.Errorf("trust policy statement: %w", err)
		}
		stmts = []Statement{one}
	} else if len(doc.Statement) > 0 {
		if err := json.Unmarshal(doc.Statement, &stmts); err != nil {
			return Policy{}, fmt.Errorf("trust policy statements: %w", err)
		}
	}
	return Policy{Statements: stmts}, nil
}

func strs(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			out = append(out, fmt.Sprint(x))
		}
		return out
	case nil:
		return nil
	default:
		return []string{fmt.Sprint(t)}
	}
}

func hasGlob(s string) bool { return strings.ContainsAny(s, "*?") }

func githubIssuers(principal any) []string {
	m, ok := principal.(map[string]any)
	if !ok {
		return nil
	}
	var out []string
	for _, arn := range strs(m["Federated"]) {
		_, host, ok := strings.Cut(arn, "oidc-provider/")
		if ok && (host == GitHubIssuer || strings.HasPrefix(host, GitHubIssuer+"/")) {
			out = append(out, host)
		}
	}
	return out
}

type constraint struct {
	op     string
	values []string
}

func (c constraint) negated() bool  { return strings.Contains(c.op, "not") }
func (c constraint) wildcard() bool { return strings.Contains(c.op, "like") }

type claims map[string][]constraint

func parseClaims(cond map[string]map[string]any, issuer string) claims {
	out := claims{}
	prefix := strings.ToLower(issuer) + ":"
	for operator, block := range cond {
		op := strings.TrimSuffix(strings.ToLower(operator), "ifexists")
		if _, after, ok := strings.Cut(op, ":"); ok {
			op = after
		}
		for key, raw := range block {
			k := strings.ToLower(key)
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			name := strings.TrimPrefix(k, prefix)
			out[name] = append(out[name], constraint{op: op, values: strs(raw)})
		}
	}
	return out
}

func (c claims) positive(key string) []constraint {
	var out []constraint
	for _, x := range c[key] {
		if !x.negated() {
			out = append(out, x)
		}
	}
	return out
}

func (c claims) exact(keys []string) bool {
	for _, k := range keys {
		for _, x := range c.positive(k) {
			if !x.wildcard() {
				return true
			}
			glob := false
			for _, v := range x.values {
				glob = glob || hasGlob(v)
			}
			if !glob {
				return true
			}
		}
	}
	return false
}

// parseSub splits "repo:OWNER/REPO:QUALIFIER"; ok is false for other subject formats.
func parseSub(v string) (owner, repo, qualifier string, ok bool) {
	rest, found := strings.CutPrefix(v, "repo:")
	if !found {
		return "", "", "", false
	}
	owner, rest, slash := strings.Cut(rest, "/")
	if !slash {
		return owner, "*", "*", true
	}
	repo, qualifier, _ = strings.Cut(rest, ":")
	if hasGlob(repo) && qualifier == "" {
		qualifier = "*"
	}
	return owner, repo, qualifier, true
}

type analyzer struct {
	role Role
	out  []finding.Finding
	seen map[string]bool
}

func (a *analyzer) add(rule string, sev finding.Severity, title, detail, fix, value string) {
	key := rule + "|" + value
	if a.seen[key] {
		return
	}
	a.seen[key] = true
	f := finding.Finding{
		RuleID: rule, Severity: sev, Title: title, Detail: detail, Fix: fix,
		Target: a.role.ARN, Location: a.role.Source,
	}
	if f.Target == "" {
		f.Target = a.role.Name
	}
	if value != "" {
		f.Evidence = map[string]string{"value": value}
	}
	a.out = append(a.out, f)
}

func (a *analyzer) subject(c claims) {
	ownerPinned, repoPinned := c.exact(ownerKeys), c.exact(repoKeys)
	anyPositive, anyConstraint := false, false
	for _, k := range subjectKeys {
		anyPositive = anyPositive || len(c.positive(k)) > 0
		anyConstraint = anyConstraint || len(c[k]) > 0
	}
	if !anyPositive {
		if anyConstraint {
			a.add("PST008", finding.High, "Subject only restricted by a negative condition",
				"The trust policy only says which repositories may NOT assume the role. Every other repository on GitHub can.",
				"Replace StringNotEquals/StringNotLike with an allow-list using StringEquals on the sub claim.", "")
			return
		}
		a.add("PST001", finding.Critical, "No repository restriction on GitHub OIDC trust",
			"The role trusts GitHub's OIDC provider but never checks which repository the token came from. Any workflow in any GitHub repository can assume it.",
			fmt.Sprintf(`Add a condition on "%s:sub", for example "repo:<org>/<repo>:environment:production".`, GitHubIssuer), "")
		return
	}

	for _, con := range c.positive("sub") {
		for _, v := range con.values {
			if !con.wildcard() {
				switch {
				case hasGlob(v):
					a.add("PST007", finding.Low, "Wildcard inside StringEquals is matched literally",
						fmt.Sprintf("%q is compared character for character, so the * never acts as a wildcard. The role probably cannot be assumed the way it was meant to.", v),
						"Use StringLike for patterns, or spell out the exact subject.", v)
				case strings.HasSuffix(v, ":pull_request"):
					a.pullRequest(v)
				}
				continue
			}
			owner, repo, qual, ok := parseSub(v)
			if !ok {
				if strings.HasPrefix(v, "*") && !ownerPinned && !repoPinned {
					a.wildcardOwner(v)
				}
				continue
			}
			switch {
			case hasGlob(owner):
				switch {
				case repoPinned:
				case ownerPinned:
					a.wildcardRepo(v)
				default:
					a.wildcardOwner(v)
				}
			case hasGlob(repo):
				if !repoPinned {
					a.wildcardRepo(v)
				}
			case qual == "" || strings.HasPrefix(qual, "*"):
				a.add("PST004", finding.Medium, "Any branch, tag, environment or pull request can assume the role",
					fmt.Sprintf("%q matches every workflow run in %s/%s, including pull requests and branches anyone with write access can push.", v, owner, repo),
					`Pin the qualifier, e.g. ":environment:production" (with required reviewers) or ":ref:refs/heads/main".`, v)
			case qual == "pull_request":
				a.pullRequest(v)
			case strings.HasPrefix(qual, "ref:refs/") && hasGlob(qual):
				a.add("PST009", finding.Low, "Any branch or tag can assume the role",
					fmt.Sprintf("%q lets a workflow on any matching ref get credentials. Branches are usually less protected than environments.", v),
					"Prefer a protected environment, or the default branch only.", v)
			}
		}
	}
}

func (a *analyzer) pullRequest(v string) {
	a.add("PST005", finding.Medium, "Pull request workflows can assume the role",
		fmt.Sprintf("%q hands cloud credentials to workflows triggered by pull requests, which run code that has not been reviewed yet.", v),
		"Give PR workflows a separate read-only role, or require a protected environment.", v)
}

func (a *analyzer) wildcardOwner(v string) {
	a.add("PST002", finding.Critical, "Subject wildcard matches repositories in any organization",
		fmt.Sprintf("%q does not pin the repository owner, so a workflow in an attacker's own repository can assume the role.", v),
		`Pin the owner and repository in the sub claim, e.g. "repo:<org>/<repo>:...", or add an exact "repository_owner_id" condition.`, v)
}

func (a *analyzer) wildcardRepo(v string) {
	a.add("PST003", finding.High, "Subject wildcard matches every repository in the organization",
		fmt.Sprintf("%q lets any repository in the organization assume the role, including new repositories and repos with weak branch protection.", v),
		"List the specific repositories that need this role.", v)
}

func (a *analyzer) audience(c claims) {
	aud := c.positive("aud")
	if len(aud) == 0 {
		a.add("PST006", finding.Medium, "Audience claim not checked",
			"Without an aud condition, a GitHub token minted for a different service can be replayed against AWS STS.",
			fmt.Sprintf(`Add StringEquals "%s:aud": "sts.amazonaws.com".`, GitHubIssuer), "")
		return
	}
	for _, con := range aud {
		for _, v := range con.values {
			if con.wildcard() && hasGlob(v) {
				a.add("PST006", finding.Medium, "Audience claim accepts any value",
					fmt.Sprintf("aud %q is a wildcard, so tokens minted for other audiences are accepted.", v),
					`Use StringEquals with "sts.amazonaws.com".`, v)
			}
		}
	}
}

func allowsWebIdentity(s Statement) bool {
	if s.Effect != "Allow" {
		return false
	}
	for _, a := range strs(s.Action) {
		if webIdentityActions[strings.ToLower(a)] {
			return true
		}
	}
	return false
}

// TrustsGitHub reports whether any statement names GitHub's OIDC provider.
func TrustsGitHub(r Role) bool {
	for _, s := range r.Policy.Statements {
		if len(githubIssuers(s.Principal)) > 0 {
			return true
		}
	}
	return false
}

func Analyze(r Role) []finding.Finding {
	a := &analyzer{role: r, seen: map[string]bool{}}
	for _, s := range r.Policy.Statements {
		if !allowsWebIdentity(s) {
			continue
		}
		for _, issuer := range githubIssuers(s.Principal) {
			c := parseClaims(s.Condition, issuer)
			a.subject(c)
			a.audience(c)
		}
	}
	return a.out
}

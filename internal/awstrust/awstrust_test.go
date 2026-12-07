package awstrust

import (
	"context"
	"encoding/json"
	"net/url"
	"reflect"
	"sort"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/zcolter/trustissues/internal/finding"
)

const provider = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"

type cond = map[string]map[string]any

func aud() map[string]any {
	return map[string]any{"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}
}

func subLike(v string) cond {
	return cond{"StringEquals": aud(), "StringLike": {"token.actions.githubusercontent.com:sub": v}}
}

func subEquals(v string) cond {
	e := aud()
	e["token.actions.githubusercontent.com:sub"] = v
	return cond{"StringEquals": e}
}

func role(c cond) Role {
	return Role{Name: "r", ARN: "arn:aws:iam::111122223333:role/r", Policy: Policy{Statements: []Statement{{
		Effect:    "Allow",
		Principal: map[string]any{"Federated": provider},
		Action:    "sts:AssumeRoleWithWebIdentity",
		Condition: c,
	}}}}
}

func ruleIDs(fs []finding.Finding) []string {
	ids := []string{}
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			ids = append(ids, f.RuleID)
		}
	}
	sort.Strings(ids)
	return ids
}

func expect(t *testing.T, c cond, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	got := ruleIDs(Analyze(role(c)))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rules = %v, want %v", got, want)
	}
}

func TestNoConditions(t *testing.T) {
	fs := Analyze(role(nil))
	if got := ruleIDs(fs); !reflect.DeepEqual(got, []string{"PST001", "PST006"}) {
		t.Fatalf("got %v", got)
	}
	finding.Sort(fs)
	if fs[0].Severity != finding.Critical {
		t.Errorf("worst severity = %v", fs[0].Severity)
	}
}

func TestAudienceOnly(t *testing.T) { expect(t, cond{"StringEquals": aud()}, "PST001") }

func TestOwnerWildcard(t *testing.T) {
	for _, v := range []string{"*", "repo:*", "repo:*/*:*", "repo:acme*/deploy:*"} {
		t.Run(v, func(t *testing.T) { expect(t, subLike(v), "PST002") })
	}
}

func TestRepoWildcard(t *testing.T) {
	for _, v := range []string{"repo:acme/*", "repo:acme/*:*", "repo:acme/deploy-*:ref:refs/heads/main"} {
		t.Run(v, func(t *testing.T) { expect(t, subLike(v), "PST003") })
	}
}

func TestOwnerClaimDowngradesToRepoWildcard(t *testing.T) {
	c := subLike("repo:*")
	c["StringEquals"]["token.actions.githubusercontent.com:repository_owner"] = "acme"
	expect(t, c, "PST003")
}

func TestRepositoryClaimPinsEverything(t *testing.T) {
	c := subLike("repo:*")
	c["StringEquals"]["token.actions.githubusercontent.com:repository"] = "acme/deploy"
	expect(t, c)
}

func TestAnyRef(t *testing.T)      { expect(t, subLike("repo:acme/deploy:*"), "PST004") }
func TestPullRequest(t *testing.T) { expect(t, subEquals("repo:acme/deploy:pull_request"), "PST005") }
func TestBranchWildcard(t *testing.T) {
	expect(t, subLike("repo:acme/deploy:ref:refs/heads/*"), "PST009")
}
func TestLiteralWildcard(t *testing.T) {
	expect(t, subEquals("repo:acme/*"), "PST007")
}
func TestExactSubjectClean(t *testing.T) { expect(t, subEquals("repo:acme/deploy:environment:prod")) }

func TestNegativeOnly(t *testing.T) {
	expect(t, cond{"StringEquals": aud(), "StringNotLike": {"token.actions.githubusercontent.com:sub": "repo:evil/*"}}, "PST008")
}

func TestWildcardAudience(t *testing.T) {
	expect(t, cond{
		"StringLike":   {"token.actions.githubusercontent.com:aud": "*"},
		"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:acme/deploy:environment:prod"},
	}, "PST006")
}

func TestCaseInsensitiveKeysAndOperators(t *testing.T) {
	expect(t, cond{"StringEquals": aud(), "stringlike": {"Token.Actions.GithubUserContent.com:Sub": "repo:*"}}, "PST002")
}

func TestIfExistsAndForAnyValue(t *testing.T) {
	expect(t, cond{"StringEquals": aud(), "StringLikeIfExists": {"token.actions.githubusercontent.com:sub": "repo:acme/*"}}, "PST003")
	expect(t, cond{"StringEquals": aud(), "ForAnyValue:StringLike": {"token.actions.githubusercontent.com:sub": []any{"repo:acme/app:environment:prod", "repo:*"}}}, "PST002")
}

func TestEnterpriseIssuer(t *testing.T) {
	r := role(cond{"StringEquals": {"token.actions.githubusercontent.com/acme-ent:aud": "sts.amazonaws.com"}})
	r.Policy.Statements[0].Principal = map[string]any{"Federated": provider + "/acme-ent"}
	if got := ruleIDs(Analyze(r)); !reflect.DeepEqual(got, []string{"PST001"}) {
		t.Errorf("got %v", got)
	}
}

func TestIgnoresOtherStatements(t *testing.T) {
	r := role(nil)
	r.Policy.Statements[0].Principal = map[string]any{"Federated": "arn:aws:iam::1:oidc-provider/accounts.google.com"}
	if len(Analyze(r)) != 0 || TrustsGitHub(r) {
		t.Error("non-GitHub provider should be ignored")
	}
	r = role(nil)
	r.Policy.Statements[0].Effect = "Deny"
	if len(Analyze(r)) != 0 {
		t.Error("Deny statements should be ignored")
	}
	r = role(nil)
	r.Policy.Statements[0].Action = "sts:AssumeRole"
	if len(Analyze(r)) != 0 {
		t.Error("non web-identity actions should be ignored")
	}
}

func TestParsePolicyForms(t *testing.T) {
	doc := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"Action":["sts:AssumeRoleWithWebIdentity"]}}`
	for name, raw := range map[string]string{
		"object":      doc,
		"string":      mustJSON(doc),
		"url-encoded": mustJSON(url.QueryEscape(doc)),
	} {
		t.Run(name, func(t *testing.T) {
			p, err := ParsePolicy(json.RawMessage(raw))
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Statements) != 1 || !TrustsGitHub(Role{Policy: p}) {
				t.Errorf("parsed %+v", p)
			}
		})
	}
	if _, err := ParsePolicy(json.RawMessage(`{"Statement": 7}`)); err == nil {
		t.Error("expected error for malformed statement")
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestRolesFromPathFixtures(t *testing.T) {
	roles, err := RolesFromPath("../../testdata/aws")
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Role{}
	for _, r := range roles {
		by[r.Name] = r
	}
	for _, n := range []string{"no_sub", "wildcard_owner", "wildcard_repo", "any_ref", "safe", "gha-deploy", "gha-safe", "lambda-exec"} {
		if _, ok := by[n]; !ok {
			t.Errorf("missing role %s", n)
		}
	}
	if TrustsGitHub(by["lambda-exec"]) || !TrustsGitHub(by["gha-safe"]) {
		t.Error("TrustsGitHub wrong")
	}
	if fs := Analyze(by["gha-safe"]); len(fs) != 0 {
		t.Errorf("gha-safe: %v", ruleIDs(fs))
	}
	if got := ruleIDs(Analyze(by["gha-deploy"])); !reflect.DeepEqual(got, []string{"PST001", "PST006"}) {
		t.Errorf("gha-deploy: %v", got)
	}
}

func TestRolesFromJSONErrors(t *testing.T) {
	if _, err := RolesFromJSON([]byte("{nope"), "x.json"); err == nil {
		t.Error("want error")
	}
	if _, err := RolesFromPath("does-not-exist"); err == nil {
		t.Error("want error")
	}
	rs, err := RolesFromJSON([]byte(`{"Role":{"RoleName":"one","Arn":"arn:one","AssumeRolePolicyDocument":{"Statement":[]}}}`), "get-role.json")
	if err != nil || len(rs) != 1 || rs[0].ARN != "arn:one" {
		t.Errorf("get-role form: %v %v", rs, err)
	}
}

type fakeIAM struct{ pages []*iam.ListRolesOutput }

func (f *fakeIAM) ListRoles(_ context.Context, in *iam.ListRolesInput, _ ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	i := 0
	if in.Marker != nil {
		i = 1
	}
	return f.pages[i], nil
}

func TestListRolesPaginates(t *testing.T) {
	enc := url.QueryEscape(`{"Statement":[{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`)
	client := &fakeIAM{pages: []*iam.ListRolesOutput{
		{Roles: []types.Role{{RoleName: aws.String("a"), Arn: aws.String("arn:a"), AssumeRolePolicyDocument: aws.String(enc)}}, IsTruncated: true, Marker: aws.String("m")},
		{Roles: []types.Role{{RoleName: aws.String("b"), Arn: aws.String("arn:b"), AssumeRolePolicyDocument: aws.String(`{"Statement":[]}`)}}},
	}}
	roles, err := ListRoles(context.Background(), client, "aws:111122223333")
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 2 || !TrustsGitHub(roles[0]) || roles[1].Source != "aws:111122223333" {
		t.Fatalf("roles = %+v", roles)
	}
}

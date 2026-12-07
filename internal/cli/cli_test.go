package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zcolter/trustissues/internal/awstrust"
	"github.com/zcolter/trustissues/internal/github"
)

func run(t *testing.T, env Env, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env.Stdout, env.Stderr = &out, &errb
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	code := Run(context.Background(), args, env, "test")
	return code, out.String(), errb.String()
}

func TestAWSFileJSON(t *testing.T) {
	code, out, _ := run(t, Env{}, "aws", "--file", "../../testdata/aws", "--format", "json")
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	var r struct {
		Scanned  int `json:"scanned"`
		Findings []struct {
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.Scanned != 7 || r.Findings[0].Severity != "critical" {
		t.Errorf("scanned=%d first=%v", r.Scanned, r.Findings[0])
	}
}

func TestSafeExitsZero(t *testing.T) {
	code, out, _ := run(t, Env{}, "aws", "--file", "../../testdata/aws/safe.json")
	if code != 0 || !strings.Contains(out, "no findings") {
		t.Errorf("exit %d out %q", code, out)
	}
}

func TestFailOnAndMinSeverity(t *testing.T) {
	if code, _, _ := run(t, Env{}, "workflows", "../../testdata/workflows", "--fail-on", "none"); code != 0 {
		t.Errorf("fail-on none exit %d", code)
	}
	code, out, _ := run(t, Env{}, "workflows", "--min-severity", "medium", "../../testdata/workflows/broad_oidc.yml")
	if code != 0 || !strings.Contains(out, "no findings") {
		t.Errorf("exit %d out %q", code, out)
	}
}

func TestTextReport(t *testing.T) {
	_, out, _ := run(t, Env{}, "workflows", "../../testdata/workflows/pwn_request.yml")
	for _, want := range []string{"CRITICAL PGW001", "pwn_request.yml:14", "fix:", "findings ("} {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q:\n%s", want, out)
		}
	}
}

func TestSARIF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.sarif")
	run(t, Env{}, "workflows", "../../testdata/workflows", "--format", "sarif", "--output", path)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	r := s.Runs[0]
	if s.Version != "2.1.0" || r.Tool.Driver.Name != "trustissues" {
		t.Fatalf("bad header %+v", s)
	}
	for _, res := range r.Results {
		if res.RuleID == "PGW001" && res.Locations[0].PhysicalLocation.Region.StartLine != 14 {
			t.Errorf("PGW001 line = %d", res.Locations[0].PhysicalLocation.Region.StartLine)
		}
	}
	for _, rule := range r.Tool.Driver.Rules {
		if rule.ID == "PGW001" && rule.Properties["security-severity"] != "9.5" {
			t.Errorf("PGW001 security-severity = %v", rule.Properties["security-severity"])
		}
	}
}

func TestAWSSARIFUsesLogicalLocation(t *testing.T) {
	env := Env{AWSRoles: func(context.Context, string, string) ([]awstrust.Role, error) {
		return awstrust.RolesFromPath("../../testdata/aws/no_sub.json")
	}}
	_, out, _ := run(t, env, "aws", "--format", "sarif")
	if !strings.Contains(out, `"logicalLocations"`) && !strings.Contains(out, "no_sub.json") {
		t.Errorf("unexpected sarif: %s", out)
	}
}

func TestErrors(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "x.json")
	_ = os.WriteFile(bad, []byte("{not json"), 0o600)
	cases := [][]string{
		{"aws", "--file", bad},
		{"aws", "--file", bad, "--profile", "p"},
		{"nope"},
		{"workflows"},
		{"workflows", "x", "--format", "xml"},
		{"workflows", "x", "--min-severity", "huge"},
		{"github"},
		{"workflows", "--bogus"},
	}
	for _, args := range cases {
		if code, _, errOut := run(t, Env{}, args...); code != 2 || !strings.Contains(errOut, "trustissues:") {
			t.Errorf("%v: exit %d stderr %q", args, code, errOut)
		}
	}
	env := Env{AWSRoles: func(context.Context, string, string) ([]awstrust.Role, error) {
		return nil, errors.New("no credentials")
	}}
	if code, _, errOut := run(t, env, "aws"); code != 2 || !strings.Contains(errOut, "no credentials") {
		t.Errorf("live aws error: %d %q", code, errOut)
	}
}

func TestHelpAndVersion(t *testing.T) {
	if code, out, _ := run(t, Env{}); code != 0 || !strings.Contains(out, "Usage:") {
		t.Errorf("help: %d %q", code, out)
	}
	if code, out, _ := run(t, Env{}, "version"); code != 0 || out != "trustissues test\n" {
		t.Errorf("version: %d %q", code, out)
	}
}

func TestGitHubOrgScan(t *testing.T) {
	wf, err := os.ReadFile("../../testdata/workflows/injection.yml")
	if err != nil {
		t.Fatal(err)
	}
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/orgs/acme/repos":
			if r.URL.Query().Get("page") == "1" {
				_, _ = w.Write([]byte(`[{"full_name":"acme/app"},{"full_name":"acme/old","archived":true},{"full_name":"acme/empty"}]`))
				return
			}
			_, _ = w.Write([]byte(`[]`))
		case "/repos/acme/app/contents/.github/workflows":
			_, _ = w.Write([]byte(`[{"name":"triage.yml","type":"file","path":".github/workflows/triage.yml"},{"name":"README.md","type":"file","path":".github/workflows/README.md"}]`))
		case "/repos/acme/app/contents/.github/workflows/triage.yml":
			_ = json.NewEncoder(w).Encode(map[string]string{"content": base64.StdEncoding.EncodeToString(wf)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	env := Env{
		Getenv: func(k string) string {
			if k == "GH_TOKEN" {
				return "tok"
			}
			return ""
		},
		GitHub: func(token string) *github.Client {
			c := github.New(token)
			c.BaseURL = srv.URL
			return c
		},
	}
	code, out, errOut := run(t, env, "github", "acme", "--format", "json")
	if code != 1 || errOut != "" {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	if !strings.Contains(out, `"scanned": 1`) || !strings.Contains(out, "acme/app/.github/workflows/triage.yml") ||
		!strings.Contains(out, "PGW006") {
		t.Errorf("unexpected output: %s", out)
	}
	if gotAuth != "Bearer tok" {
		t.Errorf("auth header = %q", gotAuth)
	}

	if code, _, errOut := run(t, env, "github", "ghost"); code != 2 || !strings.Contains(errOut, "no GitHub org or user") {
		t.Errorf("missing owner: %d %q", code, errOut)
	}
	if code, out, _ := run(t, env, "github", "acme", "--repo", "app", "--fail-on", "none"); code != 0 || !strings.Contains(out, "PGW006") {
		t.Errorf("--repo: %d %q", code, out)
	}
}

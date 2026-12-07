package workflow

import (
	"os"
	"reflect"
	"sort"
	"testing"

	"github.com/zcolter/trustissues/internal/finding"
)

func analyzeFile(t *testing.T, name string) []finding.Finding {
	t.Helper()
	data, err := os.ReadFile("../../testdata/workflows/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return Analyze(string(data), name)
}

func ids(fs []finding.Finding) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			out = append(out, f.RuleID)
		}
	}
	sort.Strings(out)
	return out
}

func find(fs []finding.Finding, id string) *finding.Finding {
	for i := range fs {
		if fs[i].RuleID == id {
			return &fs[i]
		}
	}
	return nil
}

func TestPwnRequestWithOIDC(t *testing.T) {
	fs := analyzeFile(t, "pwn_request.yml")
	pwn := find(fs, "PGW001")
	if pwn == nil || pwn.Severity != finding.Critical || pwn.Line != 14 {
		t.Fatalf("PGW001 = %+v", pwn)
	}
	if find(fs, "PGW002") == nil {
		t.Error("expected PGW002 for id-token on pull_request_target")
	}
}

func TestInjectionAndUnpinned(t *testing.T) {
	fs := analyzeFile(t, "injection.yml")
	if got := ids(fs); !reflect.DeepEqual(got, []string{"PGW004", "PGW006"}) {
		t.Fatalf("got %v", got)
	}
	if inj := find(fs, "PGW006"); inj.Line != 11 {
		t.Errorf("PGW006 line = %d", inj.Line)
	}
}

func TestSafeWorkflow(t *testing.T) {
	if fs := analyzeFile(t, "safe.yml"); len(fs) != 0 {
		t.Errorf("safe.yml: %v", ids(fs))
	}
}

func TestWorkflowLevelIDToken(t *testing.T) {
	if got := ids(analyzeFile(t, "broad_oidc.yml")); !reflect.DeepEqual(got, []string{"PGW003"}) {
		t.Errorf("got %v", got)
	}
}

func TestInline(t *testing.T) {
	cases := map[string]struct {
		yaml string
		want []string
	}{
		"missing permissions": {
			"on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: true\n",
			[]string{"PGW005"},
		},
		"workflow_run write-all": {
			"on:\n  workflow_run:\n    workflows: [ci]\npermissions: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: true\n",
			[]string{"PGW002"},
		},
		"github-script injection": {
			"on: issue_comment\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: console.log('${{ github.event.comment.body }}')\n",
			[]string{"PGW006"},
		},
		"reusable workflow on a branch": {
			"on: push\npermissions: {}\njobs:\n  a:\n    uses: other/repo/.github/workflows/x.yml@main\n",
			[]string{"PGW004"},
		},
		"local and docker actions are fine": {
			"on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: ./local\n      - uses: docker://alpine:3\n",
			[]string{},
		},
		"head ref injection": {
			"on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: git checkout ${{ github.head_ref }}\n",
			[]string{"PGW006"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := ids(Analyze(tc.yaml, "x.yml")); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBadYAML(t *testing.T) {
	fs := Analyze("on: [push\n", "bad.yml")
	if len(fs) != 1 || fs[0].RuleID != "PGW000" {
		t.Errorf("got %+v", fs)
	}
	if fs := Analyze("", "empty.yml"); len(fs) != 0 {
		t.Errorf("empty file: %+v", fs)
	}
}

func TestFiles(t *testing.T) {
	fs, err := Files("../../testdata/workflows")
	if err != nil || len(fs) != 4 {
		t.Fatalf("Files = %v, %v", fs, err)
	}
	one, err := Files("../../testdata/workflows/safe.yml")
	if err != nil || len(one) != 1 {
		t.Fatalf("single file = %v, %v", one, err)
	}
	if _, err := Files("nope"); err == nil {
		t.Error("want error for missing path")
	}
}

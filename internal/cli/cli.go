// Package cli wires flags to the analyzers and reports.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zcolter/trustissues/internal/awstrust"
	"github.com/zcolter/trustissues/internal/finding"
	"github.com/zcolter/trustissues/internal/github"
	"github.com/zcolter/trustissues/internal/report"
	"github.com/zcolter/trustissues/internal/workflow"
)

const usage = `trustissues finds GitHub Actions OIDC trust that lets the wrong workflows into your cloud.

Usage:
  trustissues aws [--profile P] [--region R] [--file PATH]... [flags]
  trustissues workflows PATH... [flags]
  trustissues github OWNER [--repo NAME]... [--include-archived] [flags]
  trustissues version

Common flags:
  --format text|json|sarif   output format (default text)
  --output FILE              write the report to FILE instead of stdout
  --min-severity LEVEL       hide findings below LEVEL (default low)
  --fail-on LEVEL|none       exit 1 when a finding is at or above LEVEL (default high)

The github command reads a token from GITHUB_TOKEN or GH_TOKEN.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// Env lets tests swap out the outside world.
type Env struct {
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	AWSRoles       func(ctx context.Context, profile, region string) ([]awstrust.Role, error)
	GitHub         func(token string) *github.Client
}

func DefaultEnv() Env {
	return Env{
		Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv,
		AWSRoles: awstrust.RolesFromAWS, GitHub: github.New,
	}
}

type common struct {
	format, output, minSeverity, failOn string
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.format, "format", "text", "")
	fs.StringVar(&c.output, "output", "", "")
	fs.StringVar(&c.minSeverity, "min-severity", "low", "")
	fs.StringVar(&c.failOn, "fail-on", "high", "")
}

// parseInterspersed lets flags appear before or after positional arguments.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func Run(ctx context.Context, args []string, env Env, version string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(env.Stdout, usage)
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintf(env.Stdout, "trustissues %s\n", version)
		return 0
	}

	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var c common
	c.register(fs)
	var profile, region string
	var files, repos multi
	var includeArchived bool
	switch cmd {
	case "aws":
		fs.StringVar(&profile, "profile", "", "")
		fs.StringVar(&region, "region", "", "")
		fs.Var(&files, "file", "")
	case "github":
		fs.Var(&repos, "repo", "")
		fs.BoolVar(&includeArchived, "include-archived", false, "")
	case "workflows":
	default:
		fmt.Fprintf(env.Stderr, "trustissues: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	pos, err := parseInterspersed(fs, args[1:])
	if err != nil {
		fmt.Fprintf(env.Stderr, "trustissues: %v\n", err)
		return 2
	}

	minSev, err := finding.ParseSeverity(c.minSeverity)
	if err != nil {
		return fail(env, err)
	}
	failOn := finding.Severity(-1)
	if c.failOn != "none" && c.failOn != "never" {
		if failOn, err = finding.ParseSeverity(c.failOn); err != nil {
			return fail(env, err)
		}
	}

	var findings []finding.Finding
	var scanned int
	switch cmd {
	case "aws":
		findings, scanned, err = runAWS(ctx, env, profile, region, files)
	case "workflows":
		findings, scanned, err = runWorkflows(pos)
	case "github":
		findings, scanned, err = runGitHub(ctx, env, pos, repos, includeArchived)
	}
	if err != nil {
		return fail(env, err)
	}

	kept := findings[:0]
	for _, f := range findings {
		if f.Severity >= minSev {
			kept = append(kept, f)
		}
	}

	out := env.Stdout
	if c.output != "" {
		f, err := os.Create(c.output)
		if err != nil {
			return fail(env, err)
		}
		defer f.Close()
		out = f
	}
	if err := report.Write(out, c.format, kept, scanned, version); err != nil {
		return fail(env, err)
	}

	if failOn >= 0 {
		for _, f := range kept {
			if f.Severity >= failOn {
				return 1
			}
		}
	}
	return 0
}

func fail(env Env, err error) int {
	fmt.Fprintf(env.Stderr, "trustissues: %v\n", err)
	return 2
}

func runAWS(ctx context.Context, env Env, profile, region string, files []string) ([]finding.Finding, int, error) {
	var roles []awstrust.Role
	if len(files) > 0 {
		if profile != "" {
			return nil, 0, errors.New("use either --file or --profile, not both")
		}
		for _, p := range files {
			rs, err := awstrust.RolesFromPath(p)
			if err != nil {
				return nil, 0, err
			}
			roles = append(roles, rs...)
		}
	} else {
		rs, err := env.AWSRoles(ctx, profile, region)
		if err != nil {
			return nil, 0, err
		}
		roles = rs
	}
	var out []finding.Finding
	n := 0
	for _, r := range roles {
		if !awstrust.TrustsGitHub(r) {
			continue
		}
		n++
		out = append(out, awstrust.Analyze(r)...)
	}
	return out, n, nil
}

func runWorkflows(paths []string) ([]finding.Finding, int, error) {
	if len(paths) == 0 {
		return nil, 0, errors.New("workflows needs at least one path")
	}
	var out []finding.Finding
	n := 0
	for _, p := range paths {
		files, err := workflow.Files(p)
		if err != nil {
			return nil, 0, err
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, 0, err
			}
			n++
			out = append(out, workflow.Analyze(string(data), f)...)
		}
	}
	return out, n, nil
}

func runGitHub(ctx context.Context, env Env, pos []string, repos []string, includeArchived bool) ([]finding.Finding, int, error) {
	if len(pos) != 1 {
		return nil, 0, errors.New("github needs exactly one OWNER")
	}
	owner := pos[0]
	token := env.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = env.Getenv("GH_TOKEN")
	}
	client := env.GitHub(token)
	names := make([]string, 0, len(repos))
	for _, r := range repos {
		names = append(names, owner+"/"+r)
	}
	if len(names) == 0 {
		list, err := client.Repos(ctx, owner, includeArchived)
		if err != nil {
			return nil, 0, err
		}
		for _, r := range list {
			names = append(names, r.FullName)
		}
	}
	var out []finding.Finding
	n := 0
	for _, full := range names {
		files, err := client.Workflows(ctx, full)
		if err != nil {
			return nil, 0, err
		}
		for _, f := range files {
			n++
			out = append(out, workflow.Analyze(f.Text, f.Label)...)
		}
	}
	return out, n, nil
}

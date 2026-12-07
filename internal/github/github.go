// Package github pulls workflow files for every repository in an org through the REST API.
package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var errNotFound = errors.New("not found")

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func New(token string) *Client {
	return &Client{BaseURL: "https://api.github.com", Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

func (c *Client) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "trustissues")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNotFound
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("GitHub API %s for %s", resp.Status, path)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

type Repo struct {
	FullName string `json:"full_name"`
	Archived bool   `json:"archived"`
}

// Repos lists an org's repositories, falling back to a user account.
func (c *Client) Repos(ctx context.Context, owner string, includeArchived bool) ([]Repo, error) {
	for _, kind := range []string{"orgs", "users"} {
		var out []Repo
		for page := 1; ; page++ {
			var batch []Repo
			err := c.get(ctx, fmt.Sprintf("/%s/%s/repos?per_page=100&page=%d&type=all", kind, url.PathEscape(owner), page), &batch)
			if errors.Is(err, errNotFound) {
				out = nil
				break
			}
			if err != nil {
				return nil, err
			}
			if len(batch) == 0 {
				return out, nil
			}
			for _, r := range batch {
				if includeArchived || !r.Archived {
					out = append(out, r)
				}
			}
		}
	}
	return nil, fmt.Errorf("no GitHub org or user named %q", owner)
}

type File struct {
	Label string
	Text  string
}

// Workflows returns every .yml/.yaml file under .github/workflows of a repo.
func (c *Client) Workflows(ctx context.Context, fullName string) ([]File, error) {
	var listing []struct {
		Name string `json:"name"`
		Path string `json:"path"`
		Type string `json:"type"`
	}
	err := c.get(ctx, "/repos/"+fullName+"/contents/.github/workflows", &listing)
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []File
	for _, it := range listing {
		if it.Type != "file" || (!strings.HasSuffix(it.Name, ".yml") && !strings.HasSuffix(it.Name, ".yaml")) {
			continue
		}
		var blob struct {
			Content string `json:"content"`
		}
		if err := c.get(ctx, "/repos/"+fullName+"/contents/"+it.Path, &blob); err != nil {
			if errors.Is(err, errNotFound) {
				continue
			}
			return nil, err
		}
		data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(blob.Content, "\n", ""))
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", fullName, it.Path, err)
		}
		out = append(out, File{Label: fullName + "/" + it.Path, Text: string(data)})
	}
	return out, nil
}

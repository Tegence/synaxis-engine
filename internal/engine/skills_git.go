package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"narthex/backend/internal/upstreamoauth"
)

// SkillFile is one skill markdown file discovered during a source sync.
type SkillFile struct {
	Path    string // repo-relative path, e.g. "skills/incident-triage.md"
	Content string
}

// SkillSourceFetcher fetches the current state of a git-backed skill source.
// It exists as an interface purely as a test seam — the same pattern as the
// `connector` interface in console.go and Gateway.listTools — so sync-logic
// tests never shell out to a real `git` binary or touch the network.
// Production wiring uses gitFetcher.
type SkillSourceFetcher interface {
	// Fetch returns the source's current HEAD commit + author and every
	// skill file found under path on branch.
	Fetch(ctx context.Context, gitURL, token, branch, path string) (commit, author string, files []SkillFile, err error)
}

// gitFetcher is the real SkillSourceFetcher.
//
// ASSUMPTION (report explicitly allows "shelling out to git if consistent
// with how the codebase already handles external processes"): nothing else
// in this codebase shells out to an external process today, but Go's
// standard library has no git-protocol client, and vendoring a full git
// implementation (or a third-party pure-Go git library) is out of scope for
// a lean v1 sync. Shelling out to the system `git` binary is the minimal
// correct choice. Every sync does a fresh shallow clone into a temp
// directory; see SkillVersion.Commit's doc comment for the per-file-
// precision simplification this implies (every skill in one sync shares that
// sync's source-HEAD commit/author, not a per-path git-blame).
type gitFetcher struct {
	// allowLocal lets tests clone a fixture repository from a filesystem
	// path. Production fetchers never set it: a skill source is an https
	// remote only (validateSkillSourceURL).
	allowLocal bool
}

func newGitFetcher() *gitFetcher { return &gitFetcher{} }

// gitFetchTimeout bounds one sync's clone + read work so a hung or
// enormous upstream repo cannot wedge a console request/background sync
// forever.
const gitFetchTimeout = 2 * time.Minute

func (f *gitFetcher) Fetch(ctx context.Context, gitURL, token, branch, path string) (string, string, []SkillFile, error) {
	gitURL = strings.TrimSpace(gitURL)
	if gitURL == "" {
		return "", "", nil, errors.New("skill source url is required")
	}
	if !f.allowLocal {
		if err := validateSkillSourceURL(gitURL); err != nil {
			return "", "", nil, err
		}
	}
	if branch = strings.TrimSpace(branch); branch == "" {
		branch = "main"
	}
	if strings.HasPrefix(branch, "-") {
		return "", "", nil, errors.New("skill source branch must not begin with '-'")
	}
	cloneURL, err := withCloneCredentials(gitURL, token)
	if err != nil {
		return "", "", nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, gitFetchTimeout)
	defer cancel()
	dir, err := os.MkdirTemp("", "narthex-skill-src-")
	if err != nil {
		return "", "", nil, fmt.Errorf("create sync workdir: %w", err)
	}
	defer os.RemoveAll(dir)

	allowed := "https"
	if f.allowLocal {
		allowed = "file"
	}
	// "--" ends option parsing so a URL can never be read as a git option;
	// protocol.allow pins the transport (including on redirect) and
	// core.symlinks=false checks a repository's symlinks out as plain files,
	// so a skill file can never point at a host file. Redirects are refused so
	// a vetted host cannot bounce the clone to an internal address.
	clone := exec.CommandContext(ctx, "git",
		"-c", "protocol.allow=never", "-c", "protocol."+allowed+".allow=always",
		"-c", "core.symlinks=false", "-c", "http.followRedirects=false",
		"clone", "--depth", "1", "--branch", branch, "--single-branch", "--", cloneURL, dir)
	clone.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL="+allowed)
	if out, err := clone.CombinedOutput(); err != nil {
		return "", "", nil, fmt.Errorf("git clone: %w: %s", err, strings.TrimSpace(scrubGitOutput(string(out), token)))
	}
	commit, err := runGit(ctx, dir, "rev-parse", "HEAD")
	if err != nil {
		return "", "", nil, err
	}
	author, err := runGit(ctx, dir, "log", "-1", "--format=%an")
	if err != nil {
		return "", "", nil, err
	}
	files, err := scanSkillFiles(dir, path)
	if err != nil {
		return "", "", nil, fmt.Errorf("scan skill files: %w", err)
	}
	return strings.TrimSpace(commit), strings.TrimSpace(author), files, nil
}

// validateSkillSourceURL admits only an https remote with a host: no
// file://, ssh, git:// or cleartext http (which would let a console user read
// Engine-host files or reach internal services), no embedded credentials (the
// token field carries those), and no private IP literal.
func validateSkillSourceURL(raw string) error {
	if strings.HasPrefix(raw, "-") {
		return errors.New("skill source url must not begin with '-'")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return errors.New("skill source url must be an https:// repository URL")
	}
	if u.User != nil {
		return errors.New("skill source url must not embed credentials; use the token field")
	}
	if err := upstreamoauth.ValidateUpstreamURL(raw); err != nil {
		return fmt.Errorf("skill source url: %w", err)
	}
	return nil
}

// withCloneCredentials injects an optional access token into an https:// URL
// as userinfo (the common PAT convention: https://<token>@host/path). Non-
// https URLs (ssh, git://) are returned unchanged — token auth only applies
// to https remotes.
func withCloneCredentials(gitURL, token string) (string, error) {
	if token == "" {
		return gitURL, nil
	}
	u, err := url.Parse(gitURL)
	if err != nil || u.Scheme != "https" {
		return gitURL, nil
	}
	u.User = url.UserPassword("x-access-token", token)
	return u.String(), nil
}

// scrubGitOutput removes a credential embedded in a clone URL from git's
// error output so a bad/expired token is never written into a console error
// message or a log line.
func scrubGitOutput(out, token string) string {
	if token == "" {
		return out
	}
	return strings.ReplaceAll(out, token, "[redacted]")
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

// scanSkillFiles walks root/path for "*.md" files. A missing/empty skills
// directory is not an error — it just yields zero skills, matching the "one
// bad account is skipped, not fatal" tolerance the rest of the engine uses
// for external state.
func scanSkillFiles(root, path string) ([]SkillFile, error) {
	scanRoot := root
	if path = strings.TrimSpace(path); path != "" {
		scanRoot = filepath.Join(root, filepath.FromSlash(path))
	}
	if _, err := os.Lstat(scanRoot); os.IsNotExist(err) {
		return nil, nil
	}
	// The configured path must resolve inside the clone, even through a
	// symlinked directory: "../" or a link out must never reach host files.
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	realScan, err := filepath.EvalSymlinks(scanRoot)
	if err != nil {
		return nil, err
	}
	if rel, err := filepath.Rel(realRoot, realScan); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, errors.New("skill source path must stay inside the repository")
	}
	var files []SkillFile
	err = filepath.WalkDir(scanRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// Only regular files: a symlink (or device, pipe) is never read.
		if d.IsDir() || !d.Type().IsRegular() || !strings.HasSuffix(strings.ToLower(d.Name()), ".md") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files = append(files, SkillFile{Path: filepath.ToSlash(rel), Content: string(b)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// skillNameFromPath derives a skill's display name from its file path:
// "skills/incident-triage.md" -> "incident-triage".
func skillNameFromPath(path string) string {
	base := filepath.Base(path)
	return strings.TrimSuffix(base, filepath.Ext(base))
}

package releases

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
)

// The patterns match spec/manifest. A plugin version is major.minor.patch,
// with an optional pre-release and build. Owner and repository follow GitHub's
// shape. A path is a relative folder: no leading slash and no "." or ".." segment.
var (
	ownerRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	repoRE    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	pathSegRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	semverRE  = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
)

func validateRepo(repo Repo) error {
	if err := validateOwner(repo.Owner); err != nil {
		return fmt.Errorf("releases: owner: %w", err)
	}
	if err := validateRepoName(repo.Name); err != nil {
		return fmt.Errorf("releases: repository: %w", err)
	}
	if err := validatePath(repo.Path); err != nil {
		return fmt.Errorf("releases: path: %w", err)
	}
	return nil
}

func validateOwner(owner string) error {
	if !ownerRE.MatchString(owner) {
		return fmt.Errorf("%q is not a GitHub user or organization", owner)
	}
	return nil
}

func validateRepoName(name string) error {
	if len(name) > 100 || !repoRE.MatchString(name) {
		return fmt.Errorf("name %q is invalid", name)
	}
	if strings.HasSuffix(strings.ToLower(name), ".git") {
		return fmt.Errorf("name %q must not end in .git", name)
	}
	return nil
}

func validatePath(p string) error {
	if p == "" {
		return nil
	}
	if len(p) > 1024 || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return fmt.Errorf("%q must be a relative folder", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || !pathSegRE.MatchString(seg) {
			return fmt.Errorf("%q must be a relative folder", p)
		}
	}
	return nil
}

// tagPrefix is "v" or "<path>/v". The version is the rest of the tag and must
// be semver with no further slash.
func tagPrefix(repo Repo) string {
	if repo.Path == "" {
		return "v"
	}
	return repo.Path + "/v"
}

func matchTag(prefix, tag string) (string, bool) {
	rest, ok := strings.CutPrefix(tag, prefix)
	if !ok || !semverRE.MatchString(rest) {
		return "", false
	}
	return rest, true
}

type candidate struct {
	ver string
	tag string
	rel ghRelease
}

// collect keeps non-draft tags whose prefix and version match repo.
// A tag for another plugin in the same repository is skipped.
// A tag that is not semver is skipped. Two copies of one matching tag are an error.
func collect(repo Repo, rels []ghRelease) ([]candidate, error) {
	prefix := tagPrefix(repo)
	seen := map[string]bool{}
	var out []candidate
	for _, rel := range rels {
		if rel.Draft {
			continue
		}
		ver, ok := matchTag(prefix, rel.TagName)
		if !ok {
			continue
		}
		if seen[rel.TagName] {
			return nil, fmt.Errorf("releases: duplicate tag %s", rel.TagName)
		}
		seen[rel.TagName] = true
		out = append(out, candidate{ver: ver, tag: rel.TagName, rel: rel})
	}
	return out, nil
}

// selectLatest returns the candidate with the greatest semver precedence.
// toolsrc.Compare ignores build metadata, so two tags that differ only by
// build metadata are a tie and Latest refuses them.
func selectLatest(cands []candidate) (candidate, error) {
	if len(cands) == 0 {
		return candidate{}, ErrNotFound
	}
	best := 0
	ties := []string{cands[0].tag}
	for i := 1; i < len(cands); i++ {
		cmp, err := toolsrc.Compare(cands[i].ver, cands[best].ver)
		if err != nil {
			return candidate{}, fmt.Errorf("releases: compare %s and %s: %w", cands[i].ver, cands[best].ver, err)
		}
		switch {
		case cmp > 0:
			best = i
			ties = []string{cands[i].tag}
		case cmp == 0 && cands[i].tag != cands[best].tag:
			ties = append(ties, cands[i].tag)
		}
	}
	if len(ties) > 1 {
		slices.Sort(ties)
		return candidate{}, fmt.Errorf("releases: version %s: %w (%s)", cands[best].ver, ErrAmbiguous, strings.Join(ties, ", "))
	}
	return cands[best], nil
}

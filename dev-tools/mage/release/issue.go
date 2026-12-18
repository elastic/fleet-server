// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package release

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	devtools "github.com/elastic/fleet-server/v7/dev-tools/mage"
	"github.com/google/go-github/v93/github"
)

const (
	// globalReleaseTrackerURL is the ingest-wide release tracker linked from every Fleet Server release issue.
	globalReleaseTrackerURL = "https://github.com/elastic/ingest-dev/issues/8866"
	// managedPRsEndMarker bounds the automation-managed PR checklist under "## PRs".
	// Text after this HTML comment is preserved across tracker updates.
	managedPRsEndMarker = "<!-- fleet-server:managed-prs-end -->"
	emptyPRChecklist    = "_No related Fleet Server release PRs discovered yet._"
)

var (
	prCheckboxLineRE = regexp.MustCompile(`(?m)^- \[([ xX])\] (https://github\.com/[^/]+/[^/]+/pull/\d+)\s*$`)
	prURLNumberRE    = regexp.MustCompile(`https://github\.com/[^/]+/[^/]+/pull/(\d+)`)
)

// warnEnsureReleaseIssueTracker runs EnsureReleaseIssueTracker but never fails the
// caller. Release workflows use this so a tracker outage cannot abort PR creation.
func warnEnsureReleaseIssueTracker(cfg *ReleaseConfig, workflowPRs []*github.PullRequest) {
	if err := EnsureReleaseIssueTracker(cfg, workflowPRs); err != nil {
		printf("Warning: ensure release issue tracker failed (release workflow continues): %v\n", err)
		println("Re-run with: mage release:ensureIssueTracker")
	}
}

// EnsureReleaseIssueTracker creates or updates the Fleet Server release checklist issue for
// cfg.NextRelease. It links related Fleet Server PRs (workflow PRs plus open/merged PRs
// with label "release" that mention the same version). Updates are idempotent: missing
// PR links are appended; existing checklist and checkbox state are preserved.
// Standalone mage release:ensureIssueTracker surfaces errors; runMajorMinor/runPatch
// wrap this with warnEnsureReleaseIssueTracker so failures are non-blocking.
func EnsureReleaseIssueTracker(cfg *ReleaseConfig, workflowPRs []*github.PullRequest) error {
	if cfg == nil {
		return fmt.Errorf("release config is required")
	}
	if err := cfg.EnsureParsedVersions(); err != nil {
		return fmt.Errorf("NEXT_RELEASE is required: %w", err)
	}

	title := releaseIssueTitle(cfg.NextRelease)
	seedURLs := prURLsFromPullRequests(workflowPRs)
	isMajorMinor := isMajorMinorRelease(cfg.NextReleaseVersion)

	if cfg.DryRun {
		printf("\nDRY RUN: Would ensure issue tracker %q\n", title)
		printf("Seed PRs from workflow: %d\n", len(seedURLs))
		printf("Global tracker: %s\n", globalReleaseTrackerURL)
		return nil
	}

	if cfg.GitHubToken == "" {
		return fmt.Errorf("GITHUB_TOKEN is required to ensure the release issue tracker")
	}

	gh := newGitHubClient(cfg.GitHubToken)
	owner := cfg.ProjectOwner
	repo := cfg.ProjectRepo

	discovered, err := gh.listReleaseLabeledPRsForVersion(owner, repo, cfg.NextRelease)
	if err != nil {
		return fmt.Errorf("discover release-labeled PRs for %s: %w", cfg.NextRelease, err)
	}
	prURLs := mergePRURLs(seedURLs, prURLsFromPullRequests(discovered))

	existing, found, err := gh.findIssueByTitle(owner, repo, title)
	if err != nil {
		return err
	}

	if !found {
		body := buildReleaseIssueBody(isMajorMinor, prURLs, nil)
		issue, err := gh.createIssue(owner, repo, title, body, []string{labelRelease})
		if err != nil {
			return err
		}
		printf("Created release issue tracker #%d: %s\n", issue.GetNumber(), issue.GetHTMLURL())
		return nil
	}

	updatedBody, changed := mergeReleaseIssueBody(existing.GetBody(), isMajorMinor, prURLs)
	if changed {
		if err := gh.updateIssueBody(owner, repo, existing.GetNumber(), updatedBody); err != nil {
			return err
		}
		printf("Updated release issue tracker #%d: %s\n", existing.GetNumber(), existing.GetHTMLURL())
	} else {
		printf("Release issue tracker already up to date: #%d %s\n", existing.GetNumber(), existing.GetHTMLURL())
	}

	if err := gh.addLabels(owner, repo, existing.GetNumber(), []string{labelRelease}); err != nil {
		return fmt.Errorf("ensure release label on issue #%d: %w", existing.GetNumber(), err)
	}
	return nil
}

func releaseIssueTitle(version string) string {
	return fmt.Sprintf("[RELEASE %s] Instructions & Checklist", version)
}

func isMajorMinorRelease(v *devtools.ReleaseVersion) bool {
	return v != nil && v.Patch == 0
}

func prURLsFromPullRequests(prs []*github.PullRequest) []string {
	var urls []string
	for _, pr := range prs {
		if pr == nil {
			continue
		}
		if u := pr.GetHTMLURL(); u != "" {
			urls = append(urls, u)
		}
	}
	return urls
}

// mergePRURLs returns a de-duplicated, number-sorted union of PR URL lists.
func mergePRURLs(lists ...[]string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, list := range lists {
		for _, u := range list {
			u = strings.TrimSpace(u)
			if u == "" {
				continue
			}
			if _, ok := seen[u]; ok {
				continue
			}
			seen[u] = struct{}{}
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return prNumber(out[i]) < prNumber(out[j])
	})
	return out
}

func prNumber(url string) int {
	m := prURLNumberRE.FindStringSubmatch(url)
	if len(m) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// extractPRCheckboxes returns PR URL -> checked from an issue body.
func extractPRCheckboxes(body string) map[string]bool {
	out := map[string]bool{}
	for _, m := range prCheckboxLineRE.FindAllStringSubmatch(body, -1) {
		checked := m[1] == "x" || m[1] == "X"
		out[m[2]] = checked
	}
	return out
}

func buildReleaseIssueBody(majorMinor bool, prURLs []string, checked map[string]bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Global tracker: %s\n\n", globalReleaseTrackerURL)
	b.WriteString("# Release Checklist\n\n")
	b.WriteString("Checklist for the Fleet Server release process. The Fleet Server and Beats release documentation can be reviewed ")
	b.WriteString("[here](https://github.com/elastic/ingest-dev/blob/main/fleet-platform/releases.md).\n\n")
	b.WriteString("The release dates can be checked at https://ela.st/release-schedule.\n\n")
	b.WriteString("Ensure you have joined the `#mission-control` Slack channel and the `@agent-team` slack group to receive release reminders and coordination messages.\n\n")

	b.WriteString("## On Feature Freeze\n\n")
	b.WriteString("- [ ] Find the Fleet Server [release](https://github.com/elastic/fleet-server/labels/release) PRs for this version and link them from this issue.\n")
	b.WriteString("- [ ] Check which of the PRs can be merged immediately or must wait until the release day (should be mentioned in each PR).\n")

	if majorMinor {
		b.WriteString("\n### Only For Major/Minor Releases\n\n")
		b.WriteString("- [ ] On `main`, find and merge the PR changing the version to the next minor as soon as it is green.\n")
		b.WriteString("- [ ] Find the PR in observability-dev adding the backport labels for the project and merge them: https://github.com/elastic/observability-dev/pulls. The list of Github labels is maintained [here](https://github.com/elastic/observability-dev/tree/main/.github/labels).\n")
		b.WriteString("- [ ] Ensure there is a [branch protection rule](https://github.com/elastic/fleet-server/settings/branches) for the new branch. `9.*`, `8.*` and `7.*` patterns may already exist.\n")
	}

	b.WriteString("\n## On the Day before the Release\n\n")
	b.WriteString("- [ ] Prepare the changelog. Follow the detailed instructions for [Fleet Server changelog preparation](https://github.com/elastic/ingest-dev/blob/main/fleet-platform/releases.md#fleet-server-changelog-preparation).\n")

	b.WriteString("\n## On the Release Date\n\n")
	b.WriteString("- [ ] Wait for the ping from #mission-control to merge all version bump PRs and trigger the [Fleet Server packaging jobs](https://github.com/elastic/ingest-dev/blob/main/fleet-platform/releases.md#preparing-a-release) to stage artifacts for the DRA (daily releasable artifacts) process.\n")
	b.WriteString("- [ ] Find all Fleet Server [release](https://github.com/elastic/fleet-server/labels/release) pending PRs for the current release and merge them.\n")
	b.WriteString("- [ ] Merge the Changelog / release-notes PR.\n")
	b.WriteString("- [ ] [Forward port](https://github.com/elastic/ingest-dev/blob/main/fleet-platform/releases.md#changelog-forward-ports) the changelog.\n")

	b.WriteString("\n## PRs\n\n")
	b.WriteString(formatManagedPRsBlock(prURLs, checked))
	return b.String()
}

func formatPRChecklist(prURLs []string, checked map[string]bool) string {
	if len(prURLs) == 0 {
		return emptyPRChecklist + "\n"
	}
	var b strings.Builder
	for _, u := range prURLs {
		mark := " "
		if checked != nil && checked[u] {
			mark = "x"
		}
		fmt.Fprintf(&b, "- [%s] %s\n", mark, u)
	}
	return b.String()
}

// formatManagedPRsBlock returns the PR checklist plus the end marker that bounds
// automation-owned content under "## PRs".
func formatManagedPRsBlock(prURLs []string, checked map[string]bool) string {
	return strings.TrimRight(formatPRChecklist(prURLs, checked), "\n") + "\n\n" + managedPRsEndMarker + "\n"
}

// mergeReleaseIssueBody updates an existing issue body with missing tracker link and PR URLs.
// Checklist item checkboxes outside the PRs section are left untouched. Text after the
// managed-prs end marker (or, for legacy bodies, after the PR checklist) is preserved.
func mergeReleaseIssueBody(existingBody string, isMajorMinor bool, prURLs []string) (string, bool) {
	existingChecked := extractPRCheckboxes(existingBody)
	allURLs := mergePRURLs(prURLs, keys(existingChecked))

	if strings.TrimSpace(existingBody) == "" {
		return buildReleaseIssueBody(isMajorMinor, allURLs, existingChecked), true
	}

	body := existingBody
	changed := false

	if !strings.Contains(body, globalReleaseTrackerURL) {
		body = fmt.Sprintf("Global tracker: %s\n\n%s", globalReleaseTrackerURL, body)
		changed = true
	}

	const prSection = "## PRs"
	before, after, ok := strings.Cut(body, prSection)
	if !ok {
		updated := strings.TrimRight(body, "\n") + "\n\n" + prSection + "\n\n" + formatManagedPRsBlock(allURLs, existingChecked)
		return updated, true
	}

	oldPRBlock, trailing, hadMarker := splitPRSectionAndTrailing(after)
	newPRBlock := formatPRChecklist(allURLs, existingChecked)

	oldURLs := keys(extractPRCheckboxes(oldPRBlock))
	if !sameStringSet(oldURLs, allURLs) || normalizePRSection(oldPRBlock) != normalizePRSection(newPRBlock) || !hadMarker {
		changed = true
	}
	if !changed {
		return existingBody, false
	}

	updated := strings.TrimRight(before, "\n") + "\n\n" + prSection + "\n\n" + formatManagedPRsBlock(allURLs, existingChecked)
	if trailing != "" {
		updated = strings.TrimRight(updated, "\n") + "\n\n" + trailing
	}
	return updated, true
}

// splitPRSectionAndTrailing splits content after the "## PRs" heading into the managed
// PR checklist and any trailing text. Prefer the explicit end marker; fall back to a
// PR-checkbox heuristic for older issue bodies that predate the marker.
func splitPRSectionAndTrailing(after string) (prBlock, trailing string, hadMarker bool) {
	content := strings.TrimPrefix(after, "\n")
	if before, afterMarker, ok := strings.Cut(content, managedPRsEndMarker); ok {
		return strings.TrimRight(before, "\n"), strings.TrimLeft(afterMarker, "\n"), true
	}

	lines := strings.Split(content, "\n")

	i := 0
	for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
		i++
	}

	managedEnd := i
	for managedEnd < len(lines) {
		trimmed := strings.TrimSpace(lines[managedEnd])
		if trimmed == "" || isManagedPRChecklistLine(trimmed) {
			managedEnd++
			continue
		}
		break
	}

	return strings.Join(lines[i:managedEnd], "\n"), strings.Join(lines[managedEnd:], "\n"), false
}

func isManagedPRChecklistLine(trimmed string) bool {
	if trimmed == emptyPRChecklist {
		return true
	}
	return prCheckboxLineRE.MatchString(trimmed)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func sameStringSet(a, b []string) bool {
	am := map[string]struct{}{}
	for _, s := range a {
		am[s] = struct{}{}
	}
	bm := map[string]struct{}{}
	for _, s := range b {
		bm[s] = struct{}{}
	}
	if len(am) != len(bm) {
		return false
	}
	for s := range am {
		if _, ok := bm[s]; !ok {
			return false
		}
	}
	return true
}

func normalizePRSection(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}

// versionMentioned reports whether text refers to the exact version (avoids 9.4.1 matching 9.4.10).
func versionMentioned(text, version string) bool {
	if version == "" || text == "" {
		return false
	}
	re := regexp.MustCompile(`(?i)(?:^|[^0-9])` + regexp.QuoteMeta(version) + `(?:[^0-9]|$)`)
	return re.MatchString(text)
}

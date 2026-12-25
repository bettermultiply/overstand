package remote

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultLargeFileThresholdBytes flags individual synced files at or above 50 MiB.
	DefaultLargeFileThresholdBytes int64 = 50 << 20
	// DefaultLargeDirThresholdBytes flags top-level synced directories totaling at or above 100 MiB.
	DefaultLargeDirThresholdBytes int64 = 100 << 20
	// DefaultInspectMaxEntries caps local pre-sync directory scanning so huge repos never stall.
	DefaultInspectMaxEntries = 150000
	// DefaultInspectTimeout caps wall-clock time spent in local pre-sync scanning.
	DefaultInspectTimeout = 400 * time.Millisecond
	// DefaultInspectMaxItems limits how many large entries are printed in the warning.
	DefaultInspectMaxItems = 5
)

// LargeItem describes a large file or top-level directory that will be included in workspace sync.
type LargeItem struct {
	Path  string
	IsDir bool
	Size  int64
}

// InspectOptions configures pure-Go pre-sync workspace size inspection.
type InspectOptions struct {
	SyncAll       bool
	Excludes      []string
	SkipGit       bool
	FileThreshold int64
	DirThreshold  int64
	MaxEntries    int
	Timeout       time.Duration
	MaxItems      int
}

type ignoreRule struct {
	baseRel  string // forward-slash dir relative to workspace root ("" for root)
	pattern  string // forward-slash pattern with leading/trailing '/' stripped
	negated  bool
	dirOnly  bool
	anchored bool
}

func parseIgnoreLine(baseRel, line string) (ignoreRule, bool) {
	s := strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(s) == "" {
		return ignoreRule{}, false
	}
	if strings.HasPrefix(s, "#") {
		return ignoreRule{}, false
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "#") {
		return ignoreRule{}, false
	}

	var r ignoreRule
	r.baseRel = baseRel
	if strings.HasPrefix(s, "!") {
		r.negated = true
		s = strings.TrimPrefix(s, "!")
	}
	if strings.HasSuffix(s, "/") {
		r.dirOnly = true
		s = strings.TrimSuffix(s, "/")
	}
	if strings.HasPrefix(s, "/") {
		r.anchored = true
		s = strings.TrimPrefix(s, "/")
	}
	if s == "" {
		return ignoreRule{}, false
	}
	s = filepath.ToSlash(s)
	if strings.Contains(s, "/") {
		r.anchored = true
	}
	r.pattern = s
	return r, true
}

func loadIgnoreFile(filePath, baseRel string) []ignoreRule {
	f, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var rules []ignoreRule
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if r, ok := parseIgnoreLine(baseRel, sc.Text()); ok {
			rules = append(rules, r)
		}
	}
	return rules
}

func matchIgnorePattern(pattern, target string) bool {
	if pattern == target {
		return true
	}
	if strings.HasPrefix(pattern, "**/") {
		rest := strings.TrimPrefix(pattern, "**/")
		if matchIgnorePattern(rest, target) {
			return true
		}
		if idx := strings.IndexByte(target, '/'); idx >= 0 {
			return matchIgnorePattern(pattern, target[idx+1:])
		}
		return false
	}
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		if target == prefix || strings.HasPrefix(target, prefix+"/") {
			return true
		}
	}
	ok, err := path.Match(pattern, target)
	if err != nil {
		return false
	}
	return ok
}

func (r ignoreRule) matches(relSlash string, isDir bool) bool {
	if r.dirOnly && !isDir {
		return false
	}
	sub := relSlash
	if r.baseRel != "" {
		prefix := r.baseRel + "/"
		if !strings.HasPrefix(relSlash, prefix) {
			return false
		}
		sub = strings.TrimPrefix(relSlash, prefix)
	}
	if r.anchored {
		return matchIgnorePattern(r.pattern, sub)
	}
	return matchIgnorePattern(r.pattern, path.Base(sub))
}

func isIgnoredByRules(rules []ignoreRule, relSlash string, isDir bool) bool {
	ignored := false
	for _, r := range rules {
		if r.matches(relSlash, isDir) {
			ignored = !r.negated
		}
	}
	return ignored
}

func buildExcludeRules(excludes []string) []ignoreRule {
	var rules []ignoreRule
	for _, raw := range excludes {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		s = strings.TrimPrefix(s, "./")
		r := ignoreRule{baseRel: ""}
		if strings.HasSuffix(s, "/") {
			r.dirOnly = true
			s = strings.TrimSuffix(s, "/")
		}
		if strings.HasPrefix(s, "/") {
			r.anchored = true
			s = strings.TrimPrefix(s, "/")
		}
		s = filepath.ToSlash(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			r.anchored = true
		}
		r.pattern = s
		rules = append(rules, r)
	}
	return rules
}

func isExcludedByCLI(rules []ignoreRule, relSlash string, isDir bool) bool {
	for _, r := range rules {
		if r.matches(relSlash, isDir) {
			return true
		}
	}
	return false
}

// InspectWorkspaceLargeItems scans rootDir in pure Go (no subprocesses) and returns
// up to MaxItems large files or top-level directories that are not ignored by
// .gitignore/.overstandignore (when !SyncAll) or explicit Excludes.
func InspectWorkspaceLargeItems(rootDir string, opts InspectOptions) []LargeItem {
	fileThreshold := opts.FileThreshold
	if fileThreshold <= 0 {
		fileThreshold = DefaultLargeFileThresholdBytes
	}
	dirThreshold := opts.DirThreshold
	if dirThreshold <= 0 {
		dirThreshold = DefaultLargeDirThresholdBytes
	}
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultInspectMaxEntries
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultInspectTimeout
	}
	maxItems := opts.MaxItems
	if maxItems <= 0 {
		maxItems = DefaultInspectMaxItems
	}

	excludeRules := buildExcludeRules(opts.Excludes)
	// Per-directory ignore rule stack keyed by forward-slash dir path relative to root ("" for root).
	dirRules := make(map[string][]ignoreRule)
	if !opts.SyncAll {
		var rootRules []ignoreRule
		rootRules = append(rootRules, loadIgnoreFile(filepath.Join(rootDir, ".gitignore"), "")...)
		rootRules = append(rootRules, loadIgnoreFile(filepath.Join(rootDir, ".overstandignore"), "")...)
		dirRules[""] = rootRules
	}

	collectRules := func(relDir string) []ignoreRule {
		if opts.SyncAll {
			return nil
		}
		var out []ignoreRule
		out = append(out, dirRules[""]...)
		if relDir == "" {
			return out
		}
		parts := strings.Split(relDir, "/")
		cur := ""
		for _, p := range parts {
			if cur == "" {
				cur = p
			} else {
				cur = cur + "/" + p
			}
			if rs, ok := dirRules[cur]; ok {
				out = append(out, rs...)
			}
		}
		return out
	}

	deadline := time.Now().Add(timeout)
	entries := 0
	dirTotals := make(map[string]int64)
	var largeFiles []LargeItem

	_ = filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if p == rootDir {
			return nil
		}

		entries++
		if entries > maxEntries {
			return filepath.SkipAll
		}
		if entries&127 == 0 && time.Now().After(deadline) {
			return filepath.SkipAll
		}

		// Do not follow symlinks.
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		rel, relErr := filepath.Rel(rootDir, p)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		parentRel := path.Dir(relSlash)
		if parentRel == "." {
			parentRel = ""
		}

		isDir := d.IsDir()
		inGit := relSlash == ".git" || strings.HasPrefix(relSlash, ".git/")
		if opts.SkipGit && inGit {
			if isDir {
				return filepath.SkipDir
			}
			return nil
		}
		if isExcludedByCLI(excludeRules, relSlash, isDir) {
			if isDir {
				return filepath.SkipDir
			}
			return nil
		}
		if !opts.SyncAll {
			rules := collectRules(parentRel)
			if isIgnoredByRules(rules, relSlash, isDir) {
				if isDir {
					return filepath.SkipDir
				}
				return nil
			}
		}

		if isDir {
			if !opts.SyncAll && !inGit {
				var subRules []ignoreRule
				subRules = append(subRules, loadIgnoreFile(filepath.Join(p, ".gitignore"), relSlash)...)
				subRules = append(subRules, loadIgnoreFile(filepath.Join(p, ".overstandignore"), relSlash)...)
				if len(subRules) > 0 {
					dirRules[relSlash] = subRules
				}
			}
			return nil
		}

		info, infoErr := d.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		sz := info.Size()
		if idx := strings.IndexByte(relSlash, '/'); idx > 0 {
			topDir := relSlash[:idx]
			dirTotals[topDir] += sz
		}
		// Never report individual files inside .git/ (e.g. pack-*.pack) to avoid
		// spamming users or suggesting destructive `-x .git/objects/...` excludes.
		if !inGit && sz >= fileThreshold {
			largeFiles = append(largeFiles, LargeItem{
				Path:  relSlash,
				IsDir: false,
				Size:  sz,
			})
		}
		return nil
	})

	items := make([]LargeItem, 0, len(largeFiles)+len(dirTotals))
	for dirName, total := range dirTotals {
		if total >= dirThreshold {
			items = append(items, LargeItem{
				Path:  dirName + "/",
				IsDir: true,
				Size:  total,
			})
		}
	}
	items = append(items, largeFiles...)

	sort.Slice(items, func(i, j int) bool {
		if items[i].Size != items[j].Size {
			return items[i].Size > items[j].Size
		}
		if items[i].IsDir != items[j].IsDir {
			return items[i].IsDir
		}
		return items[i].Path < items[j].Path
	})

	if len(items) > maxItems {
		items = items[:maxItems]
	}
	return items
}

func formatSyncBytes(b int64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func warnLargeWorkspaceItems(w io.Writer, items []LargeItem) {
	if w == nil || len(items) == 0 {
		return
	}
	fmt.Fprintln(w, "[sync] Large items included in workspace sync:")
	hasGit := false
	example := ""
	firstNonGitDir := ""
	for _, it := range items {
		kind := "file"
		if it.IsDir {
			kind = "dir "
		}
		fmt.Fprintf(w, "  - %s %s (%s)\n", kind, it.Path, formatSyncBytes(it.Size))
		if it.IsDir && (it.Path == ".git/" || it.Path == ".git") {
			hasGit = true
			continue
		}
		if strings.HasPrefix(it.Path, ".git/") {
			hasGit = true
			continue
		}
		if !it.IsDir && example == "" {
			example = it.Path
		} else if it.IsDir && firstNonGitDir == "" {
			firstNonGitDir = strings.TrimSuffix(it.Path, "/")
		}
	}
	if example == "" {
		example = firstNonGitDir
	}
	if hasGit {
		fmt.Fprintln(w, "  Tip: Large Git history detected; pass '--git-depth 1' (e.g. 'overstand up --git-depth 1') to sync shallow history fast.")
	}
	if example != "" {
		fmt.Fprintf(w, "  Tip: Exclude items one-off with `--exclude <pattern>` (e.g. `overstand up -x %s`) or add patterns to `.overstandignore`.\n", example)
	}
}

package remote

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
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
	SyncAll           bool
	Excludes          []string
	FileThreshold     int64
	DirThreshold      int64
	MaxEntries        int
	Timeout           time.Duration
	MaxItems          int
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
	if idx := strings.Index(pattern, "/**/"); idx >= 0 {
		prefix := pattern[:idx]
		suffix := pattern[idx+len("/**/"):]
		if matchIgnorePattern(prefix+"/"+suffix, target) {
			return true
		}
		if prefix == "" || strings.HasPrefix(target, prefix+"/") {
			rem := target
			if prefix != "" {
				rem = strings.TrimPrefix(target, prefix+"/")
			}
			if matchIgnorePattern("**/"+suffix, rem) {
				return true
			}
		}
		return false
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
			if !opts.SyncAll && d.Name() != ".git" && !strings.HasPrefix(relSlash, ".git/") {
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
		if sz >= fileThreshold {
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
	example := ""
	for _, it := range items {
		kind := "file"
		if it.IsDir {
			kind = "dir "
		}
		fmt.Fprintf(w, "  - %s %s (%s)\n", kind, it.Path, formatSyncBytes(it.Size))
		if example == "" && !it.IsDir {
			example = it.Path
		}
	}
	if example == "" {
		example = strings.TrimSuffix(items[0].Path, "/")
	}
	fmt.Fprintf(w, "  Tip: Exclude items one-off with `--exclude <pattern>` (e.g. `overstand up -x %s`) or add patterns to `.overstandignore`.\n", example)
}

const (
	defaultFingerprintMaxFileHashBytes int64 = 1 << 20  // hash contents up to 1 MiB per file
	defaultFingerprintMaxTotalHash     int64 = 32 << 20 // cap total content hashing at 32 MiB
)

// ComputeWorkspaceFingerprint computes a deterministic digest of rootDir under the
// exact ignore/exclude options used by rsync so repeated syncs with no local edits can
// skip network transfer completely. If scanning hits bounded entry/time limits, it returns
// ("", false) so the caller falls back to normal incremental rsync.
func ComputeWorkspaceFingerprint(rootDir string, opts InspectOptions) (string, bool) {
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultInspectMaxEntries
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}

	excludeRules := buildExcludeRules(opts.Excludes)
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

	type fpRecord struct {
		rel  string
		line string
	}

	deadline := time.Now().Add(timeout)
	entries := 0
	var hashedBytes int64
	truncated := false
	var records []fpRecord

	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			truncated = true
			return filepath.SkipAll
		}
		if p == rootDir {
			return nil
		}
		entries++
		if entries > maxEntries {
			truncated = true
			return filepath.SkipAll
		}
		if entries&127 == 0 && time.Now().After(deadline) {
			truncated = true
			return filepath.SkipAll
		}

		rel, relErr := filepath.Rel(rootDir, p)
		if relErr != nil {
			truncated = true
			return filepath.SkipAll
		}
		relSlash := filepath.ToSlash(rel)
		parentRel := path.Dir(relSlash)
		if parentRel == "." {
			parentRel = ""
		}

		isSymlink := d.Type()&os.ModeSymlink != 0
		isDir := d.IsDir() && !isSymlink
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

		info, infoErr := os.Lstat(p)
		if infoErr != nil {
			truncated = true
			return filepath.SkipAll
		}

		switch {
		case isSymlink:
			target, err := os.Readlink(p)
			if err != nil {
				truncated = true
				return filepath.SkipAll
			}
			records = append(records, fpRecord{
				rel:  relSlash,
				line: "L\t" + relSlash + "\t" + target + "\n",
			})
		case isDir:
			if !opts.SyncAll && d.Name() != ".git" && !strings.HasPrefix(relSlash, ".git/") {
				var subRules []ignoreRule
				subRules = append(subRules, loadIgnoreFile(filepath.Join(p, ".gitignore"), relSlash)...)
				subRules = append(subRules, loadIgnoreFile(filepath.Join(p, ".overstandignore"), relSlash)...)
				if len(subRules) > 0 {
					dirRules[relSlash] = subRules
				}
			}
			records = append(records, fpRecord{
				rel:  relSlash,
				line: "D\t" + relSlash + "\t" + strconv.FormatUint(uint64(info.Mode().Perm()), 8) + "\n",
			})
		case info.Mode().IsRegular():
			contentTag := ""
			if info.Size() <= defaultFingerprintMaxFileHashBytes && hashedBytes+info.Size() <= defaultFingerprintMaxTotalHash {
				if f, err := os.Open(p); err == nil {
					fh := sha256.New()
					n, copyErr := io.Copy(fh, f)
					_ = f.Close()
					if copyErr == nil {
						hashedBytes += n
						contentTag = hex.EncodeToString(fh.Sum(nil))
					}
				}
			}
			records = append(records, fpRecord{
				rel: relSlash,
				line: fmt.Sprintf("F\t%s\t%o\t%d\t%d\t%s\n",
					relSlash, info.Mode().Perm(), info.Size(), info.ModTime().UnixNano(), contentTag),
			})
		}
		return nil
	})
	if err != nil || truncated {
		return "", false
	}

	sort.Slice(records, func(i, j int) bool {
		return records[i].rel < records[j].rel
	})

	h := sha256.New()
	fmt.Fprintf(h, "v2\tsync_all=%v\n", opts.SyncAll)
	sortedExcludes := make([]string, 0, len(opts.Excludes))
	for _, ex := range opts.Excludes {
		if t := strings.TrimSpace(ex); t != "" {
			sortedExcludes = append(sortedExcludes, t)
		}
	}
	sort.Strings(sortedExcludes)
	for _, ex := range sortedExcludes {
		fmt.Fprintf(h, "X\t%s\n", ex)
	}
	for _, rec := range records {
		_, _ = io.WriteString(h, rec.line)
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func expandRsyncDoubleStar(pat string) []string {
	var out []string
	seen := make(map[string]bool)
	var expand func(s string)
	expand = func(s string) {
		if idx := strings.Index(s, "/**/"); idx >= 0 {
			zero := s[:idx] + "/" + s[idx+len("/**/"):]
			expand(zero)
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
			return
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	expand(pat)
	return out
}

func formatIgnoreRuleForRsync(r ignoreRule) []string {
	prefix := "- "
	if r.negated {
		prefix = "+ "
	}
	suffix := ""
	if r.dirOnly {
		suffix = "/"
	}

	var patterns []string
	if r.baseRel == "" {
		switch {
		case strings.HasPrefix(r.pattern, "**/"):
			rest := strings.TrimPrefix(r.pattern, "**/")
			if !strings.Contains(rest, "/") {
				patterns = []string{rest + suffix}
			} else {
				patterns = append(patterns, expandRsyncDoubleStar("/"+rest+suffix)...)
				patterns = append(patterns, expandRsyncDoubleStar("/**/"+rest+suffix)...)
			}
		case r.anchored:
			patterns = expandRsyncDoubleStar("/" + r.pattern + suffix)
		default:
			patterns = expandRsyncDoubleStar(r.pattern + suffix)
		}
	} else {
		switch {
		case strings.HasPrefix(r.pattern, "**/"):
			rest := strings.TrimPrefix(r.pattern, "**/")
			patterns = append(patterns, expandRsyncDoubleStar("/"+r.baseRel+"/"+rest+suffix)...)
			patterns = append(patterns, expandRsyncDoubleStar("/"+r.baseRel+"/**/"+rest+suffix)...)
		case r.anchored:
			patterns = expandRsyncDoubleStar("/" + r.baseRel + "/" + r.pattern + suffix)
		default:
			patterns = append(patterns, expandRsyncDoubleStar("/"+r.baseRel+"/"+r.pattern+suffix)...)
			patterns = append(patterns, expandRsyncDoubleStar("/"+r.baseRel+"/**/"+r.pattern+suffix)...)
		}
	}

	lines := make([]string, 0, len(patterns))
	seen := make(map[string]bool, len(patterns))
	for _, pat := range patterns {
		line := prefix + pat
		if !seen[line] {
			seen[line] = true
			lines = append(lines, line)
		}
	}
	return lines
}

// BuildRsyncFilterRules walks rootDir and translates all active `.gitignore` and
// `.overstandignore` files (including Git `!pattern` negation rules and nested ignore files)
// into ordered rsync `merge` filter lines (`+ <pattern>` / `- <pattern>`).
//
// Because Git evaluates ignore rules last-match-wins (with deeper directories and
// `.overstandignore` overriding shallower/earlier rules) while rsync evaluates filter
// rules first-match-wins, this function emits deeper directories first and reverses
// rules within each directory so rsync matches Git's exact inclusion/exclusion semantics.
func BuildRsyncFilterRules(rootDir string, opts InspectOptions) ([]string, error) {
	if opts.SyncAll {
		return nil, nil
	}

	excludeRules := buildExcludeRules(opts.Excludes)
	dirRules := make(map[string][]ignoreRule)

	var rootRules []ignoreRule
	rootRules = append(rootRules, loadIgnoreFile(filepath.Join(rootDir, ".gitignore"), "")...)
	rootRules = append(rootRules, loadIgnoreFile(filepath.Join(rootDir, ".overstandignore"), "")...)
	if len(rootRules) > 0 {
		dirRules[""] = rootRules
	}

	collectRules := func(relDir string) []ignoreRule {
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

	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if p == rootDir {
			return nil
		}
		if !d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		rel, relErr := filepath.Rel(rootDir, p)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.Name() == ".git" || strings.HasPrefix(relSlash, ".git/") {
			return filepath.SkipDir
		}

		parentRel := path.Dir(relSlash)
		if parentRel == "." {
			parentRel = ""
		}
		if isExcludedByCLI(excludeRules, relSlash, true) {
			return filepath.SkipDir
		}
		if isIgnoredByRules(collectRules(parentRel), relSlash, true) {
			return filepath.SkipDir
		}

		var subRules []ignoreRule
		subRules = append(subRules, loadIgnoreFile(filepath.Join(p, ".gitignore"), relSlash)...)
		subRules = append(subRules, loadIgnoreFile(filepath.Join(p, ".overstandignore"), relSlash)...)
		if len(subRules) > 0 {
			dirRules[relSlash] = subRules
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(dirRules) == 0 {
		return nil, nil
	}

	dirs := make([]string, 0, len(dirRules))
	for dir := range dirRules {
		dirs = append(dirs, dir)
	}
	dirDepth := func(d string) int {
		if d == "" {
			return 0
		}
		return strings.Count(d, "/") + 1
	}
	sort.Slice(dirs, func(i, j int) bool {
		di, dj := dirDepth(dirs[i]), dirDepth(dirs[j])
		if di != dj {
			return di > dj
		}
		return dirs[i] < dirs[j]
	})

	var lines []string
	for _, dir := range dirs {
		rules := dirRules[dir]
		for i := len(rules) - 1; i >= 0; i-- {
			lines = append(lines, formatIgnoreRuleForRsync(rules[i])...)
		}
	}
	return lines, nil
}

// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native endpoint agent.

package agent

import (
	"path"
	"strings"
)

// Pattern is a monitored path in osquery notation, as pushed by the server:
// "%" matches within one path segment, a trailing "%%" matches everything
// below a directory. Windows paths are compared case-insensitively.
type Pattern struct {
	Raw      string
	Category string
	segs     []string
	sep      string
	fold     bool
}

func NewPattern(raw, category string, windows bool) Pattern {
	sep := "/"
	if windows {
		sep = `\`
		raw = strings.ReplaceAll(raw, "/", `\`)
	}
	p := Pattern{Raw: raw, Category: category, sep: sep, fold: windows}
	s := raw
	if p.fold {
		s = strings.ToLower(s)
	}
	p.segs = splitPath(s, sep)
	return p
}

func splitPath(s, sep string) []string {
	s = strings.TrimSuffix(s, sep)
	if s == "" {
		return nil
	}
	// Windows UNC path: "\\server\share\..." keeps "\\server" as its first
	// segment, so that Root() rebuilds "\\server\share" and not "\server\share"
	if sep == `\` && strings.HasPrefix(s, `\\`) && len(s) > 2 {
		parts := strings.Split(s[2:], sep)
		parts[0] = `\\` + parts[0]
		return parts
	}
	parts := strings.Split(s, sep)
	if parts[0] == "" { // leading "/" on Unix
		parts = parts[1:]
	}
	return parts
}

func segMatch(pat, s string) bool {
	if !strings.ContainsAny(pat, "%*?[") {
		return pat == s
	}
	g := strings.ReplaceAll(pat, "%", "*")
	g = strings.NewReplacer("[", `\[`, "]", `\]`, "?", `\?`).Replace(g)
	ok, _ := path.Match(g, s)
	return ok
}

func (p Pattern) norm(s string) []string {
	if p.fold {
		s = strings.ToLower(strings.ReplaceAll(s, "/", `\`))
	}
	return splitPath(s, p.sep)
}

// Match reports whether a file path is covered by the pattern.
func (p Pattern) Match(file string) bool {
	fs := p.norm(file)
	for i, ps := range p.segs {
		if ps == "%%" {
			return len(fs) > i // something below the directory
		}
		if i >= len(fs) || !segMatch(ps, fs[i]) {
			return false
		}
	}
	return len(fs) == len(p.segs)
}

// MayContain reports whether files matching the pattern can exist below dir
// (used to prune recursive walks and watches).
func (p Pattern) MayContain(dir string) bool {
	ds := p.norm(dir)
	for i, d := range ds {
		if i >= len(p.segs) {
			return false
		}
		if p.segs[i] == "%%" {
			return true
		}
		if !segMatch(p.segs[i], d) {
			return false
		}
	}
	return len(ds) < len(p.segs)
}

// Root is the longest wildcard-free directory of the pattern.
func (p Pattern) Root() string {
	segs := splitPath(p.Raw, p.sep)
	var fixed []string
	for i, s := range segs {
		if strings.Contains(s, "%") || i == len(segs)-1 {
			break
		}
		fixed = append(fixed, s)
	}
	if p.sep == "/" {
		return "/" + strings.Join(fixed, "/")
	}
	r := strings.Join(fixed, `\`)
	if len(fixed) == 1 { // "C:" → "C:\"
		r += `\`
	}
	return r
}

// PatternSet groups monitored and excluded patterns.
type PatternSet struct {
	Include []Pattern
	Exclude []Pattern
}

// Category returns the category of the first matching include, or "".
func (ps *PatternSet) Category(file string) (string, bool) {
	for _, x := range ps.Exclude {
		if x.Match(file) {
			return "", false
		}
	}
	for _, p := range ps.Include {
		if p.Match(file) {
			return p.Category, true
		}
	}
	return "", false
}

func (ps *PatternSet) MayContain(dir string) bool {
	for _, p := range ps.Include {
		if p.MayContain(dir) || p.Match(dir) {
			return true
		}
	}
	return false
}

// Roots returns the distinct watch roots (nested roots removed).
func (ps *PatternSet) Roots() []string {
	var roots []string
	for _, p := range ps.Include {
		r := p.Root()
		dup := false
		for i, x := range roots {
			switch {
			case under(r, x, p.sep):
				dup = true
			case under(x, r, p.sep):
				roots[i] = r
				dup = true
			}
		}
		if !dup {
			roots = append(roots, r)
		}
	}
	// a replaced root may now contain another one
	var out []string
	for _, r := range roots {
		keep := true
		for _, o := range roots {
			if o != r && under(r, o, sepOf(r)) {
				keep = false
			}
		}
		if keep && !contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

func sepOf(p string) string {
	if strings.Contains(p, `\`) {
		return `\`
	}
	return "/"
}

// under reports whether p is inside (or equal to) dir.
func under(p, dir, sep string) bool {
	if sep == `\` {
		p, dir = strings.ToLower(p), strings.ToLower(dir)
	}
	if p == dir {
		return true
	}
	d := strings.TrimSuffix(dir, sep) + sep
	return strings.HasPrefix(p, d)
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

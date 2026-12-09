// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"time"
)

func newID(prefix string) string {
	b := make([]byte, 9)
	rand.Read(b)
	return prefix + "_" + strings.ToLower(strings.TrimRight(idBase32(b), "="))
}

func idBase32(b []byte) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	var sb strings.Builder
	var buf uint64
	bits := 0
	for _, c := range b {
		buf = buf<<8 | uint64(c)
		bits += 8
		for bits >= 5 {
			sb.WriteByte(alpha[(buf>>(bits-5))&31])
			bits -= 5
		}
	}
	if bits > 0 {
		sb.WriteByte(alpha[(buf<<(5-bits))&31])
	}
	return sb.String()
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func newSHA() hash.Hash { return sha256.New() }

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hashSecret(s string) string { return sha256Hex([]byte("saf:" + s)) }

const pbkdfIter = 600000

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, _ := pbkdf2.Key(sha256.New, pw, salt, pbkdfIter, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdfIter,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

func checkPassword(hash, pw string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(p[1])
	if err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(p[2])
	want, err2 := base64.RawStdEncoding.DecodeString(p[3])
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func constEq(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

// osqueryToGlob converts osquery FIM wildcards (% one level, %% recursive).
func osqueryToGlob(p string) string {
	p = strings.ReplaceAll(p, "%%", "\x00")
	p = strings.ReplaceAll(p, "%", "*")
	return strings.ReplaceAll(p, "\x00", "**")
}

// globMatch matches path against a glob where * stays within a path segment,
// ** crosses segments and ? matches one character. Case-insensitive for
// Windows-style paths.
func globMatch(pattern, path string) bool {
	if pattern == "" {
		return false
	}
	if strings.Contains(path, "\\") || strings.Contains(pattern, "\\") || (len(path) > 1 && path[1] == ':') {
		pattern = strings.ToLower(strings.ReplaceAll(pattern, "\\", "/"))
		path = strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	}
	for _, p := range expandBraces(pattern) {
		if globRec(p, path) {
			return true
		}
	}
	return false
}

// expandBraces expands {a,b,c} alternatives (nesting not supported).
func expandBraces(p string) []string {
	i := strings.IndexByte(p, '{')
	if i < 0 {
		return []string{p}
	}
	j := strings.IndexByte(p[i:], '}')
	if j < 0 {
		return []string{p}
	}
	j += i
	var out []string
	for _, alt := range strings.Split(p[i+1:j], ",") {
		out = append(out, expandBraces(p[:i]+alt+p[j+1:])...)
	}
	return out
}

func globRec(p, s string) bool {
	for len(p) > 0 {
		switch {
		case strings.HasPrefix(p, "**"):
			rest := strings.TrimPrefix(p[2:], "/")
			if rest == "" {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if globRec(rest, s[i:]) {
					return true
				}
			}
			return false
		case p[0] == '*':
			rest := p[1:]
			for i := 0; i <= len(s); i++ {
				if globRec(rest, s[i:]) {
					return true
				}
				if i < len(s) && s[i] == '/' {
					break
				}
			}
			return false
		case p[0] == '?':
			if len(s) == 0 || s[0] == '/' {
				return false
			}
			p, s = p[1:], s[1:]
		default:
			if len(s) == 0 || p[0] != s[0] {
				return false
			}
			p, s = p[1:], s[1:]
		}
	}
	return len(s) == 0
}

// anyGlob matches a comma/newline separated list of globs.
func anyGlob(list, path string) bool {
	for _, g := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == '\n' }) {
		if g = strings.TrimSpace(g); g != "" && globMatch(g, path) {
			return true
		}
	}
	return false
}

// pathMatchesSpec reports whether path falls under an osquery FIM path spec.
func pathMatchesSpec(spec, path string) bool {
	g := osqueryToGlob(spec)
	if globMatch(g, path) {
		return true
	}
	// A plain directory spec ("/etc/") covers its direct children.
	if strings.HasSuffix(spec, "/") || strings.HasSuffix(spec, "\\") {
		return globMatch(g+"*", path)
	}
	return false
}

func sevFromRisk(r int) string {
	switch {
	case r >= 80:
		return "critical"
	case r >= 60:
		return "high"
	case r >= 40:
		return "medium"
	default:
		return "low"
	}
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func atoi64(v any) int64 {
	switch t := v.(type) {
	case float64:
		return int64(t)
	case string:
		n, _ := strconv.ParseInt(t, 10, 64)
		return n
	case int64:
		return t
	case int:
		return int64(t)
	}
	return 0
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func unixToTime(v any) time.Time {
	n := atoi64(v)
	if n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func sqlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

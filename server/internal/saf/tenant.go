// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — tenants (MSSP): an account limited to host groups.
//
// A service provider runs one platform for several banks; each bank's
// accounts see only its hosts. Isolation is enforced twice:
//   - default deny: a tenant account reaches only the routes listed below,
//     each of which filters by tenant; every other route answers 403;
//   - on those routes, lists are filtered and an object of another tenant
//     answers 404 (its existence is not disclosed).
// Platform administration (settings, rules, profiles, users, agents) stays
// with the provider's global accounts.

package saf

import (
	"net/http"
	"sort"
	"strings"
)

var scopedRoutes = map[string]bool{
	"POST /api/auth/logout": true, "GET /api/auth/me": true, "POST /api/auth/password": true,
	"POST /api/auth/mfa/setup": true, "POST /api/auth/mfa/enable": true,
	"GET /api/events": true, "GET /api/events/{id}": true,
	"GET /api/alerts": true, "GET /api/alerts/{id}": true,
	"POST /api/alerts/{id}/status": true, "POST /api/alerts/{id}/assign": true, "POST /api/alerts/{id}/note": true,
	"GET /api/hosts": true, "GET /api/hosts/{id}": true,
}

type scopeSet map[string]bool

// has says whether a group is visible (nil set: global account).
func (s scopeSet) has(group string) bool { return s == nil || s[group] }

func userScope(r *http.Request) scopeSet {
	u := userFrom(r)
	if u == nil || len(u.Scope) == 0 {
		return nil
	}
	s := scopeSet{}
	for _, g := range u.Scope {
		s[g] = true
	}
	return s
}

func cleanScope(l []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range l {
		if g = strings.TrimSpace(g); g != "" && g != "*" && !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	sort.Strings(out)
	return out
}

// inScope answers 404 for an object of another tenant.
func (a *App) inScope(kind string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scope := userScope(r)
		if scope == nil {
			h(w, r)
			return
		}
		id, group := r.PathValue("id"), "\x00"
		switch kind {
		case "event":
			if e := a.Store.EventCopy(id); e != nil {
				group = e.Group
			}
		case "alert":
			a.Store.mu.RLock()
			if al := a.Store.Alerts[id]; al != nil {
				group = al.Group
			}
			a.Store.mu.RUnlock()
		case "host":
			a.Store.mu.RLock()
			if x := a.Store.Hosts[id]; x != nil {
				group = x.Group
			}
			a.Store.mu.RUnlock()
		}
		if !scope.has(group) {
			notFound(w)
			return
		}
		h(w, r)
	}
}

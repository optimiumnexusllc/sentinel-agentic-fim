// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"bytes"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()

	// --- public
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		st := readHA(a.Cfg.DataDir)
		writeJSON(w, 200, map[string]any{"status": "ok", "version": Version, "role": "primary", "epoch": st.Epoch})
	})
	mux.HandleFunc("GET /api/brand", a.apiBrand)
	// Cyber Resilience Act: user information, CVD, advisories, SBOM (cra.go)
	mux.HandleFunc("GET /api/product/lifecycle", a.apiLifecycle)
	mux.HandleFunc("GET /.well-known/security.txt", a.securityTxt)
	mux.HandleFunc("GET /security/policy", a.cvdPolicy)
	mux.HandleFunc("GET /.well-known/csaf/provider-metadata.json", a.csafProvider)
	mux.HandleFunc("GET /security/advisories/", a.apiAdvisories)
	mux.HandleFunc("GET /security/advisories/{file}", a.advisoryFile)
	mux.HandleFunc("GET /brand/theme.css", a.brandThemeCSS)
	mux.HandleFunc("GET /brand/favicon", a.brandFavicon)
	mux.HandleFunc("GET /brand/manifest.webmanifest", a.brandManifest)
	mux.HandleFunc("GET /brand/a/{file}", a.brandAsset)
	mux.HandleFunc("POST /api/auth/login", a.apiLogin)
	mux.HandleFunc("POST /api/auth/mfa", a.apiLoginMFA)
	mux.HandleFunc("GET /api/auth/sso", a.apiSSOInfo)
	mux.HandleFunc("GET /api/auth/sso/login", a.apiSSOLogin)
	mux.HandleFunc("GET /api/auth/sso/callback", a.apiSSOCallback)
	mux.HandleFunc("GET /api/v1/agent/ca.pem", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(a.caPEM)
	})
	mux.HandleFunc("GET /install/linux.sh", a.installScript("linux.sh"))
	mux.HandleFunc("GET /install/windows.ps1", a.installScript("windows.ps1"))
	mux.HandleFunc("GET /install/macos.sh", a.installScript("macos.sh"))
	mux.HandleFunc("GET /download/{file}", a.download)

	// --- osquery TLS API
	mux.HandleFunc("POST /api/v1/osquery/enroll", a.osqEnroll)
	mux.HandleFunc("POST /api/v1/osquery/config", a.osqConfig)
	mux.HandleFunc("POST /api/v1/osquery/log", a.osqLog)
	mux.HandleFunc("POST /api/v1/osquery/distributed/read", a.osqDistRead)
	mux.HandleFunc("POST /api/v1/osquery/distributed/write", a.osqDistWrite)
	mux.HandleFunc("POST /api/v1/osquery/carve/start", a.osqCarveStart)
	mux.HandleFunc("POST /api/v1/osquery/carve/block", a.osqCarveBlock)

	// --- realtime relay (Tetragon)
	mux.HandleFunc("POST /api/v1/relay/enroll", a.relayEnroll)
	mux.HandleFunc("GET /api/v1/relay/policy", a.relayPolicy)
	mux.HandleFunc("POST /api/v1/relay/events", a.relayEvents)
	mux.HandleFunc("POST /api/v1/relay/preflight", a.relayPreflight)

	// --- ITSM inbound webhooks (token)
	mux.HandleFunc("POST /api/itsm/{system}", a.itsmWebhook)

	// --- console
	R, A, D := "auditor", "analyst", "admin"
	mux.HandleFunc("POST /api/auth/logout", a.auth(R, a.apiLogout))
	mux.HandleFunc("GET /api/auth/me", a.auth(R, a.apiMe))
	// exact toolchain and build revision: for authenticated users only (cra.go)
	mux.HandleFunc("GET /api/product/sbom", a.auth(R, a.apiSBOM))
	mux.HandleFunc("POST /api/auth/password", a.auth(R, a.apiPassword))
	mux.HandleFunc("POST /api/auth/mfa/setup", a.auth(R, a.apiMFASetup))
	mux.HandleFunc("POST /api/auth/mfa/enable", a.auth(R, a.apiMFAEnable))
	mux.HandleFunc("GET /api/stream", a.auth(R, a.apiStream))
	mux.HandleFunc("GET /api/dashboard", a.auth(R, a.apiDashboard))

	mux.HandleFunc("GET /api/events", a.auth(R, a.apiEvents))
	mux.HandleFunc("GET /api/events/{id}", a.auth(R, a.inScope("event", a.apiEvent)))
	mux.HandleFunc("POST /api/hosts/{id}/attest", a.auth(A, a.apiAttest))
	mux.HandleFunc("POST /api/hosts/{id}/attest/repin", a.auth(D, a.apiAttestRepin))
	mux.HandleFunc("GET /api/events/{id}/rollback", a.auth(R, a.apiRollbackPlan))
	mux.HandleFunc("POST /api/events/{id}/rollback", a.auth(D, a.apiRollback))
	mux.HandleFunc("POST /mcp", a.mcpHandler) // Model Context Protocol (token, not session)
	mux.HandleFunc("GET /mcp", a.mcpHandler)  // answers 405: no server-initiated stream
	mux.HandleFunc("GET /api/mcp/tokens", a.auth(D, a.apiMCPTokens))
	mux.HandleFunc("POST /api/mcp/tokens", a.auth(D, a.apiMCPTokenCreate))
	mux.HandleFunc("DELETE /api/mcp/tokens/{id}", a.auth(D, a.apiMCPTokenRevoke))
	mux.HandleFunc("GET /api/habits", a.auth(R, a.apiHabits))
	mux.HandleFunc("POST /api/habits/learn", a.auth(A, a.apiHabitsLearn))
	mux.HandleFunc("POST /api/habits/{id}/decision", a.auth(A, a.apiHabitDecide))
	mux.HandleFunc("GET /api/campaigns", a.auth(R, a.apiCampaigns))
	mux.HandleFunc("GET /api/campaigns/{id}", a.auth(R, a.apiCampaign))
	mux.HandleFunc("GET /api/provenance", a.auth(R, a.apiProvenance))
	mux.HandleFunc("POST /api/provenance", a.auth(D, a.apiProvenanceImport))
	mux.HandleFunc("DELETE /api/provenance/{id}", a.auth(D, a.apiProvenanceDelete))
	mux.HandleFunc("GET /api/gitsources", a.auth(R, a.apiGitSources))
	mux.HandleFunc("GET /api/gitsources/{id}", a.auth(R, a.apiGitSource))
	mux.HandleFunc("POST /api/gitsources", a.auth(D, a.apiGitSourceSave))
	mux.HandleFunc("PUT /api/gitsources/{id}", a.auth(D, a.apiGitSourceSave))
	mux.HandleFunc("DELETE /api/gitsources/{id}", a.auth(D, a.apiGitSourceDelete))
	mux.HandleFunc("POST /api/gitsources/{id}/sync", a.auth(A, a.apiGitSourceSync))
	mux.HandleFunc("GET /api/netdevices", a.auth(R, a.apiNetDevices))
	mux.HandleFunc("POST /api/netdevices", a.auth(D, a.apiNetDeviceSave))
	mux.HandleFunc("PUT /api/netdevices/{id}", a.auth(D, a.apiNetDeviceSave))
	mux.HandleFunc("DELETE /api/netdevices/{id}", a.auth(D, a.apiNetDeviceDelete))
	mux.HandleFunc("POST /api/netdevices/{id}/collect", a.auth(A, a.apiNetDeviceCollect))
	mux.HandleFunc("POST /api/netdevices/{id}/repin", a.auth(D, a.apiNetDeviceRepin))
	mux.HandleFunc("GET /api/scm", a.auth(R, a.apiSCM))
	mux.HandleFunc("GET /api/scm/hosts/{id}", a.auth(R, a.apiSCMHost))
	mux.HandleFunc("GET /api/scm/checks/{id}", a.auth(R, a.apiSCMCheck))
	mux.HandleFunc("GET /api/scm/report", a.auth(R, a.apiSCMReport))
	mux.HandleFunc("POST /api/scm/exceptions", a.auth(D, a.apiSCMException))
	mux.HandleFunc("DELETE /api/scm/exceptions/{id}", a.auth(D, a.apiSCMExceptionDelete))
	mux.HandleFunc("GET /api/storage", a.auth(R, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.Store.Stats()) }))

	mux.HandleFunc("GET /api/alerts", a.auth(R, a.apiAlerts))
	mux.HandleFunc("GET /api/alerts/{id}", a.auth(R, a.inScope("alert", a.apiAlert)))
	mux.HandleFunc("POST /api/alerts/{id}/status", a.auth(A, a.inScope("alert", a.apiAlertStatus)))
	mux.HandleFunc("POST /api/alerts/{id}/assign", a.auth(A, a.inScope("alert", a.apiAlertAssign)))
	mux.HandleFunc("POST /api/alerts/{id}/note", a.auth(A, a.inScope("alert", a.apiAlertNote)))
	mux.HandleFunc("POST /api/alerts/{id}/reanalyze", a.auth(A, a.apiAlertReanalyze))
	mux.HandleFunc("POST /api/alerts/{id}/investigate", a.auth(A, a.apiAlertInvestigate))
	mux.HandleFunc("POST /api/alerts/{id}/collect", a.auth(A, a.apiAlertCollect))
	mux.HandleFunc("POST /api/alerts/bulk", a.auth(A, a.apiAlertsBulk))

	mux.HandleFunc("GET /api/hosts", a.auth(R, a.apiHosts))
	mux.HandleFunc("GET /api/hosts/{id}", a.auth(R, a.inScope("host", a.apiHost)))
	mux.HandleFunc("PUT /api/hosts/{id}", a.auth(D, a.apiHostUpdate))
	mux.HandleFunc("DELETE /api/hosts/{id}", a.auth(D, a.apiHostDelete))
	mux.HandleFunc("GET /api/hosts/{id}/policy", a.auth(R, a.apiHostPolicy))

	mux.HandleFunc("GET /api/profiles", a.auth(R, a.apiProfiles))
	mux.HandleFunc("POST /api/profiles", a.auth(D, a.apiProfileSave))
	mux.HandleFunc("PUT /api/profiles/{id}", a.auth(D, a.apiProfileSave))
	mux.HandleFunc("DELETE /api/profiles/{id}", a.auth(D, a.apiProfileDelete))

	mux.HandleFunc("GET /api/rules", a.auth(R, a.apiRules))
	mux.HandleFunc("POST /api/rules", a.auth(D, a.apiRuleSave))
	mux.HandleFunc("PUT /api/rules/{id}", a.auth(D, a.apiRuleSave))
	mux.HandleFunc("DELETE /api/rules/{id}", a.auth(D, a.apiRuleDelete))
	mux.HandleFunc("POST /api/rules/test", a.auth(R, a.apiRuleTest))

	mux.HandleFunc("GET /api/changes", a.auth(R, a.apiChanges))
	mux.HandleFunc("POST /api/changes", a.auth(A, a.apiChangeSave))
	mux.HandleFunc("PUT /api/changes/{id}", a.auth(A, a.apiChangeSave))
	mux.HandleFunc("DELETE /api/changes/{id}", a.auth(D, a.apiChangeDelete))

	mux.HandleFunc("GET /api/baselines", a.auth(R, a.apiBaselines))
	mux.HandleFunc("POST /api/baselines", a.auth(A, a.apiBaselineCreate))
	mux.HandleFunc("GET /api/baselines/{id}", a.auth(R, a.apiBaseline))
	mux.HandleFunc("POST /api/baselines/{id}/check", a.auth(A, a.apiBaselineCheck))
	mux.HandleFunc("GET /api/baselines/{id}/verify", a.auth(R, a.apiBaselineVerify))
	mux.HandleFunc("GET /api/baselines/{id}/export", a.auth(R, a.apiBaselineExport))
	mux.HandleFunc("POST /api/baselines/{id}/promote", a.auth(A, a.apiBaselinePromote))
	mux.HandleFunc("POST /api/baselines/{id}/golden", a.auth(D, a.apiBaselineGolden))
	mux.HandleFunc("GET /api/baselines/{id}/compare", a.auth(R, a.apiBaselineCompare))
	mux.HandleFunc("POST /api/alerts/{id}/promote", a.auth(A, a.apiAlertPromote))
	mux.HandleFunc("GET /api/signing-key", a.auth(R, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="cle-publique-signature.pem"`)
		w.Write(a.PublicKeyPEM())
	}))

	mux.HandleFunc("GET /api/queries", a.auth(R, a.apiQueries))
	mux.HandleFunc("POST /api/queries", a.auth(D, a.apiQueryCreate))
	mux.HandleFunc("GET /api/queries/{id}", a.auth(R, a.apiQuery))
	mux.HandleFunc("GET /api/carves", a.auth(R, a.apiCarves))
	mux.HandleFunc("GET /api/versions", a.auth(A, a.apiVersions))
	mux.HandleFunc("GET /api/versions/{id}", a.auth(A, a.apiVersion))
	mux.HandleFunc("GET /api/carves/{id}/download", a.auth(A, a.apiCarveDownload))

	mux.HandleFunc("GET /api/reports/compliance", a.auth(R, a.apiReport))
	mux.HandleFunc("GET /api/audit", a.auth(R, a.apiAudit))
	mux.HandleFunc("GET /api/audit/verify", a.auth(R, a.apiAuditVerify))
	mux.HandleFunc("GET /api/audit/export", a.auth(R, a.apiAuditExport))

	mux.HandleFunc("GET /api/branding", a.auth(D, a.apiBranding))
	mux.HandleFunc("POST /api/branding/profiles", a.auth(D, a.apiBrandingCreate))
	mux.HandleFunc("PUT /api/branding/profiles/{id}", a.auth(D, a.apiBrandingSave))
	mux.HandleFunc("DELETE /api/branding/profiles/{id}", a.auth(D, a.apiBrandingDelete))
	mux.HandleFunc("POST /api/branding/activate", a.auth(D, a.apiBrandingActivate))
	mux.HandleFunc("POST /api/branding/rollback", a.auth(D, a.apiBrandingRollback))
	mux.HandleFunc("POST /api/branding/assets", a.auth(D, a.apiBrandingAsset))
	mux.HandleFunc("POST /api/branding/validate", a.auth(D, a.apiBrandingValidate))
	mux.HandleFunc("GET /api/branding/export", a.auth(D, a.apiBrandingExport))
	mux.HandleFunc("POST /api/branding/import", a.auth(D, a.apiBrandingImport))
	mux.HandleFunc("GET /api/settings", a.auth(D, a.apiSettings))
	mux.HandleFunc("GET /api/cluster", a.auth(D, a.apiCluster))
	mux.HandleFunc("PUT /api/settings", a.auth(D, a.apiSettingsSave))
	mux.HandleFunc("POST /api/settings/test-webhook", a.auth(D, a.apiTestWebhook))
	mux.HandleFunc("GET /api/users", a.auth(D, a.apiUsers))
	mux.HandleFunc("GET /api/agent-policies", a.auth(R, a.apiAgentPolicies))
	mux.HandleFunc("PUT /api/agent-policies", a.auth(D, a.apiAgentPolicySave))
	mux.HandleFunc("GET /api/agents", a.auth(R, a.apiAgentFleet))
	mux.HandleFunc("POST /api/agents/command", a.auth(A, a.apiAgentCommand))
	mux.HandleFunc("POST /api/hosts/{id}/agent-command", a.auth(A, a.apiAgentCommand))
	mux.HandleFunc("POST /api/hosts/{id}/inventory-check", a.auth(A, a.apiInventoryCheck))
	mux.HandleFunc("POST /api/settings/ai/test", a.auth(D, a.apiAITest))
	mux.HandleFunc("POST /api/alerts/{id}/ai", a.auth(A, a.apiAlertAI))
	mux.HandleFunc("POST /api/alerts/{id}/ask", a.auth(A, a.apiAlertAsk))
	mux.HandleFunc("POST /api/settings/sso/test", a.auth(D, a.apiSSOTest))
	mux.HandleFunc("POST /api/settings/directory/test", a.auth(D, a.apiDirectoryTest))
	mux.HandleFunc("POST /api/users", a.auth(D, a.apiUserSave))
	mux.HandleFunc("PUT /api/users/{id}", a.auth(D, a.apiUserSave))
	mux.HandleFunc("DELETE /api/users/{id}", a.auth(D, a.apiUserDelete))
	mux.HandleFunc("GET /api/secrets", a.auth(D, a.apiSecrets))
	mux.HandleFunc("POST /api/secrets", a.auth(D, a.apiSecretCreate))
	mux.HandleFunc("DELETE /api/secrets/{id}", a.auth(D, a.apiSecretRevoke))
	mux.HandleFunc("GET /api/deploy", a.auth(A, a.apiDeploy))
	mux.HandleFunc("GET /api/deploy/kubernetes", a.auth(D, a.apiDeployKubernetes))
	mux.HandleFunc("GET /api/local/join", a.local(a.apiLocalJoin))
	mux.HandleFunc("GET /api/local/agents", a.local(a.apiLocalAgents))
	mux.HandleFunc("GET /api/local/summary", a.local(a.apiLocalSummary))
	mux.HandleFunc("GET /api/repl/manifest", a.replAuth(a.apiReplManifest))
	mux.HandleFunc("GET /api/repl/file", a.replAuth(a.apiReplFile))
	mux.HandleFunc("GET /api/local/brand", a.local(a.apiLocalBrandList))
	mux.HandleFunc("GET /api/local/brand/export", a.local(a.apiLocalBrandExport))
	mux.HandleFunc("POST /api/local/brand/import", a.local(a.apiLocalBrandImport))
	mux.HandleFunc("POST /api/local/brand/activate", a.local(a.apiLocalBrandActivate))
	mux.HandleFunc("GET /api/groups", a.auth(R, a.apiGroups))
	mux.HandleFunc("GET /api/approvals", a.auth(R, a.apiApprovals))
	mux.HandleFunc("GET /api/hashes", a.auth(R, a.apiHashes))
	mux.HandleFunc("POST /api/hashes/import", a.auth(A, a.apiHashImport))
	mux.HandleFunc("DELETE /api/hashes/{sha}", a.auth(A, a.apiHashDelete))
	mux.HandleFunc("GET /api/seals", a.auth(R, a.apiSeals))
	mux.HandleFunc("GET /api/seals/export", a.auth(R, a.apiSealsExport))
	mux.HandleFunc("POST /api/seals/timestamp", a.auth(A, a.apiSealsTimestamp))
	mux.HandleFunc("GET /api/incidents", a.auth(R, a.apiIncidents))
	mux.HandleFunc("POST /api/alerts/{id}/incident", a.auth(A, a.apiAlertIncident))
	mux.HandleFunc("GET /api/pages", a.auth(R, a.apiPages))
	mux.HandleFunc("POST /api/pages", a.auth(D, a.apiPageSave))
	mux.HandleFunc("PUT /api/pages/{id}", a.auth(D, a.apiPageSave))
	mux.HandleFunc("DELETE /api/pages/{id}", a.auth(D, a.apiPageDelete))
	mux.HandleFunc("POST /api/pages/{id}/scan", a.auth(A, a.apiPageScan))
	mux.HandleFunc("POST /api/pages/{id}/script", a.auth(A, a.apiPageScript))
	mux.HandleFunc("POST /api/pages/{id}/runtime", a.auth(A, a.apiPageRuntime))
	mux.HandleFunc("POST /api/pages/{id}/origin", a.auth(A, a.apiPageOrigin))
	mux.HandleFunc("GET /api/collectors", a.auth(R, a.apiCollectors))
	mux.HandleFunc("POST /guard/{token}", a.guardReport)
	mux.HandleFunc("GET /guard.js", a.serveGuard)
	// Browser CSP violation reports (public, token-scoped, rate-limited): the
	// only path that must be exposed to the Internet through the reverse proxy.
	mux.HandleFunc("POST /csp/{token}", a.cspReport)
	mux.HandleFunc("OPTIONS /csp/{token}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /api/approvals/{id}/decide", a.auth(D, a.apiApprovalDecide))

	// --- console SPA
	sub, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(sub))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, 404, map[string]any{"error": "introuvable"})
			return
		}
		if r.URL.Path != "/" {
			if _, err := fs.Stat(sub, strings.TrimPrefix(r.URL.Path, "/")); err != nil {
				r.URL.Path = "/"
			}
		}
		if r.URL.Path == "/" {
			w.Header().Set("Cache-Control", "no-store")
		}
		files.ServeHTTP(w, r)
	})
	a.mux = mux
	return a.securityHeaders(mux)
}

func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		// the console page may be framed by itself only for the live preview of
		// the white-label editor (/?wlpreview); everything else is never framed
		frame, xfo := "'none'", "DENY"
		if r.URL.Path == "/" && r.URL.Query().Has("wlpreview") {
			frame, xfo = "'self'", "SAMEORIGIN"
		}
		h.Set("X-Frame-Options", xfo)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// cross-origin isolation: the console loads only its own resources.
		// guard.js is the exception: the bank's payment pages load it from
		// their own origin, so it must stay embeddable cross-origin.
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Embedder-Policy", "require-corp")
		corp := "same-origin"
		if r.URL.Path == "/guard.js" {
			corp = "cross-origin"
		}
		h.Set("Cross-Origin-Resource-Policy", corp)
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-src 'self'; frame-ancestors "+frame+"; base-uri 'none'; form-action 'self'")
		if !a.Cfg.DevInsecure {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func actor(r *http.Request) string {
	if u := userFrom(r); u != nil {
		return u.Username
	}
	return "?"
}

func qInt(r *http.Request, k string, d int) int {
	if v, err := strconv.Atoi(r.URL.Query().Get(k)); err == nil {
		return v
	}
	return d
}

func bad(w http.ResponseWriter, msg string) { writeJSON(w, 400, map[string]any{"error": msg}) }
func notFound(w http.ResponseWriter)        { writeJSON(w, 404, map[string]any{"error": "introuvable"}) }

// ---------------------------------------------------------------- stream

func (a *App) apiStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	c := a.hub.Subscribe()
	defer a.hub.Unsubscribe(c)
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	fmt.Fprint(w, ": ok\n\n")
	fl.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-c:
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		case <-tick.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

// ---------------------------------------------------------------- dashboard

// HostView is the console representation of a host: credential hashes are
// never exposed outside the server.
type HostView struct {
	Host
	NodeKeyHash    string `json:"node_key_hash,omitempty"`
	RelayTokenHash string `json:"relay_token_hash,omitempty"`
	Inventory      bool   `json:"inventory"`
}

func viewHost(h *Host) HostView {
	return HostView{Host: *h, Inventory: h.NodeKeyHash != ""}
}

func hostOnline(h *Host) bool { return time.Since(h.LastSeen) < 3*time.Minute }

func (a *App) apiDashboard(w http.ResponseWriter, r *http.Request) {
	s := a.Store
	now := time.Now().UTC()
	day := now.Add(-24 * time.Hour)
	week := now.Add(-7 * 24 * time.Hour)
	evs := s.EventsCopy(func(e *Event) bool { return e.TS.After(week) }, 0)

	type bucket struct {
		T                        time.Time `json:"t"`
		Authorized, Unauthorized int
		Alerts                   int
	}
	buckets := make([]map[string]any, 24)
	start := now.Truncate(time.Hour).Add(-23 * time.Hour)
	for i := range buckets {
		buckets[i] = map[string]any{"t": start.Add(time.Duration(i) * time.Hour), "authorized": 0, "unauthorized": 0, "blocked": 0}
	}
	var ev24, unauth24, auth24, blocked24 int
	topPaths, cats, mitre, actions, sources := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	heat := map[string]map[int]int{} // category -> criticality -> count
	for _, e := range evs {
		if !e.Authorized && e.Action != "read" {
			topPaths[e.Path]++
		}
		for _, m := range e.Mitre {
			mitre[m]++
		}
		if e.TS.After(day) {
			ev24++
			cats[e.Category]++
			actions[e.Action]++
			for _, src := range strings.Split(e.Source, "+") {
				sources[src]++
			}
			if heat[e.Category] == nil {
				heat[e.Category] = map[int]int{}
			}
			heat[e.Category][e.Criticality]++
			idx := int(e.TS.Sub(start) / time.Hour)
			if idx >= 0 && idx < 24 {
				k := "unauthorized"
				if e.Authorized {
					k = "authorized"
				}
				buckets[idx][k] = buckets[idx][k].(int) + 1
				if e.Blocked {
					buckets[idx]["blocked"] = buckets[idx]["blocked"].(int) + 1
				}
			}
			if e.Authorized {
				auth24++
			} else {
				unauth24++
			}
			if e.Blocked {
				blocked24++
			}
		}
	}

	s.mu.RLock()
	var hostsTotal, online, realtime, critHosts int
	hostRisk := map[string]int{}
	for _, h := range s.Hosts {
		hostsTotal++
		if hostOnline(h) || time.Since(h.RealtimeLastSeen) < 3*time.Minute {
			online++
		}
		if h.RealtimeSensor {
			realtime++
		}
		if h.Criticality >= 3 {
			critHosts++
		}
	}
	open := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	var openTotal int
	var ackSum, resSum time.Duration
	var ackN, resN, slaOK, slaN int
	var recent []*Alert
	for _, al := range s.Alerts {
		if al.Status == "new" || al.Status == "acknowledged" || al.Status == "investigating" {
			open[al.Severity]++
			openTotal++
			hostRisk[al.Hostname] += al.Risk
		}
		if al.CreatedAt.After(now.AddDate(0, 0, -30)) {
			if !al.AckAt.IsZero() {
				ackSum += al.AckAt.Sub(al.CreatedAt)
				ackN++
				slaN++
				sla := map[string]time.Duration{"critical": 15 * time.Minute, "high": time.Hour, "medium": 4 * time.Hour, "low": 24 * time.Hour}[al.Severity]
				if al.AckAt.Sub(al.CreatedAt) <= sla {
					slaOK++
				}
			}
			if !al.ResolvedAt.IsZero() {
				resSum += al.ResolvedAt.Sub(al.CreatedAt)
				resN++
			}
		}
		recent = append(recent, al)
	}
	sort.Slice(recent, func(i, j int) bool { return recent[i].UpdatedAt.After(recent[j].UpdatedAt) })
	if len(recent) > 8 {
		recent = recent[:8]
	}
	signedHosts := map[string]bool{}
	var signed, drift int
	for _, b := range s.Baselines {
		if b.Status == "signed" {
			signed++
			signedHosts[b.HostID] = true
			drift += len(b.Drift)
		}
	}
	changesActive := 0
	for _, c := range s.Changes {
		if c.State == "approved" && a.changeActiveAt(c, now) {
			changesActive++
		}
	}
	pendingApprovals, healthOpen, pendingScripts, versions := 0, 0, 0, len(s.Versions)
	for _, ap := range s.Approvals {
		if ap.Status == "pending" {
			pendingApprovals++
		}
	}
	var deadlines []map[string]any
	for _, al := range s.Alerts {
		if al.Kind == "health" && (al.Status == "new" || al.Status == "acknowledged" || al.Status == "investigating") {
			healthOpen++
		}
		if inc := al.Incident; inc != nil && inc.Major && inc.FinalSentAt.IsZero() {
			stage, due := "Notification initiale", inc.InitialDue
			if !inc.InitialSentAt.IsZero() {
				stage, due = "Rapport intermédiaire", inc.IntermediateDue
			}
			if !inc.IntermediateSentAt.IsZero() {
				stage, due = "Rapport final", inc.FinalDue
			}
			deadlines = append(deadlines, map[string]any{"alert_id": al.ID, "seq": al.Seq, "title": al.Title, "stage": stage, "due": due})
		}
	}
	for _, pg := range s.Pages {
		for _, sc := range pg.Scripts {
			if sc.Status == "pending" && sc.Present {
				pendingScripts++
			}
		}
	}
	s.mu.RUnlock()

	pct := func(a, b int) int {
		if b == 0 {
			return 0
		}
		return a * 100 / b
	}
	coverage := pct(online, hostsTotal)
	baselineCov := pct(len(signedHosts), hostsTotal)
	sla := 100
	if slaN > 0 {
		sla = pct(slaOK, slaN)
	}
	auditOK := a.VerifyAudit().OK
	posture := (coverage*30 + baselineCov*25 + sla*25) / 100
	if auditOK {
		posture += 10
	}
	if open["critical"] == 0 {
		posture += 10
	}
	avg := func(d time.Duration, n int) float64 {
		if n == 0 {
			return 0
		}
		return (d / time.Duration(n)).Minutes()
	}
	writeJSON(w, 200, map[string]any{
		"kpi": map[string]any{
			"hosts": hostsTotal, "online": online, "realtime": realtime, "critical_hosts": critHosts,
			"events_24h": ev24, "unauthorized_24h": unauth24, "authorized_24h": auth24, "blocked_24h": blocked24,
			"alerts_open": openTotal, "alerts_by_severity": open, "baselines_signed": signed, "drift": drift,
			"mtta_min": avg(ackSum, ackN), "mttr_min": avg(resSum, resN), "sla_pct": sla, "coverage_pct": coverage,
			"baseline_coverage_pct": baselineCov, "audit_ok": auditOK, "posture": clamp(posture, 0, 100), "changes_active": changesActive,
			"pending_approvals": pendingApprovals, "health_open": healthOpen, "pending_scripts": pendingScripts, "versions": versions,
		},
		"deadlines": deadlines,
		"timeline":  buckets, "top_paths": topN(topPaths, 8), "categories": topN(cats, 10), "mitre": topN(mitre, 10),
		"actions": actions, "sources": sources, "top_hosts": topN(hostRisk, 6), "recent_alerts": recent, "heatmap": heat,
	})
}

func topN(m map[string]int, n int) []map[string]any {
	type kv struct {
		K string
		V int
	}
	var l []kv
	for k, v := range m {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].V > l[j].V || (l[i].V == l[j].V && l[i].K < l[j].K) })
	out := []map[string]any{}
	for i := 0; i < len(l) && i < n; i++ {
		out = append(out, map[string]any{"key": l[i].K, "count": l[i].V})
	}
	return out
}

// ---------------------------------------------------------------- events

func (a *App) apiEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	text := strings.ToLower(q.Get("q"))
	host, sev, act, src, auth := q.Get("host"), q.Get("severity"), q.Get("action"), q.Get("source"), q.Get("authorized")
	var since time.Time
	if h := qInt(r, "hours", 0); h > 0 {
		since = time.Now().Add(-time.Duration(h) * time.Hour)
	}
	limit := clamp(qInt(r, "limit", 300), 1, 5000)
	// date range (YYYY-MM-DD or RFC 3339): the search then goes into the archive
	day := func(v string, end bool) time.Time {
		if v == "" {
			return time.Time{}
		}
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t
		}
		if t, err := time.ParseInLocation("2006-01-02", v, a.loc); err == nil {
			if end {
				return t.Add(24*time.Hour - time.Nanosecond)
			}
			return t
		}
		return time.Time{}
	}
	from, to := day(q.Get("from"), false), day(q.Get("to"), true)
	if from.IsZero() {
		from = since
	}
	scope := userScope(r)
	out := a.Store.Search(EventQuery{From: from, To: to, HostID: host, Action: act, Text: text, Limit: limit, Filter: func(e *Event) bool {
		if !scope.has(e.Group) {
			return false
		}
		if host != "" && e.HostID != host {
			return false
		}
		if sev != "" && e.Severity != sev {
			return false
		}
		if act != "" && e.Action != act {
			return false
		}
		if src != "" && !strings.Contains(e.Source, src) {
			return false
		}
		if auth == "true" && !e.Authorized || auth == "false" && e.Authorized {
			return false
		}
		if !since.IsZero() && e.TS.Before(since) {
			return false
		}
		return true
	}})
	if q.Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="evenements-fim.csv"`)
		w.Write([]byte("\xef\xbb\xbfhorodatage;hote;groupe;chemin;action;categorie;criticite;processus;utilisateur;sha256;autorise;changement;risque;severite;mitre;source\n"))
		for _, e := range out {
			fmt.Fprintf(w, "%s;%s;%s;%s;%s;%s;%d;%s;%s;%s;%v;%s;%d;%s;%s;%s\n", e.TS.Format(time.RFC3339), csvc(e.Hostname), csvc(e.Group), csvc(e.Path), e.Action,
				csvc(e.Category), e.Criticality, csvc(e.Process), csvc(e.User), e.SHA256, e.Authorized, csvc(e.ChangeRef), e.Risk, e.Severity, strings.Join(e.Mitre, ","), e.Source)
		}
		a.Audit(actor(r), clientIP(r), "events.export", "csv", fmt.Sprintf("%d lignes", len(out)))
		return
	}
	writeJSON(w, 200, out)
}

func csvc(s string) string {
	s = strings.ReplaceAll(s, ";", ",")
	if strings.ContainsAny(s[:min(1, len(s))], "=+-@") {
		s = "'" + s // neutralise formula injection in spreadsheets
	}
	return s
}

func (a *App) apiEvent(w http.ResponseWriter, r *http.Request) {
	if e := a.Store.EventCopy(r.PathValue("id")); e != nil {
		writeJSON(w, 200, e)
		return
	}
	notFound(w)
}

// ---------------------------------------------------------------- alerts

func (a *App) apiAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	st, sev, text, host := q.Get("status"), q.Get("severity"), strings.ToLower(q.Get("q")), q.Get("host")
	scope := userScope(r)
	a.Store.mu.RLock()
	out := []*Alert{}
	for _, al := range a.Store.Alerts {
		if !scope.has(al.Group) {
			continue
		}
		if st == "open" && !(al.Status == "new" || al.Status == "acknowledged" || al.Status == "investigating") {
			continue
		}
		if st == "closed" && (al.Status == "new" || al.Status == "acknowledged" || al.Status == "investigating") {
			continue
		}
		if st != "" && st != "open" && st != "closed" && al.Status != st {
			continue
		}
		if sev != "" && al.Severity != sev {
			continue
		}
		if host != "" && al.HostID != host {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(al.Title+" "+al.Path+" "+al.Hostname+" "+strings.Join(al.Mitre, " ")+" "+fmt.Sprint(al.Seq)), text) {
			continue
		}
		out = append(out, al)
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	if len(out) > 1000 {
		out = out[:1000]
	}
	writeJSON(w, 200, out)
}

func (a *App) apiAlert(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	al := a.Store.Alerts[r.PathValue("id")]
	var h *Host
	var inv []*DistQuery
	if al != nil {
		h = a.Store.Hosts[al.HostID]
		for _, id := range al.Investigate {
			if q := a.Store.Queries[id]; q != nil {
				inv = append(inv, q)
			}
		}
	}
	var carves []*Carve
	for _, c := range a.Store.Carves {
		if al != nil && c.Path == al.Path && c.HostID == al.HostID {
			carves = append(carves, c)
		}
	}
	if al == nil {
		a.Store.mu.RUnlock()
		notFound(w)
		return
	}
	var evs []Event
	for i := len(al.EventIDs) - 1; i >= 0 && len(evs) < 200; i-- {
		if e := a.Store.EventByID(al.EventIDs[i]); e != nil {
			evs = append(evs, *e)
		}
	}
	var hvw any
	if h != nil {
		hvw = viewHost(h)
	}
	body, _ := json.Marshal(map[string]any{"alert": al, "events": evs, "host": hvw, "investigations": inv, "carves": carves, "ai": a.Settings().LLMEndpoint != ""})
	a.Store.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(body)
}

var validStatus = map[string]bool{"new": true, "acknowledged": true, "investigating": true, "resolved": true, "false_positive": true, "authorized": true}

func (a *App) setAlertStatus(al *Alert, status, resolution, who string) {
	now := time.Now().UTC()
	if al.AckAt.IsZero() && status != "new" {
		al.AckAt = now
	}
	if status == "resolved" || status == "false_positive" || status == "authorized" {
		al.ResolvedAt = now
		al.Resolution = resolution
	} else {
		al.ResolvedAt = time.Time{}
	}
	al.Notes = append(al.Notes, Note{TS: now, Author: who, Text: "Statut → " + status + ifs(resolution != "", " : "+resolution)})
	al.Status, al.UpdatedAt = status, now
}

func ifs(c bool, s string) string {
	if c {
		return s
	}
	return ""
}

func (a *App) apiAlertStatus(w http.ResponseWriter, r *http.Request) {
	var req struct{ Status, Resolution, Ticket string }
	if readJSON(r, &req) != nil || !validStatus[req.Status] {
		bad(w, "statut invalide")
		return
	}
	a.Store.mu.Lock()
	al := a.Store.Alerts[r.PathValue("id")]
	if al == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	a.setAlertStatus(al, req.Status, req.Resolution, actor(r))
	if req.Ticket != "" {
		al.TicketRef = req.Ticket
	}
	a.Store.Put("alerts", al.ID, al)
	a.Store.mu.Unlock()
	a.hub.Publish("alert", al)
	a.Audit(actor(r), clientIP(r), "alert.status", fmt.Sprintf("#%d", al.Seq), req.Status+" "+req.Resolution)
	writeJSON(w, 200, al)
}

func (a *App) apiAlertsBulk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs        []string `json:"ids"`
		Status     string   `json:"status"`
		Resolution string   `json:"resolution"`
	}
	if readJSON(r, &req) != nil || !validStatus[req.Status] {
		bad(w, "requête invalide")
		return
	}
	a.Store.mu.Lock()
	n := 0
	for _, id := range req.IDs {
		if al := a.Store.Alerts[id]; al != nil {
			a.setAlertStatus(al, req.Status, req.Resolution, actor(r))
			a.Store.Put("alerts", al.ID, al)
			a.hub.Publish("alert", al)
			n++
		}
	}
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "alert.bulk", fmt.Sprintf("%d alertes", n), req.Status)
	writeJSON(w, 200, map[string]any{"updated": n})
}

func (a *App) apiAlertAssign(w http.ResponseWriter, r *http.Request) {
	var req struct{ Assignee string }
	readJSON(r, &req)
	a.Store.mu.Lock()
	al := a.Store.Alerts[r.PathValue("id")]
	if al == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	al.Assignee, al.UpdatedAt = req.Assignee, time.Now().UTC()
	if al.Status == "new" {
		a.setAlertStatus(al, "acknowledged", "", actor(r))
	}
	a.Store.Put("alerts", al.ID, al)
	a.Store.mu.Unlock()
	a.hub.Publish("alert", al)
	a.Audit(actor(r), clientIP(r), "alert.assign", fmt.Sprintf("#%d", al.Seq), req.Assignee)
	writeJSON(w, 200, al)
}

func (a *App) apiAlertNote(w http.ResponseWriter, r *http.Request) {
	var req struct{ Text string }
	if readJSON(r, &req) != nil || strings.TrimSpace(req.Text) == "" {
		bad(w, "note vide")
		return
	}
	a.Store.mu.Lock()
	al := a.Store.Alerts[r.PathValue("id")]
	if al == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	al.Notes = append(al.Notes, Note{TS: time.Now().UTC(), Author: actor(r), Text: strings.TrimSpace(req.Text)})
	al.UpdatedAt = time.Now().UTC()
	a.Store.Put("alerts", al.ID, al)
	a.Store.mu.Unlock()
	a.hub.Publish("alert", al)
	writeJSON(w, 200, al)
}

func (a *App) apiAlertReanalyze(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	al := a.Store.Alerts[r.PathValue("id")]
	if al == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if al.Kind != "health" {
		al.Analysis = a.analyze(al, a.Store.Hosts[al.HostID])
	}
	a.Store.Put("alerts", al.ID, al)
	a.Store.mu.Unlock()
	if a.Settings().LLMEndpoint != "" {
		go a.enrichWithLLM(al.ID)
	}
	writeJSON(w, 200, al)
}

func (a *App) apiAlertInvestigate(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	al := a.Store.Alerts[r.PathValue("id")]
	if al != nil {
		al.Investigate = nil
	}
	a.Store.mu.Unlock()
	if al == nil {
		notFound(w)
		return
	}
	a.autoInvestigate(al)
	a.Audit(actor(r), clientIP(r), "alert.investigate", fmt.Sprintf("#%d", al.Seq), al.Hostname)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiAlertCollect(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	al := a.Store.Alerts[r.PathValue("id")]
	if al == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	h := a.Store.Hosts[al.HostID]
	if h == nil || h.NodeKeyHash == "" || strings.HasPrefix(al.Path, "HKEY_") {
		a.Store.mu.Unlock()
		bad(w, "collecte impossible pour cette alerte")
		return
	}
	q := &DistQuery{ID: newID("dq"), HostID: h.ID, SQL: "SELECT * FROM carves WHERE carve = 1 AND path = " + sqlQuote(al.Path) + ";",
		Purpose: "carve", RefID: al.ID, Label: "Collecte " + al.Path, CreatedAt: time.Now().UTC(), CreatedBy: actor(r), Status: "pending"}
	c := &Carve{ID: newID("crv"), RequestID: q.ID, HostID: h.ID, Hostname: h.Hostname, Path: al.Path, Status: "pending", CreatedAt: time.Now().UTC(), CreatedBy: actor(r)}
	a.Store.Queries[q.ID], a.Store.Carves[c.ID] = q, c
	a.Store.Put("queries", q.ID, q)
	a.Store.Put("carves", c.ID, c)
	al.Notes = append(al.Notes, Note{TS: time.Now().UTC(), Author: actor(r), Text: "Collecte du fichier demandée (" + c.ID + ")."})
	a.Store.Put("alerts", al.ID, al)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "carve.request", h.Hostname, al.Path)
	writeJSON(w, 200, c)
}

// ---------------------------------------------------------------- hosts

func (a *App) apiHosts(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	type hv struct {
		HostView
		Online     bool `json:"online"`
		OpenAlerts int  `json:"open_alerts"`
		Baselines  int  `json:"baselines"`
	}
	open, bsl := map[string]int{}, map[string]int{}
	for _, al := range a.Store.Alerts {
		if al.Status == "new" || al.Status == "acknowledged" || al.Status == "investigating" {
			open[al.HostID]++
		}
	}
	for _, b := range a.Store.Baselines {
		if b.Status == "signed" {
			bsl[b.HostID]++
		}
	}
	out := []hv{}
	scope := userScope(r)
	for _, h := range a.Store.Hosts {
		if !scope.has(h.Group) {
			continue
		}
		out = append(out, hv{viewHost(h), hostOnline(h) || time.Since(h.RealtimeLastSeen) < 3*time.Minute, open[h.ID], bsl[h.ID]})
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Hostname) < strings.ToLower(out[j].Hostname) })
	writeJSON(w, 200, out)
}

func (a *App) apiHost(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	h := a.Store.Hosts[r.PathValue("id")]
	var profiles []*Profile
	var cfg map[string]any
	if h != nil {
		profiles = a.profilesFor(h)
		cfg = a.osqueryConfig(h)
	}
	a.Store.mu.RUnlock()
	if h == nil {
		notFound(w)
		return
	}
	writeJSON(w, 200, map[string]any{"host": viewHost(h), "online": hostOnline(h), "profiles": profiles, "agent_config": cfg})
}

func (a *App) apiHostUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Group       *string   `json:"group"`
		Tags        *[]string `json:"tags"`
		Criticality *int      `json:"criticality"`
		Owner       *string   `json:"owner"`
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	a.Store.mu.Lock()
	h := a.Store.Hosts[r.PathValue("id")]
	if h == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if req.Group != nil {
		h.Group = strings.TrimSpace(*req.Group)
	}
	if req.Tags != nil {
		h.Tags = *req.Tags
	}
	if req.Criticality != nil {
		h.Criticality = clamp(*req.Criticality, 1, 4)
	}
	if req.Owner != nil {
		h.Owner = *req.Owner
	}
	a.Store.Put("hosts", h.ID, h)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "host.update", h.Hostname, fmt.Sprintf("groupe=%s criticité=%d", h.Group, h.Criticality))
	writeJSON(w, 200, viewHost(h))
}

func (a *App) apiHostDelete(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	h := a.Store.Hosts[r.PathValue("id")]
	if h == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "host.delete", "Révocation de l'agent de « "+h.Hostname+" » (fin de surveillance)", nil)
		return
	}
	delete(a.Store.nodeKeys, h.NodeKeyHash)
	delete(a.Store.Hosts, h.ID)
	a.Store.Del("hosts", h.ID)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "host.delete", h.Hostname, "agent révoqué")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiHostPolicy(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	h := a.Store.Hosts[r.PathValue("id")]
	pol := ""
	if h != nil {
		pol = a.TetragonPolicy(h)
	}
	a.Store.mu.RUnlock()
	if h == nil {
		notFound(w)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(pol))
}

func (a *App) apiGroups(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	g := map[string]int{}
	for _, s := range a.Store.Secrets {
		if !s.Revoked {
			g[s.Group] += 0
		}
	}
	for _, h := range a.Store.Hosts {
		g[h.Group]++
	}
	a.Store.mu.RUnlock()
	writeJSON(w, 200, g)
}

// ---------------------------------------------------------------- profiles

func (a *App) apiProfiles(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []*Profile{}
	for _, p := range a.Store.Profiles {
		out = append(out, p)
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, 200, out)
}

func (a *App) apiProfileSave(w http.ResponseWriter, r *http.Request) {
	var p Profile
	if readJSON(r, &p) != nil || strings.TrimSpace(p.Name) == "" {
		bad(w, "nom requis")
		return
	}
	if p.Platform != "linux" && p.Platform != "windows" && p.Platform != "darwin" {
		bad(w, "plateforme invalide")
		return
	}
	for i, ps := range p.Paths {
		if strings.TrimSpace(ps.Path) == "" {
			bad(w, "chemin vide")
			return
		}
		p.Paths[i].Criticality = clamp(ps.Criticality, 1, 4)
		if ps.Category == "" {
			p.Paths[i].Category = "Personnalisé"
		}
	}
	if len(p.Groups) == 0 {
		p.Groups = []string{"*"}
	}
	var invs []DirInventory
	for _, inv := range p.Inventories {
		inv.Dir = strings.TrimRight(strings.TrimSpace(inv.Dir), `/\`)
		if inv.Dir == "" {
			continue
		}
		if strings.ContainsAny(inv.Dir, "%*?'") {
			bad(w, "inventaire : le répertoire doit être un chemin exact ("+inv.Dir+")")
			return
		}
		inv.Allowed, inv.Required = cleanList(inv.Allowed, 500), cleanList(inv.Required, 200)
		invs = append(invs, inv)
	}
	p.Inventories = invs
	id := r.PathValue("id")
	a.Store.mu.Lock()
	if id != "" {
		old := a.Store.Profiles[id]
		if old == nil {
			a.Store.mu.Unlock()
			notFound(w)
			return
		}
		weaken := (old.Enabled && !p.Enabled) || len(p.Paths) < len(old.Paths) || len(p.Excludes) > len(old.Excludes) ||
			(old.Realtime && !p.Realtime) || (old.Enforce && !p.Enforce) || inventoriesWeakened(old.Inventories, p.Inventories)
		if weaken && a.needsFourEyes(r) {
			a.Store.mu.Unlock()
			a.fileApproval(w, r, "profile.weaken", "Réduction de la surveillance du profil « "+old.Name+" »", p)
			return
		}
		p.Builtin = old.Builtin
	} else {
		id = newID("prf")
	}
	p.ID, p.UpdatedAt = id, time.Now().UTC()
	a.Store.Profiles[id] = &p
	a.Store.Put("profiles", id, &p)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "profile.save", p.Name, fmt.Sprintf("%d chemins, temps réel=%v, blocage=%v", len(p.Paths), p.Realtime, p.Enforce))
	writeJSON(w, 200, p)
}

func (a *App) apiProfileDelete(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	p := a.Store.Profiles[r.PathValue("id")]
	if p == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "profile.delete", "Suppression du profil « "+p.Name+" »", nil)
		return
	}
	delete(a.Store.Profiles, p.ID)
	a.Store.Del("profiles", p.ID)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "profile.delete", p.Name, "")
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------------------------------------------------------------- rules

func (a *App) apiRules(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []*Rule{}
	for _, x := range a.Store.Rules {
		out = append(out, x)
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, 200, out)
}

func (a *App) apiRuleSave(w http.ResponseWriter, r *http.Request) {
	var x Rule
	if readJSON(r, &x) != nil || strings.TrimSpace(x.Name) == "" {
		bad(w, "nom requis")
		return
	}
	if x.Effect != "adjust" && x.Effect != "escalate" && x.Effect != "suppress" {
		bad(w, "effet invalide")
		return
	}
	if x.Match.Path == "" && x.Match.Process == "" && x.Match.User == "" && x.Match.Source == "" {
		bad(w, "au moins un critère (chemin, processus, utilisateur, source) est requis")
		return
	}
	x.RiskBoost = clamp(x.RiskBoost, -100, 100)
	id := r.PathValue("id")
	a.Store.mu.Lock()
	var old *Rule
	if id != "" {
		old = a.Store.Rules[id]
		if old == nil {
			a.Store.mu.Unlock()
			notFound(w)
			return
		}
		x.Builtin, x.Hits = old.Builtin, old.Hits
	} else {
		id = newID("rul")
	}
	weaken := (x.Effect == "suppress" && x.Enabled && (old == nil || old.Effect != "suppress" || !old.Enabled || old.Match != x.Match)) ||
		(old != nil && old.Enabled && !x.Enabled) || (old != nil && old.Effect == "escalate" && x.Effect != "escalate")
	if weaken && a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "rule.weaken", "Règle « "+x.Name+" » : suppression d'événements ou désactivation", x)
		return
	}
	x.ID, x.UpdatedAt = id, time.Now().UTC()
	a.Store.Rules[id] = &x
	a.Store.Put("rules", id, &x)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "rule.save", x.Name, x.Effect)
	writeJSON(w, 200, x)
}

func (a *App) apiRuleDelete(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	x := a.Store.Rules[r.PathValue("id")]
	if x == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "rule.delete", "Suppression de la règle « "+x.Name+" »", nil)
		return
	}
	delete(a.Store.Rules, x.ID)
	a.Store.Del("rules", x.ID)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "rule.delete", x.Name, "")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiRuleTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Match RuleMatch `json:"match"`
		Event Event     `json:"event"`
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	rule := &Rule{Match: req.Match}
	hits := 0
	samples := []string{}
	for _, e := range a.Store.EventsCopy(nil, 20000) {
		if ruleMatches(rule, e) {
			hits++
			if len(samples) < 10 {
				samples = append(samples, e.Hostname+" "+e.Path)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"match_event": req.Event.Path != "" && ruleMatches(rule, &req.Event), "history_hits": hits, "samples": samples})
}

// ---------------------------------------------------------------- changes

func (a *App) apiChanges(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []*Change{}
	for _, c := range a.Store.Changes {
		out = append(out, c)
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Start.After(out[j].Start) })
	writeJSON(w, 200, out)
}

func (a *App) saveChange(c *Change, id string) (*Change, error) {
	if strings.TrimSpace(c.Ref) == "" || c.End.Before(c.Start) || c.Start.IsZero() {
		return nil, fmt.Errorf("référence et fenêtre (début < fin) obligatoires")
	}
	if c.State == "" {
		c.State = "pending"
	}
	a.Store.mu.Lock()
	if id == "" {
		for _, x := range a.Store.Changes {
			if x.Ref == c.Ref && x.Source == c.Source {
				id = x.ID
			}
		}
	}
	if id != "" {
		if old := a.Store.Changes[id]; old != nil {
			c.CreatedAt, c.Matched = old.CreatedAt, old.Matched
		}
	} else {
		id = newID("chg")
		c.CreatedAt = time.Now().UTC()
	}
	c.ID, c.UpdatedAt = id, time.Now().UTC()
	a.Store.Changes[id] = c
	a.Store.Put("changes", id, c)
	a.Store.mu.Unlock()
	ev, al := a.reconcileChange(c)
	if ev > 0 {
		a.Audit("system", "", "change.reconcile", c.Ref, fmt.Sprintf("%d événement(s) régularisé(s), %d alerte(s) close(s)", ev, al))
	}
	return c, nil
}

func (a *App) apiChangeSave(w http.ResponseWriter, r *http.Request) {
	var c Change
	if err := readJSON(r, &c); err != nil {
		bad(w, "requête invalide : "+err.Error())
		return
	}
	if c.Source == "" {
		c.Source = "manual"
	}
	if c.Source == "manual" && c.State == "approved" && a.needsFourEyes(r) {
		a.Store.mu.RLock()
		old := a.Store.Changes[r.PathValue("id")]
		wasApproved := old != nil && old.State == "approved" && old.Hosts == c.Hosts && old.Paths == c.Paths && old.Start.Equal(c.Start) && old.End.Equal(c.End) && old.Recurrence == c.Recurrence
		a.Store.mu.RUnlock()
		if !wasApproved {
			a.fileApproval(w, r, "change.approve", "Approbation manuelle du changement "+c.Ref+" ("+nz(c.Hosts, "*")+" · "+nz(c.Paths, "tous chemins")+")", c)
			return
		}
	}
	out, err := a.saveChange(&c, r.PathValue("id"))
	if err != nil {
		bad(w, err.Error())
		return
	}
	a.Audit(actor(r), clientIP(r), "change.save", out.Ref, out.State+" "+out.Hosts+" "+out.Paths)
	writeJSON(w, 200, out)
}

func (a *App) apiChangeDelete(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	c := a.Store.Changes[r.PathValue("id")]
	if c == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	delete(a.Store.Changes, c.ID)
	a.Store.Del("changes", c.ID)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "change.delete", c.Ref, "")
	writeJSON(w, 200, map[string]any{"ok": true})
}

var dateLayouts = []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04", "02/01/2006 15:04", "2006-01-02"}

func parseDate(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, l := range dateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func mapState(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case strings.Contains(s, "reject") || strings.Contains(s, "refus") || strings.Contains(s, "cancel") || strings.Contains(s, "annul"):
		return "rejected"
	case strings.Contains(s, "closed") || strings.Contains(s, "clos") || strings.Contains(s, "done") || strings.Contains(s, "termin"):
		return "closed"
	case strings.Contains(s, "approv") || strings.Contains(s, "scheduled") || strings.Contains(s, "implement") || strings.Contains(s, "planifi") || strings.Contains(s, "in progress") || strings.Contains(s, "en cours"):
		return "approved"
	}
	return "pending"
}

func descField(desc, key string) string {
	for _, l := range strings.Split(desc, "\n") {
		l = strings.TrimSpace(l)
		if i := strings.Index(l, ":"); i > 0 && strings.EqualFold(strings.TrimSpace(l[:i]), key) {
			return strings.TrimSpace(l[i+1:])
		}
	}
	return ""
}

// itsmWebhook ingests change requests from ServiceNow or Jira.
func (a *App) itsmWebhook(w http.ResponseWriter, r *http.Request) {
	tok := r.Header.Get("X-SAF-Token")
	if tok == "" {
		tok = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	if tok == "" || !constEq(tok, a.Settings().ITSMToken) {
		writeJSON(w, 401, map[string]any{"error": "jeton ITSM invalide"})
		return
	}
	sys := r.PathValue("system")
	var raw map[string]any
	if readJSON(r, &raw) != nil {
		bad(w, "json invalide")
		return
	}
	c := &Change{Source: sys}
	switch sys {
	case "servicenow":
		// Business Rule / Flow Designer "REST step" sending change_request fields.
		c.Ref = str(raw["number"])
		c.Title = str(raw["short_description"])
		c.Description = str(raw["description"])
		c.Requester, c.Approver = str(raw["requested_by"]), str(raw["approved_by"])
		st := str(raw["approval"])
		if st == "" || st == "not requested" {
			st = str(raw["state"])
		}
		c.State = mapState(st)
		c.Start, c.End = parseDate(str(raw["start_date"])), parseDate(str(raw["end_date"]))
		c.Hosts = nz(str(raw["u_fim_hosts"]), str(raw["cmdb_ci"]))
		c.Paths = str(raw["u_fim_paths"])
		c.Link = str(raw["link"])
	case "jira":
		issue := m(raw["issue"])
		if len(issue) == 0 {
			issue = raw
		}
		f := m(issue["fields"])
		c.Ref = nz(str(issue["key"]), str(raw["key"]))
		c.Title = nz(str(f["summary"]), str(raw["summary"]))
		desc := nz(str(f["description"]), str(raw["description"]))
		c.Description = desc
		c.State = mapState(nz(str(m(f["status"])["name"]), str(raw["status"])))
		c.Requester = nz(str(m(f["reporter"])["displayName"]), str(raw["reporter"]))
		c.Approver = str(raw["approver"])
		c.Start = parseDate(nz(str(raw["start"]), descField(desc, "start")))
		c.End = parseDate(nz(str(raw["end"]), nz(descField(desc, "end"), str(f["duedate"]))))
		c.Hosts = nz(str(raw["hosts"]), descField(desc, "hosts"))
		c.Paths = nz(str(raw["paths"]), descField(desc, "paths"))
		c.Link = str(issue["self"])
	default:
		notFound(w)
		return
	}
	if c.End.IsZero() && !c.Start.IsZero() {
		c.End = c.Start.Add(4 * time.Hour)
	}
	out, err := a.saveChange(c, "")
	if err != nil {
		bad(w, err.Error())
		return
	}
	a.Audit("itsm:"+sys, clientIP(r), "change.sync", out.Ref, out.State)
	writeJSON(w, 200, map[string]any{"id": out.ID, "state": out.State})
}

// ---------------------------------------------------------------- baselines

func (a *App) apiBaselines(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []map[string]any{}
	for _, b := range a.Store.Baselines {
		out = append(out, b.summary())
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i]["created_at"].(time.Time).After(out[j]["created_at"].(time.Time)) })
	writeJSON(w, 200, out)
}

func (a *App) apiBaselineCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		HostIDs   []string `json:"host_ids"`
		ProfileID string   `json:"profile_id"`
		Name      string   `json:"name"`
	}
	if readJSON(r, &req) != nil || len(req.HostIDs) == 0 {
		bad(w, "hôte(s) et profil requis")
		return
	}
	var created []string
	var errs []string
	for _, hid := range req.HostIDs {
		b, err := a.CreateBaseline(hid, req.ProfileID, req.Name, actor(r))
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		created = append(created, b.ID)
		a.Audit(actor(r), clientIP(r), "baseline.create", b.Hostname, b.Name)
	}
	writeJSON(w, 200, map[string]any{"created": created, "errors": uniq(errs)})
}

func (a *App) apiBaseline(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	b := a.Store.Baselines[r.PathValue("id")]
	a.Store.mu.RUnlock()
	if b == nil {
		notFound(w)
		return
	}
	ok, msg := a.VerifyBaseline(b)
	a.Store.mu.RLock()
	var chain []map[string]any
	for cur := b; cur != nil && len(chain) < 50; cur = a.Store.Baselines[cur.ParentID] {
		chain = append(chain, map[string]any{"id": cur.ID, "version": cur.Version, "created_at": cur.CreatedAt, "created_by": cur.CreatedBy,
			"manifest_sha256": cur.ManifestSHA256, "parent_sha256": cur.ParentSHA256, "promotions": cur.Promotions})
		if cur.ParentID == "" {
			break
		}
	}
	a.Store.mu.RUnlock()
	writeJSON(w, 200, map[string]any{"baseline": b.summary(), "items": b.Items, "drift": b.Drift, "signature": b.Signature, "verified": ok,
		"verify_message": msg, "chain": chain, "pending_promote": b.PendingPromote})
}

func (a *App) apiBaselineCheck(w http.ResponseWriter, r *http.Request) {
	if err := a.CheckDrift(r.PathValue("id"), actor(r)); err != nil {
		bad(w, err.Error())
		return
	}
	a.Audit(actor(r), clientIP(r), "baseline.check", r.PathValue("id"), "")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiBaselinePromote(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Paths         []string `json:"paths"`
		Justification string   `json:"justification"`
		Ticket        string   `json:"ticket"`
	}
	if readJSON(r, &req) != nil || len(req.Paths) == 0 || strings.TrimSpace(req.Justification) == "" {
		bad(w, "chemins et justification obligatoires")
		return
	}
	a.Store.mu.Lock()
	b := a.Store.Baselines[r.PathValue("id")]
	if b == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "baseline.promote", fmt.Sprintf("Intégration de %d écart(s) dans la référence de %s : %s", len(req.Paths), b.Hostname, req.Justification), req)
		return
	}
	want := map[string]bool{}
	for _, p := range req.Paths {
		want[p] = true
	}
	var proms []Promotion
	for _, d := range b.Drift {
		if !want[d.Path] {
			continue
		}
		p := Promotion{Path: d.Path, Item: d.Current, Justification: req.Justification, Ticket: req.Ticket, By: actor(r), At: time.Now().UTC()}
		if d.Kind == "removed" {
			p.Item = nil
		} else if p.Item == nil {
			if d.After == "" || d.Kind == "metadata" {
				continue
			}
			p.Item = &BaselineItem{Path: d.Path, SHA256: d.After} // drift recorded by an older version
		}
		proms = append(proms, p)
	}
	nb, err := a.promote(b, proms, actor(r))
	a.Store.mu.Unlock()
	if err != nil {
		bad(w, err.Error())
		return
	}
	a.Audit(actor(r), clientIP(r), "baseline.promote", nb.Hostname, fmt.Sprintf("v%d — %d changement(s) — %s", nb.Version, len(proms), req.Justification))
	writeJSON(w, 200, nb.summary())
}

// apiAlertPromote accepts the alert's change into the signed baseline and closes it.
func (a *App) apiAlertPromote(w http.ResponseWriter, r *http.Request) {
	var req struct{ Justification, Ticket string }
	if readJSON(r, &req) != nil || strings.TrimSpace(req.Justification) == "" {
		bad(w, "justification obligatoire")
		return
	}
	a.Store.mu.Lock()
	al := a.Store.Alerts[r.PathValue("id")]
	if al == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	b := a.currentBaseline(al.HostID, al.Path)
	if b == nil {
		a.Store.mu.Unlock()
		bad(w, "aucune référence signée ne couvre ce fichier : capturez d'abord une référence")
		return
	}
	var last *Event
	for i := len(al.EventIDs) - 1; i >= 0 && last == nil; i-- {
		last = a.Store.EventByID(al.EventIDs[i])
	}
	if last == nil || (last.SHA256 == "" && last.Action != "deleted") {
		a.Store.mu.Unlock()
		bad(w, "empreinte actuelle inconnue : lancez un contrôle de dérive de la référence")
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "baseline.promote", fmt.Sprintf("Acceptation de %s dans la référence de %s (alerte #%d) : %s", al.Path, al.Hostname, al.Seq, req.Justification), req)
		return
	}
	p := Promotion{Path: al.Path, Justification: req.Justification, Ticket: req.Ticket, By: actor(r), At: time.Now().UTC()}
	if last.Action != "deleted" {
		p.Item = &BaselineItem{Path: al.Path, SHA256: strings.ToLower(last.SHA256), Size: last.Size, Mode: last.Mode, UID: last.UID, Mtime: last.TS.Unix()}
	}
	nb, err := a.promote(b, []Promotion{p}, actor(r))
	if err == nil {
		a.setAlertStatus(al, "authorized", "Accepté dans la référence v"+fmt.Sprint(nb.Version)+" : "+req.Justification, actor(r))
		if req.Ticket != "" {
			al.TicketRef = req.Ticket
		}
		a.Store.Put("alerts", al.ID, al)
	}
	a.Store.mu.Unlock()
	if err != nil {
		bad(w, err.Error())
		return
	}
	a.hub.Publish("alert", al)
	a.Audit(actor(r), clientIP(r), "baseline.promote", nb.Hostname, fmt.Sprintf("alerte #%d → référence v%d : %s", al.Seq, nb.Version, req.Justification))
	writeJSON(w, 200, map[string]any{"baseline": nb.summary(), "alert": al})
}

func (a *App) apiBaselineVerify(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	b := a.Store.Baselines[r.PathValue("id")]
	a.Store.mu.RUnlock()
	if b == nil {
		notFound(w)
		return
	}
	ok, msg := a.VerifyBaseline(b)
	writeJSON(w, 200, map[string]any{"verified": ok, "message": msg})
}

func (a *App) apiBaselineExport(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	b := a.Store.Baselines[r.PathValue("id")]
	a.Store.mu.RUnlock()
	if b == nil || b.Status != "signed" {
		notFound(w)
		return
	}
	z, err := a.ExportBaseline(b)
	if err != nil {
		bad(w, err.Error())
		return
	}
	a.Audit(actor(r), clientIP(r), "baseline.export", b.Hostname, b.ID)
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="reference-%s-%s.zip"`, b.Hostname, b.ID))
	w.Write(z)
}

// ---------------------------------------------------------------- live queries & carves

func (a *App) apiQueries(w http.ResponseWriter, r *http.Request) {
	purpose := r.URL.Query().Get("purpose")
	a.Store.mu.RLock()
	out := []map[string]any{}
	for _, q := range a.Store.Queries {
		if purpose != "" && q.Purpose != purpose {
			continue
		}
		hn := ""
		if h := a.Store.Hosts[q.HostID]; h != nil {
			hn = h.Hostname
		}
		out = append(out, map[string]any{"id": q.ID, "host_id": q.HostID, "hostname": hn, "sql": q.SQL, "purpose": q.Purpose, "label": q.Label,
			"status": q.Status, "created_at": q.CreatedAt, "created_by": q.CreatedBy, "done_at": q.DoneAt, "rows": len(q.Rows), "error": q.Error})
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i]["created_at"].(time.Time).After(out[j]["created_at"].(time.Time)) })
	if len(out) > 500 {
		out = out[:500]
	}
	writeJSON(w, 200, out)
}

func (a *App) apiQueryCreate(w http.ResponseWriter, r *http.Request) {
	if !a.Settings().LiveQuery {
		writeJSON(w, 403, map[string]any{"error": "requêtes en direct désactivées dans les paramètres"})
		return
	}
	var req struct {
		HostIDs []string `json:"host_ids"`
		SQL     string   `json:"sql"`
		Label   string   `json:"label"`
	}
	if readJSON(r, &req) != nil || strings.TrimSpace(req.SQL) == "" || len(req.HostIDs) == 0 {
		bad(w, "hôtes et requête SQL requis")
		return
	}
	low := strings.ToLower(strings.TrimSpace(req.SQL))
	if !strings.HasPrefix(low, "select") && !strings.HasPrefix(low, "with") {
		bad(w, "seules les requêtes SELECT sont autorisées")
		return
	}
	a.Store.mu.Lock()
	var ids []string
	for _, hid := range req.HostIDs {
		if a.Store.Hosts[hid] == nil {
			continue
		}
		q := &DistQuery{ID: newID("dq"), HostID: hid, SQL: req.SQL, Purpose: "live", Label: nz(req.Label, "Requête en direct"),
			CreatedAt: time.Now().UTC(), CreatedBy: actor(r), Status: "pending"}
		a.Store.Queries[q.ID] = q
		a.Store.Put("queries", q.ID, q)
		ids = append(ids, q.ID)
	}
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "query.live", fmt.Sprintf("%d hôte(s)", len(ids)), req.SQL)
	writeJSON(w, 200, map[string]any{"ids": ids})
}

func (a *App) apiQuery(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	q := a.Store.Queries[r.PathValue("id")]
	a.Store.mu.RUnlock()
	if q == nil {
		notFound(w)
		return
	}
	writeJSON(w, 200, q)
}

func (a *App) apiVersions(w http.ResponseWriter, r *http.Request) {
	host, path := r.URL.Query().Get("host"), r.URL.Query().Get("path")
	a.Store.mu.RLock()
	var out []*FileVersion
	if path != "" {
		out = a.versionHistory(host, path)
	} else {
		for _, v := range a.Store.Versions {
			if host == "" || v.HostID == host {
				out = append(out, v)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].CapturedAt.After(out[j].CapturedAt) })
		if len(out) > 500 {
			out = out[:500]
		}
	}
	a.Store.mu.RUnlock()
	if out == nil {
		out = []*FileVersion{}
	}
	writeJSON(w, 200, out)
}

func (a *App) apiVersion(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	v := a.Store.Versions[r.PathValue("id")]
	var hist []*FileVersion
	if v != nil {
		hist = a.versionHistory(v.HostID, v.Path)
	}
	a.Store.mu.RUnlock()
	if v == nil {
		notFound(w)
		return
	}
	p := a.versionPayload(v)
	p["history"] = hist
	a.Audit(actor(r), clientIP(r), "content.view", v.Hostname, v.Path)
	writeJSON(w, 200, p)
}

func (a *App) apiCarves(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []*Carve{}
	for _, c := range a.Store.Carves {
		out = append(out, c)
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	writeJSON(w, 200, out)
}

func (a *App) apiCarveDownload(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	c := a.Store.Carves[r.PathValue("id")]
	a.Store.mu.RUnlock()
	if c == nil || c.Status != "complete" {
		notFound(w)
		return
	}
	a.Audit(actor(r), clientIP(r), "carve.download", c.Hostname, c.Path)
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="collecte-%s-%s.tar"`, c.Hostname, c.ID))
	http.ServeFile(w, r, filepath.Join(a.Cfg.DataDir, "carves", c.ID+".tar"))
}

// ---------------------------------------------------------------- audit

func (a *App) apiAudit(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.AuditEntries(clamp(qInt(r, "limit", 500), 1, 10000), r.URL.Query().Get("q")))
}

func (a *App) apiAuditVerify(w http.ResponseWriter, r *http.Request) {
	v := a.VerifyAudit()
	a.Audit(actor(r), clientIP(r), "audit.verify", "", fmt.Sprintf("ok=%v entrées=%d", v.OK, v.Entries))
	writeJSON(w, 200, v)
}

func (a *App) apiAuditExport(w http.ResponseWriter, r *http.Request) {
	a.Audit(actor(r), clientIP(r), "audit.export", "", "")
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="journal-audit.jsonl"`)
	a.auditMu.Lock()
	defer a.auditMu.Unlock()
	http.ServeFile(w, r, filepath.Join(a.Cfg.DataDir, "audit.jsonl"))
}

// ---------------------------------------------------------------- settings, users, secrets

func (a *App) apiSettings(w http.ResponseWriter, r *http.Request) {
	st := *a.Settings()
	if st.LLMKey != "" {
		st.LLMKey = "••••••••"
	}
	if st.SSO.ClientSecret != "" {
		st.SSO.ClientSecret = "••••••••"
	}
	if st.Directory.BindPassword != "" {
		st.Directory.BindPassword = "••••••••"
	}
	st.Collectors = append([]Collector(nil), st.Collectors...)
	for i := range st.Collectors {
		st.Collectors[i].Token = "••••••••"
	}
	fe := a.fourEyesEffective()
	writeJSON(w, 200, map[string]any{"settings": st, "signing_key_fingerprint": a.signFP, "ca_sha256": a.caFP, "version": Version, "four_eyes_effective": fe, "sso_redirect_uri": a.ssoRedirectURI()})
}

func (a *App) apiSettingsSave(w http.ResponseWriter, r *http.Request) {
	var st Settings
	if readJSON(r, &st) != nil {
		bad(w, "requête invalide")
		return
	}
	cur := a.Settings()
	if st.LLMKey == "••••••••" {
		st.LLMKey = cur.LLMKey
	} else if st.LLMKey != "" {
		st.LLMKey = a.seal(st.LLMKey)
	}
	if st.AttestHours < 0 || st.AttestHours > 168 {
		bad(w, "attestation TPM : entre 0 et 168 heures")
		return
	}
	if err := validSigstoreSettings(&st); err != nil {
		bad(w, err.Error())
		return
	}
	if err := validTSAURL(st.TSAURL); err != nil {
		bad(w, err.Error())
		return
	}
	if strings.TrimSpace(st.TSACAPEM) != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(st.TSACAPEM)) {
		bad(w, "horodatage : certificat racine (PEM) illisible")
		return
	}
	if st.ContentLanguage != "" && st.ContentLanguage != "fr" && st.ContentLanguage != "en" {
		bad(w, "langue des contenus : fr ou en")
		return
	}
	if st.LLMProvider != "" && st.LLMProvider != "openai" && st.LLMProvider != "azure" {
		bad(w, "fournisseur IA invalide")
		return
	}
	if st.LLMEndpoint != "" {
		if u, err := url.Parse(st.LLMEndpoint); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			bad(w, "IA : URL du serveur d'inférence invalide")
			return
		}
	}
	if st.LLMMinSeverity != "" && sevRank(st.LLMMinSeverity) == 0 {
		bad(w, "IA : seuil de sévérité invalide")
		return
	}
	if st.ArchiveCompressDays < 0 || st.ArchiveCompressDays > 365 {
		bad(w, "compression des segments : entre 1 et 365 jours")
		return
	}
	if st.ITSMToken == "" {
		st.ITSMToken = cur.ITSMToken
	}
	if len(st.ITSMToken) < 16 {
		bad(w, "jeton ITSM : 16 caractères minimum")
		return
	}
	st.RiskThreshold = clamp(st.RiskThreshold, 1, 100)
	st.BusinessStart, st.BusinessEnd = clamp(st.BusinessStart, 0, 23), clamp(st.BusinessEnd, 1, 24)
	st.AggregateMins = clamp(st.AggregateMins, 1, 1440)
	if st.RetentionDays != 0 {
		st.RetentionDays = clamp(st.RetentionDays, 30, 3650)
	}
	if st.SyslogProto != "" && st.SyslogProto != "udp" && st.SyslogProto != "tcp" && st.SyslogProto != "tls" {
		bad(w, "protocole syslog invalide")
		return
	}
	if _, err := time.LoadLocation(st.Timezone); err != nil {
		bad(w, "fuseau horaire inconnu")
		return
	}
	if st.SSO.ClientSecret == "••••••••" {
		st.SSO.ClientSecret = cur.SSO.ClientSecret
	} else if st.SSO.ClientSecret != "" {
		st.SSO.ClientSecret = a.seal(st.SSO.ClientSecret)
	}
	for i := range st.Collectors {
		c := &st.Collectors[i]
		c.Name, c.URL = strings.TrimSpace(c.Name), strings.TrimRight(strings.TrimSpace(c.URL), "/")
		if c.Token == "••••••••" {
			for _, o := range cur.Collectors {
				if o.Name == c.Name {
					c.Token = o.Token
				}
			}
		} else if c.Token != "" {
			c.Token = a.seal(c.Token)
		}
		if c.Name == "" || !strings.HasPrefix(c.URL, "https://") || c.Token == "" || c.Token == "••••••••" {
			bad(w, "collecteur : nom, URL https:// et jeton de collecte requis")
			return
		}
	}
	if msg := a.validateSSO(&st.SSO); msg != "" {
		bad(w, msg)
		return
	}
	if msg := a.validateDirectory(&st.Directory); msg != "" {
		bad(w, msg)
		return
	}
	if st.Directory.BindPassword == "••••••••" {
		st.Directory.BindPassword = cur.Directory.BindPassword
	} else if st.Directory.BindPassword != "" {
		st.Directory.BindPassword = a.seal(st.Directory.BindPassword)
	}
	st.SchemaVersion = cur.SchemaVersion
	if st.HealthMinutes == 0 {
		st.HealthMinutes = 15
	}
	st.HealthMinutes = clamp(st.HealthMinutes, 5, 1440)
	if st.ContentMaxKB == 0 {
		st.ContentMaxKB = 256
	}
	st.ContentMaxKB = clamp(st.ContentMaxKB, 4, 4096)
	var weak []string
	if cur.FourEyes && !st.FourEyes {
		weak = append(weak, "désactivation du principe des quatre yeux")
	}
	if cur.RequireMFA && !st.RequireMFA {
		weak = append(weak, "MFA non obligatoire")
	}
	if st.RiskThreshold > cur.RiskThreshold {
		weak = append(weak, fmt.Sprintf("seuil d'alerte relevé à %d", st.RiskThreshold))
	}
	if st.RetentionDays < cur.RetentionDays {
		weak = append(weak, fmt.Sprintf("rétention réduite à %d jours", st.RetentionDays))
	}
	if !cur.LiveQuery && st.LiveQuery {
		weak = append(weak, "activation des requêtes en direct")
	}
	if cur.AutoBaseline && !st.AutoBaseline {
		weak = append(weak, "arrêt des références automatiques à l'enrôlement")
	}
	weak = append(weak, ssoWeakening(cur.SSO, st.SSO)...)
	weak = append(weak, directoryWeakening(cur.Directory, st.Directory)...)
	if len(weak) > 0 && a.needsFourEyes(r) {
		a.fileApproval(w, r, "settings.weaken", "Paramètres : "+strings.Join(weak, ", "), st)
		return
	}
	st.UpdatedAt = time.Now().UTC()
	a.Store.mu.Lock()
	a.publishSettings(&st)
	a.Store.mu.Unlock()
	a.loc = a.location()
	a.Audit(actor(r), clientIP(r), "settings.update", "", fmt.Sprintf("seuil=%d rétention=%dj webhooks=%d syslog=%s llm=%v", st.RiskThreshold, st.RetentionDays, len(st.Webhooks), st.SyslogAddr, st.LLMEndpoint != ""))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiTestWebhook(w http.ResponseWriter, r *http.Request) {
	al := &Alert{ID: "alr_test", Seq: 0, CreatedAt: time.Now().UTC(), Hostname: "hote-test", Path: "/etc/test", Title: "Alerte de test",
		Severity: "critical", Risk: 99, Status: "new", Analysis: &Analysis{Summary: "Message de test envoyé depuis la console."}}
	go a.notify(al)
	a.Audit(actor(r), clientIP(r), "settings.test_webhook", "", "")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiUsers(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []map[string]any{}
	for _, u := range a.Store.Users {
		out = append(out, publicUser(u))
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i]["username"].(string) < out[j]["username"].(string) })
	writeJSON(w, 200, out)
}

func (a *App) apiUserSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username, Name, Email, Role, Password string
		Disabled                              bool
		SSO                                   bool     `json:"sso"` // pre-provisioned federated account (no password)
		MFAReset                              bool     `json:"mfa_reset"`
		Unlock                                bool     `json:"unlock"`
		BreakGlass                            bool     `json:"break_glass"`
		Scope                                 []string `json:"scope"` // tenant: groups of hosts the account may see ("" = all)
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	if roleRank[req.Role] == 0 {
		bad(w, "rôle invalide")
		return
	}
	req.Scope = cleanScope(req.Scope)
	if len(req.Scope) > 0 && req.Role == "admin" {
		bad(w, "un compte limité à un mandant ne peut pas être administrateur de la plateforme")
		return
	}
	id := r.PathValue("id")
	a.Store.mu.Lock()
	var u *User
	if id != "" {
		if u = a.Store.Users[id]; u == nil {
			a.Store.mu.Unlock()
			notFound(w)
			return
		}
	} else {
		req.Username = strings.TrimSpace(strings.ToLower(req.Username))
		if req.Username == "" {
			a.Store.mu.Unlock()
			bad(w, "identifiant requis")
			return
		}
		for _, x := range a.Store.Users {
			if x.Username == req.Username {
				a.Store.mu.Unlock()
				bad(w, "identifiant déjà utilisé")
				return
			}
		}
		if req.Password == "" && !req.SSO {
			a.Store.mu.Unlock()
			bad(w, "mot de passe initial requis (ou compte fédéré SSO)")
			return
		}
		u = &User{ID: newID("usr"), Username: req.Username, CreatedAt: time.Now().UTC()}
	}
	if me := userFrom(r); me.ID == u.ID && (req.Disabled || req.Role != "admin") {
		a.Store.mu.Unlock()
		bad(w, "vous ne pouvez pas retirer vos propres droits d'administration")
		return
	}
	// Elevation to administrator is a sensitive operation (four-eyes).
	if req.Role == "admin" && u.Role != "admin" && a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "user.elevate", "Attribution du rôle administrateur à « "+nz(req.Username, u.Username)+" »", req)
		return
	}
	if req.Password != "" {
		if err := a.setPassword(u, req.Password, true); err != nil {
			a.Store.mu.Unlock()
			bad(w, err.Error())
			return
		}
	}
	if strings.Join(req.Scope, ",") != strings.Join(u.Scope, ",") {
		a.Audit(actor(r), clientIP(r), "user.scope", nz(u.Username, req.Username), nz(strings.Join(req.Scope, ", "), "tous les mandants"))
		u.Scope = req.Scope
	}
	if req.BreakGlass != u.BreakGlass {
		if req.BreakGlass && u.PassHash == "" && req.Password == "" {
			a.Store.mu.Unlock()
			bad(w, "un compte de secours doit avoir un mot de passe")
			return
		}
		a.Audit(actor(r), clientIP(r), "user.break_glass", u.Username, fmt.Sprint(req.BreakGlass))
		u.BreakGlass = req.BreakGlass
	}
	if req.MFAReset {
		u.MFAEnabled, u.MFASecret, u.MFAPending, u.MFALastStep = false, "", "", 0
	}
	if req.Unlock {
		u.LockedTill, u.FailCount = time.Time{}, 0
	}
	if !req.Disabled && u.Disabled {
		u.DisabledReason = ""
		u.LastLogin = time.Now().UTC() // reactivation restarts the 90-day inactivity window
	}
	u.Name, u.Email, u.Role, u.Disabled = req.Name, req.Email, req.Role, req.Disabled
	a.Store.Users[u.ID] = u
	a.Store.Put("users", u.ID, u)
	a.recountAdmins()
	a.Store.mu.Unlock()
	if u.Disabled || req.MFAReset {
		a.sessions.DeleteUser(u.ID)
	}
	a.Audit(actor(r), clientIP(r), "user.save", u.Username, u.Role+ifs(u.Disabled, " (désactivé)")+ifs(req.MFAReset, " (MFA réinitialisé)")+ifs(req.Unlock, " (déverrouillé)"))
	writeJSON(w, 200, publicUser(u))
}

func (a *App) apiUserDelete(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	u := a.Store.Users[r.PathValue("id")]
	if u == nil || u.ID == userFrom(r).ID {
		a.Store.mu.Unlock()
		bad(w, "suppression impossible")
		return
	}
	delete(a.Store.Users, u.ID)
	a.Store.Del("users", u.ID)
	a.recountAdmins()
	a.Store.mu.Unlock()
	a.sessions.DeleteUser(u.ID)
	a.Audit(actor(r), clientIP(r), "user.delete", u.Username, "")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiSecrets(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []*EnrollSecret{}
	for _, s := range a.Store.Secrets {
		out = append(out, s)
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	writeJSON(w, 200, out)
}

func (a *App) apiSecretCreate(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name, Group string }
	if readJSON(r, &req) != nil || strings.TrimSpace(req.Group) == "" {
		bad(w, "groupe requis")
		return
	}
	s := &EnrollSecret{ID: newID("enr"), Name: nz(req.Name, "Secret "+req.Group), Secret: randToken(24), Group: strings.TrimSpace(req.Group), CreatedAt: time.Now().UTC(), CreatedBy: actor(r)}
	a.Store.mu.Lock()
	a.Store.Secrets[s.ID] = s
	a.Store.Put("secrets", s.ID, s)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "secret.create", s.Group, s.Name)
	writeJSON(w, 200, s)
}

func (a *App) apiSecretRevoke(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	s := a.Store.Secrets[r.PathValue("id")]
	if s == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	s.Revoked = true
	a.Store.Put("secrets", s.ID, s)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "secret.revoke", s.Group, s.Name)
	writeJSON(w, 200, s)
}

func (a *App) apiDeploy(w http.ResponseWriter, r *http.Request) {
	base := a.consoleURL()
	a.Store.mu.RLock()
	var groups []map[string]string
	for _, s := range a.Store.Secrets {
		if s.Revoked {
			continue
		}
		c := a.joinCommands(s)
		groups = append(groups, map[string]string{"group": s.Group, "name": s.Name, "linux": c["linux"], "windows": c["windows"], "macos": c["macos"]})
	}
	a.Store.mu.RUnlock()
	sort.Slice(groups, func(i, j int) bool { return groups[i]["group"] < groups[j]["group"] })
	st := a.Settings()
	writeJSON(w, 200, map[string]any{"server": base, "ca_sha256": a.caFP, "groups": groups,
		"itsm": map[string]string{"servicenow": base + "/api/itsm/servicenow", "jira": base + "/api/itsm/jira", "token": st.ITSMToken}})
}

// apiDeployKubernetes renders the DaemonSet of a group (secret of the group,
// pinned CA, servers). The YAML carries the enrolment secret: reserved to
// administrators and audited.
func (a *App) apiDeployKubernetes(w http.ResponseWriter, r *http.Request) {
	group := nz(r.URL.Query().Get("group"), "kubernetes")
	image := nz(r.URL.Query().Get("image"), "sentinel-fim-agent:"+Version)
	if !regexp.MustCompile(`^[A-Za-z0-9._/:@-]{1,255}$`).MatchString(image) {
		bad(w, "image invalide")
		return
	}
	server := r.URL.Query().Get("server")
	if server == "" {
		host := strings.Split(a.Cfg.PublicHost, ",")[0]
		_, port, _ := strings.Cut(a.Cfg.Listen, ":")
		server = nz(strings.Join(a.agentServers(), ","), host+":"+nz(port, "443"))
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_.:-]+(,[A-Za-z0-9_.:-]+)*$`).MatchString(server) {
		bad(w, "serveur invalide")
		return
	}
	a.Store.mu.RLock()
	var sec *EnrollSecret
	for _, s := range a.Store.Secrets {
		if !s.Revoked && strings.EqualFold(s.Group, group) {
			sec = s
		}
	}
	a.Store.mu.RUnlock()
	if sec == nil {
		bad(w, "aucun secret d'enrôlement actif pour le groupe « "+group+" » (Paramètres → Secrets d'enrôlement)")
		return
	}
	tpl, err := webFS.ReadFile("web/install/kubernetes.yaml")
	if err != nil {
		notFound(w)
		return
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	out := strings.NewReplacer("{{SERVER_B64}}", b64(server), "{{CA_PEM_B64}}", b64(string(a.caPEM)), "{{SECRET_B64}}", b64(sec.Secret), "{{IMAGE}}", image).Replace(string(tpl))
	a.Audit(actor(r), clientIP(r), "deploy.kubernetes", group, "manifeste DaemonSet généré (image "+image+")")
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sentinel-fim-agent-`+group+`.yaml"`)
	w.Write([]byte(out))
}

// ---------------------------------------------------------------- installers & downloads

func (a *App) installScript(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := webFS.ReadFile("web/install/" + name)
		if err != nil {
			notFound(w)
			return
		}
		host := strings.Split(a.Cfg.PublicHost, ",")[0]
		_, port, _ := strings.Cut(a.Cfg.Listen, ":")
		agentSrv := nz(strings.Join(a.agentServers(), ","), host+":"+nz(port, "443"))
		if h := r.URL.Query().Get("host"); h != "" && a.certCovers(h) {
			host = h // e.g. the agent of the server itself joins through localhost
			agentSrv = host + ":" + nz(port, "443")
		}
		rep := strings.NewReplacer("{{SERVER_HOST}}", host, "{{SERVER_PORT}}", nz(port, "443"), "{{CA_SHA256}}", a.caFP,
			"{{BRAND}}", a.brand().Name, "{{AGENT}}", a.brand().AgentName, "{{VERSION}}", Version,
			"{{AGENT_SERVERS}}", agentSrv)
		// the file carries a UTF-8 BOM so that Windows PowerShell 5.1 reads it
		// correctly when saved and run locally; served text has none (iex)
		b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(rep.Replace(string(b))))
	}
}

// download serves agent packages placed in <data>/dist (built by packaging/).
func (a *App) download(w http.ResponseWriter, r *http.Request) {
	p, ok := a.distPath(r.PathValue("file"))
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "paquet non publié : déposez-le dans " + filepath.Join(a.Cfg.DataDir, "dist")})
		return
	}
	http.ServeFile(w, r, p)
}

var _ = json.Marshal

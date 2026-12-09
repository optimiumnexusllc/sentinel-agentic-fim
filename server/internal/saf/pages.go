// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Payment page protection — PCI DSS v4.0.1 requirements 6.4.3 and 11.6.1
// (mandatory since 31 March 2025):
//   6.4.3  inventory of every script with written justification, authorization
//          and integrity assurance (SHA-256 + Subresource Integrity check);
//   11.6.1 change- and tamper-detection of security-impacting HTTP headers and
//          script contents, evaluated at least weekly (here: configurable,
//          hourly by default), with alerts to personnel.
// Server-side scans cannot see scripts injected at runtime in the browser; the
// CSP reporting endpoint closes that gap with reports sent by real customer
// browsers (Content-Security-Policy / Reporting API).

package saf

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var watchedHeaders = []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only", "Strict-Transport-Security",
	"X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy", "Reporting-Endpoints", "Report-To"}

var (
	scriptTag  = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	srcAttr    = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']?([^"'\s>]+)`)
	integrity  = regexp.MustCompile(`(?i)\bintegrity\s*=\s*["']([^"']+)["']`)
	typeAttr   = regexp.MustCompile(`(?i)\btype\s*=\s*["']?([^"'\s>]+)`)
	tokenish   = regexp.MustCompile(`[A-Za-z0-9_\-+/=]{24,}`)
	pageClient = &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
)

const pageUA = "Mozilla/5.0 (compatible; SENTINEL-FIM PaymentPageMonitor/1.0)"

func fetchLimited(u string, limit int64) ([]byte, http.Header, int, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	req.Header.Set("User-Agent", pageUA)
	req.Header.Set("Accept", "text/html,application/javascript,*/*")
	resp, err := pageClient.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return b, resp.Header, resp.StatusCode, err
}

func executableScript(attrs string) bool {
	m := typeAttr.FindStringSubmatch(attrs)
	if m == nil {
		return true
	}
	t := strings.ToLower(strings.Trim(m[1], `"'`))
	return t == "" || t == "module" || strings.Contains(t, "javascript") || strings.Contains(t, "ecmascript")
}

// sriValid verifies a Subresource Integrity attribute against the content.
func sriValid(sri string, body []byte) bool {
	for _, tok := range strings.Fields(sri) {
		alg, val, ok := strings.Cut(tok, "-")
		if !ok {
			continue
		}
		var sum []byte
		switch alg {
		case "sha256":
			h := sha256.Sum256(body)
			sum = h[:]
		case "sha384":
			h := sha512.Sum384(body)
			sum = h[:]
		case "sha512":
			h := sha512.Sum512(body)
			sum = h[:]
		default:
			continue
		}
		if base64.StdEncoding.EncodeToString(sum) == strings.SplitN(val, "?", 2)[0] {
			return true
		}
	}
	return false
}

type observedScript struct {
	key, src, sha, sri string
	inline             bool
	size               int
	sriOK              *bool
}

func scanScripts(base *url.URL, html []byte) []observedScript {
	var out []observedScript
	for _, m := range scriptTag.FindAllSubmatch(html, -1) {
		attrs, body := string(m[1]), m[2]
		if !executableScript(attrs) {
			continue
		}
		o := observedScript{}
		if im := integrity.FindStringSubmatch(attrs); im != nil {
			o.sri = im[1]
		}
		if sm := srcAttr.FindStringSubmatch(attrs); sm != nil {
			ref, err := url.Parse(strings.TrimSpace(sm[1]))
			if err != nil {
				continue
			}
			abs := base.ResolveReference(ref)
			o.src, o.key = abs.String(), abs.String()
			if js, _, code, err := fetchLimited(o.src, 3<<20); err == nil && code < 400 {
				o.sha, o.size = sha256Hex(js), len(js)
				if o.sri != "" {
					v := sriValid(o.sri, js)
					o.sriOK = &v
				}
			}
		} else {
			code := strings.TrimSpace(string(body))
			if code == "" {
				continue
			}
			norm := tokenish.ReplaceAllString(code, "‹jeton›") // ignore per-request nonces/CSRF tokens
			o.inline, o.sha, o.size = true, sha256Hex([]byte(norm)), len(code)
			o.key = "inline:" + o.sha[:16]
		}
		out = append(out, o)
	}
	return out
}

var pageScanMu sync.Mutex

// scanPaymentPages runs due scans (called every minute).
func (a *App) scanPaymentPages() {
	if !pageScanMu.TryLock() {
		return
	}
	defer pageScanMu.Unlock()
	a.Store.mu.RLock()
	var due []string
	for _, p := range a.Store.Pages {
		if p.Enabled && time.Since(p.LastScanAt) >= time.Duration(max(5, p.IntervalMin))*time.Minute {
			due = append(due, p.ID)
		}
	}
	a.Store.mu.RUnlock()
	for _, id := range due {
		a.scanPage(id, "planificateur")
	}
}

// scanPage fetches a payment page and evaluates scripts and headers.
func (a *App) scanPage(id, by string) error {
	a.Store.mu.RLock()
	p := a.Store.Pages[id]
	if p == nil {
		a.Store.mu.RUnlock()
		return fmt.Errorf("page introuvable")
	}
	pageURL, first := p.URL, p.LastScanAt.IsZero()
	a.Store.mu.RUnlock()

	base, err := url.Parse(pageURL)
	if err != nil {
		return err
	}
	html, hdr, code, err := fetchLimited(pageURL, 5<<20)
	now := time.Now().UTC()
	a.Store.mu.Lock()
	p = a.Store.Pages[id]
	h := a.Store.Hosts[p.HostID]
	p.LastScanAt = now
	if err != nil || code >= 400 {
		p.LastStatus = "erreur"
		p.LastError = fmt.Sprint(nz(fmt.Sprint(err), ""), " HTTP ", code)
		if err != nil {
			p.LastError = err.Error()
		}
		a.Store.Put("pages", p.ID, p)
		a.Store.mu.Unlock()
		return fmt.Errorf("%s", p.LastError)
	}
	if h != nil {
		h.LastSeen = now
	}
	a.Store.mu.Unlock()

	scripts := scanScripts(base, html) // network I/O without the lock

	a.Store.mu.Lock()
	p = a.Store.Pages[id]
	h = a.Store.Hosts[p.HostID]
	var evs []*Event
	ev := func(path, action, raw, sha, prev string) {
		evs = append(evs, &Event{Source: "web", Path: path, Action: action, RawAction: raw, SHA256: sha, PrevSHA256: prev, TS: now})
	}
	covering := func(path string) string {
		for _, c := range a.Store.Changes {
			if h != nil && a.changeCovers(c, h, path, now) {
				return c.Ref
			}
		}
		return ""
	}
	// --- headers
	observed := map[string]string{}
	for _, k := range watchedHeaders {
		if v := strings.TrimSpace(hdr.Get(k)); v != "" {
			observed[k] = v
		}
	}
	if p.Headers == nil || first {
		p.Headers = observed
	} else {
		for _, k := range watchedHeaders {
			before, after := p.Headers[k], observed[k]
			if before == after {
				continue
			}
			action := "modified"
			switch {
			case before == "":
				action = "created"
			case after == "":
				action = "deleted"
			}
			ev(p.URL+"#header:"+k, action, fmt.Sprintf("%s — avant : %q — après : %q", k, before, after), "", "")
		}
		// alert once per change: the observed value becomes the reference;
		// the alert keeps the evidence until it is triaged.
		p.Headers = observed
	}
	// --- scripts
	idx := map[string]int{}
	for i := range p.Scripts {
		idx[p.Scripts[i].Key] = i
		p.Scripts[i].Present = false
	}
	for _, o := range scripts {
		i, known := idx[o.key]
		if !known {
			ps := PageScript{Key: o.key, Src: o.src, Inline: o.inline, SHA256: o.sha, SRI: o.sri, SRIValid: o.sriOK, Size: o.size,
				FirstSeen: now, LastSeen: now, Present: true, Status: "pending", Source: "scan"}
			if ref := covering(p.URL + "#script:" + o.key); ref != "" {
				ps.Status, ps.Justification, ps.AuthorizedBy, ps.AuthorizedAt, ps.AuthorizedSHA = "authorized", "Déployé dans le cadre du changement "+ref, "changement "+ref, now, o.sha
			}
			p.Scripts = append(p.Scripts, ps)
			if !first {
				ev(p.URL+"#script:"+o.key, "created", "nouveau script : "+nz(o.src, "script en ligne"), o.sha, "")
			}
			continue
		}
		s := &p.Scripts[i]
		s.Present, s.LastSeen, s.SRI, s.SRIValid = true, now, o.sri, o.sriOK
		if o.sha != "" && s.SHA256 != "" && o.sha != s.SHA256 {
			ev(p.URL+"#script:"+o.key, "modified", "contenu du script modifié : "+nz(o.src, "en ligne"), o.sha, s.SHA256)
			if s.Status == "authorized" && o.sha != s.AuthorizedSHA {
				if ref := covering(p.URL + "#script:" + o.key); ref != "" {
					s.AuthorizedSHA, s.Justification = o.sha, "Mis à jour dans le cadre du changement "+ref
				} else {
					s.Status = "pending" // integrity lost: re-authorization required (6.4.3)
				}
			}
		}
		if o.sha != "" {
			s.SHA256, s.Size = o.sha, o.size
		}
		if o.sriOK != nil && !*o.sriOK {
			ev(p.URL+"#script:"+o.key, "modified", "Subresource Integrity invalide : le contenu servi ne correspond pas à l'attribut integrity", o.sha, "")
		}
	}
	p.LastStatus, p.LastError = "ok", ""
	a.Store.Put("pages", p.ID, p)
	name, pid := p.Name, p.ID
	a.Store.mu.Unlock()
	if len(evs) > 0 && h != nil {
		a.processEvents(h, evs)
	}
	a.Audit(by, "", "page.scan", name, fmt.Sprintf("%d script(s), %d en-tête(s), %d changement(s)", len(scripts), len(observed), len(evs)))
	a.hub.Publish("page", map[string]any{"id": pid})
	return nil
}

// ---------------------------------------------------------------- CSP reports (browser side)

var cspRate sync.Map // pageID|minute -> *int

func (a *App) cspReport(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	a.Store.mu.RLock()
	var p *PaymentPage
	for _, x := range a.Store.Pages {
		if x.ReportToken != "" && constEq(x.ReportToken, tok) {
			p = x
		}
	}
	a.Store.mu.RUnlock()
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if p == nil {
		w.WriteHeader(404)
		return
	}
	key := p.ID + "|" + time.Now().Format("200601021504")
	n, _ := cspRate.LoadOrStore(key, new(int))
	*n.(*int)++
	if *n.(*int) > 120 {
		w.WriteHeader(429)
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	type rep struct{ doc, blocked, directive, disposition string }
	var reports []rep
	var legacy struct {
		R map[string]any `json:"csp-report"`
	}
	if json.Unmarshal(raw, &legacy) == nil && legacy.R != nil {
		reports = append(reports, rep{str(legacy.R["document-uri"]), str(legacy.R["blocked-uri"]), nz(str(legacy.R["effective-directive"]), str(legacy.R["violated-directive"])), str(legacy.R["disposition"])})
	} else {
		var modern []map[string]any
		if json.Unmarshal(raw, &modern) == nil {
			for _, m := range modern {
				if str(m["type"]) != "csp-violation" {
					continue
				}
				b := m["body"].(map[string]any)
				reports = append(reports, rep{str(b["documentURL"]), str(b["blockedURL"]), str(b["effectiveDirective"]), str(b["disposition"])})
			}
		}
	}
	w.WriteHeader(204)
	var evs []*Event
	now := time.Now().UTC()
	a.Store.mu.Lock()
	for _, rp := range reports {
		b := strings.ToLower(rp.blocked)
		if b == "" || strings.HasSuffix(b, "-extension") || strings.Contains(b, "extension://") || b == "about" {
			continue // browser extensions are noise, not page tampering
		}
		if !strings.HasPrefix(rp.directive, "script-src") && !strings.HasPrefix(rp.directive, "connect-src") && !strings.HasPrefix(rp.directive, "default-src") && rp.directive != "form-action" {
			continue
		}
		p.CSPReports++
		k := "csp:" + rp.blocked
		found := false
		for i := range p.Scripts {
			if p.Scripts[i].Key == k {
				found = true
				p.Scripts[i].LastSeen = now
			}
		}
		if found {
			continue // already known: no new alert
		}
		p.Scripts = append(p.Scripts, PageScript{Key: k, Src: rp.blocked, FirstSeen: now, LastSeen: now, Present: true, Status: "pending", Source: "csp-report"})
		evs = append(evs, &Event{Source: "csp", Path: p.URL + "#csp:" + rp.blocked, Action: "created", TS: now,
			RawAction: fmt.Sprintf("directive %s (%s) sur %s", rp.directive, nz(rp.disposition, "enforce"), rp.doc)})
	}
	a.Store.Put("pages", p.ID, p)
	h := a.Store.Hosts[p.HostID]
	a.Store.mu.Unlock()
	if len(evs) > 0 && h != nil {
		a.processEvents(h, evs)
	}
}

// ---------------------------------------------------------------- API

func (a *App) apiPages(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []*PaymentPage{}
	for _, p := range a.Store.Pages {
		out = append(out, p)
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, 200, map[string]any{"pages": out, "report_base": a.consoleURL() + "/csp/"})
}

func (a *App) apiPageSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		URL         string `json:"url"`
		IntervalMin int    `json:"interval_min"`
		Enabled     bool   `json:"enabled"`
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		bad(w, "URL http(s) valide requise")
		return
	}
	req.IntervalMin = clamp(nz0(req.IntervalMin, 60), 5, 10080) // PCI 11.6.1: at least weekly
	id := r.PathValue("id")
	a.Store.mu.Lock()
	var p *PaymentPage
	if id != "" {
		if p = a.Store.Pages[id]; p == nil {
			a.Store.mu.Unlock()
			notFound(w)
			return
		}
		if p.Enabled && !req.Enabled && a.needsFourEyes(r) {
			a.Store.mu.Unlock()
			a.fileApproval(w, r, "page.disable", "Arrêt de la surveillance de la page de paiement « "+p.Name+" »", req)
			return
		}
	} else {
		p = &PaymentPage{ID: newID("pay"), ReportToken: randToken(18), CreatedAt: time.Now().UTC(), CreatedBy: actor(r)}
		h := &Host{ID: "web_" + p.ID, HostIdentifier: "web:" + u.Host, Platform: "web", Group: "pages-paiement", Criticality: 4,
			Virtual: true, EnrolledAt: time.Now().UTC(), Tags: []string{"PCI 6.4.3", "PCI 11.6.1"}}
		p.HostID = h.ID
		a.Store.Hosts[h.ID] = h
		a.Store.Put("hosts", h.ID, h)
	}
	p.Name, p.URL, p.IntervalMin, p.Enabled = nz(strings.TrimSpace(req.Name), u.Host), u.String(), req.IntervalMin, req.Enabled
	if h := a.Store.Hosts[p.HostID]; h != nil {
		h.Hostname, h.OSName = p.Name, "Page de paiement"
		a.Store.Put("hosts", h.ID, h)
	}
	a.Store.Pages[p.ID] = p
	a.Store.Put("pages", p.ID, p)
	a.Store.mu.Unlock()
	a.Store.mu.RLock()
	body, _ := json.Marshal(p)
	name, purl, pid := p.Name, p.URL, p.ID
	a.Store.mu.RUnlock()
	a.Audit(actor(r), clientIP(r), "page.save", name, purl)
	if id == "" {
		go a.scanPage(pid, actor(r))
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(body)
}

func nz0(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

func (a *App) apiPageScan(w http.ResponseWriter, r *http.Request) {
	if err := a.scanPage(r.PathValue("id"), actor(r)); err != nil {
		bad(w, "analyse impossible : "+err.Error())
		return
	}
	a.Store.mu.RLock()
	p := a.Store.Pages[r.PathValue("id")]
	a.Store.mu.RUnlock()
	writeJSON(w, 200, p)
}

func (a *App) apiPageScript(w http.ResponseWriter, r *http.Request) {
	var req struct{ Key, Status, Justification string }
	if readJSON(r, &req) != nil || (req.Status != "authorized" && req.Status != "rejected") || strings.TrimSpace(req.Justification) == "" {
		bad(w, "statut et justification écrite obligatoires (PCI DSS 6.4.3)")
		return
	}
	a.Store.mu.Lock()
	p := a.Store.Pages[r.PathValue("id")]
	if p == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	found := false
	for i := range p.Scripts {
		s := &p.Scripts[i]
		if s.Key == req.Key {
			s.Status, s.Justification, s.AuthorizedBy, s.AuthorizedAt, s.AuthorizedSHA = req.Status, req.Justification, actor(r), time.Now().UTC(), s.SHA256
			found = true
		}
	}
	a.Store.Put("pages", p.ID, p)
	a.Store.mu.Unlock()
	if !found {
		notFound(w)
		return
	}
	a.Audit(actor(r), clientIP(r), "page.script."+req.Status, p.Name, req.Key+" — "+req.Justification)
	writeJSON(w, 200, p)
}

func (a *App) apiPageDelete(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	p := a.Store.Pages[r.PathValue("id")]
	if p == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "page.delete", "Suppression de la surveillance de la page de paiement « "+p.Name+" »", nil)
		return
	}
	delete(a.Store.Pages, p.ID)
	a.Store.Del("pages", p.ID)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "page.delete", p.Name, p.URL)
	writeJSON(w, 200, map[string]any{"ok": true})
}

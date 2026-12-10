// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Runtime protection of payment pages (PCI DSS 6.4.3 / 11.6.1) without
// exposing the FIM server to the Internet:
//   1. synthetic customer: a headless browser loads the page, types a test
//      card number and records every executed script and network destination;
//   2. DMZ collector: CSP reports and in-page guard reports are received by
//      sentinel-fim-collector in the DMZ and pulled by the server (outbound
//      connection only, bearer token, acknowledgement after processing);
//   3. in-page guard: a small first-party script observes, in real customers'
//      browsers, scripts and destinations added at runtime.

package saf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed web/guard.js
var GuardJS []byte

// ---------------------------------------------------------------- shared helpers

func (p *PaymentPage) origin(o string) *PageOrigin {
	for i := range p.Origins {
		if p.Origins[i].Origin == o {
			return &p.Origins[i]
		}
	}
	return nil
}

func (p *PaymentPage) script(key string) *PageScript {
	for i := range p.Scripts {
		if p.Scripts[i].Key == key {
			return &p.Scripts[i]
		}
	}
	return nil
}

func addType(list []string, t string) []string {
	if t == "" || contains(list, t) {
		return list
	}
	return append(list, t)
}

func (a *App) changeRefFor(h *Host, path string, now time.Time) string {
	for _, c := range a.Store.Changes {
		if h != nil && a.changeCovers(c, h, path, now) {
			return c.Ref
		}
	}
	return ""
}

// ---------------------------------------------------------------- 1. headless browser

var runtimeMu sync.Mutex

func (a *App) runtimeScan(id, by string) error {
	st := a.Settings()
	bin := findBrowser(st.BrowserPath)
	a.Store.mu.RLock()
	p := a.Store.Pages[id]
	if p == nil {
		a.Store.mu.RUnlock()
		return errors.New("page introuvable")
	}
	pageURL, cardTest := p.URL, p.CardTest
	a.Store.mu.RUnlock()
	if bin == "" {
		a.setRuntimeErr(id, "aucun navigateur Chromium installé sur le serveur (paramètre « navigateur »)")
		return errors.New("navigateur introuvable")
	}
	runtimeMu.Lock() // one browser at a time: bounded memory on the server
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	res, err := runPage(ctx, bin, st.BrowserProxy, pageURL, cardTest)
	cancel()
	runtimeMu.Unlock()
	if err != nil {
		a.setRuntimeErr(id, err.Error())
		return err
	}
	now := time.Now().UTC()
	a.Store.mu.Lock()
	p = a.Store.Pages[id]
	if p == nil {
		a.Store.mu.Unlock()
		return errors.New("page supprimée")
	}
	h := a.Store.Hosts[p.HostID]
	first := p.RuntimeAt.IsZero()
	var evs []*Event
	static := map[string]bool{}
	for _, s := range p.Scripts {
		if s.Source == "scan" || s.Source == "" {
			static[s.Key] = true
		}
	}
	// --- scripts actually executed
	for _, rs := range res.Scripts {
		if s := p.script(rs.Key); s != nil {
			s.LastSeen, s.Present = now, true
			s.Sightings++
			continue
		}
		ps := PageScript{Key: rs.Key, Src: rs.URL, Inline: rs.Inline, SHA256: rs.SHA, Size: rs.Size, FirstSeen: now, LastSeen: now,
			Present: true, Status: "pending", Source: "browser", Runtime: !static[rs.Key], Sightings: 1}
		path := p.URL + "#script:" + rs.Key
		if ref := a.changeRefFor(h, path, now); ref != "" {
			ps.Status, ps.Justification, ps.AuthorizedBy, ps.AuthorizedAt, ps.AuthorizedSHA = "authorized", "Déployé dans le cadre du changement "+ref, "changement "+ref, now, rs.SHA
		}
		p.Scripts = append(p.Scripts, ps)
		if !first {
			what := "script injecté à l'exécution, absent du HTML servi : " + nz(rs.URL, "code en ligne")
			if rs.Eval {
				what = "code généré dynamiquement (eval, new Function, script inséré) exécuté dans la page"
			}
			evs = append(evs, &Event{Source: "browser", Path: path, Action: "created", RawAction: what, SHA256: rs.SHA, TS: now, Size: int64(rs.Size)})
		}
	}
	// --- network destinations
	own := originOf(nz(res.Final, p.URL))
	agg := map[string][]string{}
	for _, r := range res.Requests {
		if r.Origin == "" {
			continue
		}
		agg[r.Origin] = addType(agg[r.Origin], r.Type)
	}
	origins := make([]string, 0, len(agg))
	for o := range agg {
		origins = append(origins, o)
	}
	sort.Strings(origins)
	for _, o := range origins {
		if po := p.origin(o); po != nil {
			po.LastSeen, po.Sightings = now, po.Sightings+1
			for _, t := range agg[o] {
				po.Types = addType(po.Types, t)
			}
			continue
		}
		po := PageOrigin{Origin: o, Types: agg[o], FirstSeen: now, LastSeen: now, Status: "pending", Source: "browser", Sightings: 1}
		if o == own {
			po.Status, po.Note = "authorized", "origine de la page"
		}
		p.Origins = append(p.Origins, po)
		if !first && po.Status != "authorized" {
			evs = append(evs, &Event{Source: "browser", Path: p.URL + "#origin:" + o, Action: "created", TS: now,
				RawAction: "nouvelle destination réseau contactée par la page (" + strings.Join(agg[o], ", ") + ")"})
		}
	}
	// --- card data leaving the page
	for _, x := range res.Exfil {
		po := p.origin(x.Origin)
		if po != nil && po.Status == "authorized" {
			po.Note = nz(po.Note, "reçoit le numéro de carte (prestataire de paiement autorisé)")
			continue
		}
		u := x.URL
		if len(u) > 180 {
			u = u[:180] + "…"
		}
		evs = append(evs, &Event{Source: "browser", Path: p.URL + "#exfil:" + x.Origin, Action: "exfiltration", TS: now,
			RawAction: fmt.Sprintf("numéro de carte de test envoyé à %s (%s %s, %s) après saisie", x.Origin, x.Method, u, x.Type)})
	}
	p.RuntimeAt, p.RuntimeErr = now, ""
	a.Store.Put("pages", p.ID, p)
	name, pid := p.Name, p.ID
	a.Store.mu.Unlock()
	if len(evs) > 0 && h != nil {
		a.processEvents(h, evs)
	}
	a.Audit(by, "", "page.runtime", name, fmt.Sprintf("navigateur : %d script(s) exécuté(s), %d destination(s), %d exfiltration(s), %d changement(s)", len(res.Scripts), len(origins), len(res.Exfil), len(evs)))
	a.hub.Publish("page", map[string]any{"id": pid})
	return nil
}

func (a *App) setRuntimeErr(id, msg string) {
	a.Store.mu.Lock()
	if p := a.Store.Pages[id]; p != nil {
		p.RuntimeAt, p.RuntimeErr = time.Now().UTC(), msg
		a.Store.Put("pages", p.ID, p)
	}
	a.Store.mu.Unlock()
}

func (a *App) apiPageRuntime(w http.ResponseWriter, r *http.Request) {
	if err := a.runtimeScan(r.PathValue("id"), actor(r)); err != nil {
		bad(w, "analyse navigateur impossible : "+err.Error())
		return
	}
	a.Store.mu.RLock()
	b, _ := json.Marshal(a.Store.Pages[r.PathValue("id")])
	a.Store.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(b)
}

func (a *App) apiPageOrigin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Origin, Status, Note string }
	if readJSON(r, &req) != nil || (req.Status != "authorized" && req.Status != "rejected") || strings.TrimSpace(req.Note) == "" {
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
	o := originOf(req.Origin)
	po := p.origin(o)
	if po == nil && o != "" {
		// pre-authorize a destination before it is first contacted (PSP, CDN)
		p.Origins = append(p.Origins, PageOrigin{Origin: o, FirstSeen: time.Now().UTC(), Source: "manuel"})
		po = &p.Origins[len(p.Origins)-1]
	}
	if po == nil {
		a.Store.mu.Unlock()
		bad(w, "origine invalide (https://hôte[:port])")
		return
	}
	po.Status, po.Note = req.Status, req.Note+" — "+actor(r)
	a.Store.Put("pages", p.ID, p)
	b, _ := json.Marshal(p)
	name := p.Name
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "page.origin."+req.Status, name, o+" — "+req.Note)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(b)
}

// ---------------------------------------------------------------- 2. reports (direct or via collector)

func (a *App) pageByToken(tok string) *PaymentPage {
	for _, x := range a.Store.Pages {
		if x.ReportToken != "" && constEq(x.ReportToken, tok) {
			return x
		}
	}
	return nil
}

// ingestCSP processes one CSP report body for the page owning tok.
func (a *App) ingestCSP(tok string, raw []byte) int {
	a.Store.mu.RLock()
	p := a.pageByToken(tok)
	a.Store.mu.RUnlock()
	if p == nil {
		return 404
	}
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
				b, ok := m["body"].(map[string]any)
				if str(m["type"]) != "csp-violation" || !ok {
					continue
				}
				reports = append(reports, rep{str(b["documentURL"]), str(b["blockedURL"]), str(b["effectiveDirective"]), str(b["disposition"])})
			}
		}
	}
	var evs []*Event
	now := time.Now().UTC()
	a.Store.mu.Lock()
	p = a.pageByToken(tok)
	if p == nil {
		a.Store.mu.Unlock()
		return 404
	}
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
		if s := p.script(k); s != nil {
			s.LastSeen = now
			s.Sightings++
			continue // already known: no new alert
		}
		p.Scripts = append(p.Scripts, PageScript{Key: k, Src: rp.blocked, FirstSeen: now, LastSeen: now, Present: true, Status: "pending", Source: "csp-report", Runtime: true, Sightings: 1})
		evs = append(evs, &Event{Source: "csp", Path: p.URL + "#csp:" + rp.blocked, Action: "created", TS: now,
			RawAction: fmt.Sprintf("directive %s (%s) sur %s", rp.directive, nz(rp.disposition, "enforce"), rp.doc)})
	}
	a.Store.Put("pages", p.ID, p)
	h := a.Store.Hosts[p.HostID]
	a.Store.mu.Unlock()
	if len(evs) > 0 && h != nil {
		a.processEvents(h, evs)
	}
	return 204
}

// guardReport is sent by guard.js from customers' browsers.
type guardReport struct {
	V       int    `json:"v"`
	Session string `json:"sid"`
	Page    string `json:"page"`
	Scripts []struct {
		Src  string `json:"src"`
		SHA  string `json:"sha"` // inline: SHA-256 of the normalized code
		Late bool   `json:"late"`
	} `json:"scripts"`
	Origins []struct {
		Origin string `json:"o"`
		Type   string `json:"t"`
	} `json:"origins"`
	Forms []string `json:"forms"` // form action targets
}

var guardSessions sync.Map // pageID|key -> map[session]bool (bounded per key)

func (a *App) ingestGuard(tok string, raw []byte) int {
	var g guardReport
	if json.Unmarshal(raw, &g) != nil || g.V != 1 || len(g.Session) < 8 || len(g.Session) > 64 {
		return 400
	}
	now := time.Now().UTC()
	var evs []*Event
	a.Store.mu.Lock()
	p := a.pageByToken(tok)
	if p == nil {
		a.Store.mu.Unlock()
		return 404
	}
	h := a.Store.Hosts[p.HostID]
	minS := max(1, nz0(p.GuardMin, 3))
	learning := p.GuardAt.IsZero() // the very first report seeds the inventory (pending review)
	p.GuardAt = now
	// counts distinct sessions per key; alerts once the threshold is crossed,
	// so that a single customer's browser extension does not raise an alert.
	sighting := func(key string) (int, bool) {
		v, _ := guardSessions.LoadOrStore(p.ID+"|"+key, &sync.Map{})
		m := v.(*sync.Map)
		_, dup := m.LoadOrStore(g.Session, true)
		n := 0
		m.Range(func(_, _ any) bool { n++; return n < 1000 })
		return n, !dup
	}
	for i, s := range g.Scripts {
		if i >= 200 {
			break
		}
		var key, src, sha string
		inline := s.Src == ""
		switch {
		case inline && len(s.SHA) == 64:
			key, sha = "inline:"+strings.ToLower(s.SHA[:16]), strings.ToLower(s.SHA)
		case !inline:
			u, err := url.Parse(s.Src)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
				continue // extension://, data:, blob:
			}
			key, src = u.String(), u.String()
		default:
			continue
		}
		if ps := p.script(key); ps != nil {
			ps.LastSeen = now
			if _, nw := sighting(key); nw {
				ps.Sightings++
			}
			continue
		}
		n, _ := sighting(key)
		if n < minS && !learning {
			continue // wait for more independent sessions
		}
		ps := PageScript{Key: key, Src: src, Inline: inline, SHA256: sha, FirstSeen: now, LastSeen: now, Present: true, Status: "pending", Source: "guard", Runtime: s.Late, Sightings: n}
		path := p.URL + "#script:" + key
		if ref := a.changeRefFor(h, path, now); ref != "" {
			ps.Status, ps.Justification, ps.AuthorizedBy, ps.AuthorizedAt, ps.AuthorizedSHA = "authorized", "Déployé dans le cadre du changement "+ref, "changement "+ref, now, sha
		}
		p.Scripts = append(p.Scripts, ps)
		if !learning && ps.Status != "authorized" {
			evs = append(evs, &Event{Source: "guard", Path: path, Action: "created", SHA256: sha, TS: now,
				RawAction: fmt.Sprintf("script observé dans les navigateurs de %d client(s) distinct(s)%s : %s", n, ifs(s.Late, ", ajouté après le chargement"), nz(src, "code en ligne"))})
		}
	}
	for i, o := range g.Origins {
		if i >= 200 {
			break
		}
		org := originOf(o.Origin)
		if org == "" {
			continue
		}
		if po := p.origin(org); po != nil {
			po.LastSeen = now
			po.Types = addType(po.Types, o.Type)
			if _, nw := sighting("o:" + org); nw {
				po.Sightings++
			}
			continue
		}
		n, _ := sighting("o:" + org)
		if n < minS && !learning {
			continue
		}
		po := PageOrigin{Origin: org, Types: []string{o.Type}, FirstSeen: now, LastSeen: now, Status: "pending", Source: "guard", Sightings: n}
		if org == originOf(p.URL) {
			po.Status, po.Note = "authorized", "origine de la page"
		}
		p.Origins = append(p.Origins, po)
		if !learning && po.Status != "authorized" {
			evs = append(evs, &Event{Source: "guard", Path: p.URL + "#origin:" + org, Action: "created", TS: now,
				RawAction: fmt.Sprintf("destination %s (%s) contactée dans les navigateurs de %d client(s)", org, o.Type, n)})
		}
	}
	for _, f := range g.Forms {
		org := originOf(f)
		if org == "" || org == originOf(p.URL) {
			continue
		}
		if po := p.origin(org); po != nil && po.Status == "authorized" {
			continue
		}
		key := "form:" + org
		if n, nw := sighting(key); nw && n == minS {
			evs = append(evs, &Event{Source: "guard", Path: p.URL + "#form:" + org, Action: "modified", TS: now,
				RawAction: "le formulaire de paiement soumet vers une origine non autorisée : " + f})
		}
	}
	a.Store.Put("pages", p.ID, p)
	a.Store.mu.Unlock()
	if len(evs) > 0 && h != nil {
		a.processEvents(h, evs)
	}
	return 204
}

func reportRateOK(pageKey string) bool {
	key := pageKey + "|" + time.Now().Format("200601021504")
	n, _ := cspRate.LoadOrStore(key, new(int))
	*n.(*int)++
	return *n.(*int) <= 240
}

// direct endpoints (when the bank chooses to expose them)
func (a *App) cspReport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if !reportRateOK(r.PathValue("token")) {
		w.WriteHeader(429)
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	w.WriteHeader(a.ingestCSP(r.PathValue("token"), raw))
}

func (a *App) guardReport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if !reportRateOK("g" + r.PathValue("token")) {
		w.WriteHeader(429)
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	w.WriteHeader(a.ingestGuard(r.PathValue("token"), raw))
}

func (a *App) serveGuard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Write(GuardJS)
}

// ---------------------------------------------------------------- collector pull

// Collector is a DMZ relay (sentinel-fim-collector) polled by the server.
type Collector struct {
	Name      string `json:"name"`
	URL       string `json:"url"`        // pull address reached by the server (DMZ, internal side)
	PublicURL string `json:"public_url"` // address published to customers' browsers
	Token     string `json:"token"`      // pull token, sealed at rest
	CA        string `json:"ca,omitempty"`
}

// CollectedItem is the wire format shared with cmd/sentinel-fim-collector.
type CollectedItem struct {
	Seq   int64     `json:"seq"`
	Kind  string    `json:"kind"` // csp | guard
	Token string    `json:"token"`
	TS    time.Time `json:"ts"`
	Body  string    `json:"body"`
}

var collectorState sync.Map // name -> status map

func (a *App) pullCollectors() {
	for _, c := range a.Settings().Collectors {
		st := map[string]any{"name": c.Name, "at": time.Now().UTC()}
		n, err := a.pullCollector(c)
		st["items"] = n
		if err != nil {
			st["error"] = err.Error()
		}
		collectorState.Store(c.Name, st)
	}
}

func (a *App) pullCollector(c Collector) (int, error) {
	tok, err := a.unseal(c.Token)
	if err != nil {
		tok = c.Token
	}
	cl, err := httpClientWithCA(c.CA)
	if err != nil {
		return 0, err
	}
	total := 0
	for round := 0; round < 20; round++ {
		req, _ := http.NewRequest("GET", strings.TrimRight(c.URL, "/")+"/v1/pull?max=500", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := cl.Do(req)
		if err != nil {
			return total, err
		}
		var items []CollectedItem
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&items)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return total, fmt.Errorf("collecteur : HTTP %d", resp.StatusCode)
		}
		if err != nil {
			return total, err
		}
		if len(items) == 0 {
			return total, nil
		}
		var last int64
		for _, it := range items {
			switch it.Kind {
			case "csp":
				a.ingestCSP(it.Token, []byte(it.Body))
			case "guard":
				a.ingestGuard(it.Token, []byte(it.Body))
			}
			last = max(last, it.Seq)
		}
		total += len(items)
		ack, _ := http.NewRequest("POST", strings.TrimRight(c.URL, "/")+"/v1/ack?upto="+fmt.Sprint(last), nil)
		ack.Header.Set("Authorization", "Bearer "+tok)
		if r2, err := cl.Do(ack); err == nil {
			r2.Body.Close()
		}
	}
	return total, nil
}

func (a *App) apiCollectors(w http.ResponseWriter, r *http.Request) {
	out := []any{}
	for _, c := range a.Settings().Collectors {
		v, ok := collectorState.Load(c.Name)
		if !ok {
			v = map[string]any{"name": c.Name}
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"collectors": out, "browser": findBrowser(a.Settings().BrowserPath)})
}

func httpClientWithCA(caPEM string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(caPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, errors.New("certificat d'autorité du collecteur illisible")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: tr}, nil
}

// purgeRates drops rate-limit counters of past minutes.
func purgeRates() {
	cur := time.Now().Format("200601021504")
	cspRate.Range(func(k, _ any) bool {
		if !strings.HasSuffix(k.(string), cur) {
			cspRate.Delete(k)
		}
		return true
	})
}

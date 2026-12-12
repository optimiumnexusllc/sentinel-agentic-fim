// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Audit-ready compliance evidence (PCI DSS v4.0, DORA, ISO/IEC 27001:2022,
// SWIFT CSCF). The report gathers evidence produced by the platform; it does
// not by itself certify compliance — that assessment belongs to the QSA /
// auditor.

package saf

import (
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"
)

type control struct {
	Ref, Title, Evidence string
	Status               string // ok | warn | ko
}

type reportData struct {
	Brand                                         Brand
	Org, Framework, FrameworkName, Period, User   string
	Generated                                     string
	Hosts, Online, Realtime, Profiles, Paths      int
	Events, Unauthorized, Authorized, Blocked     int
	AlertsTotal, AlertsOpen, AlertsCritical       int
	MTTA, MTTR                                    string
	Baselines, BaselineHosts, Drift               int
	Audit                                         AuditVerify
	KeyFP, CAFP                                   string
	Classif                                       template.CSS
	Controls                                      []control
	TopUnauth                                     []*Event
	Changes                                       []*Change
	Score                                         int
	HealthTotal, HealthOpen, SealCount            int
	SealsOK                                       bool
	Pages, ScriptsOK, ScriptsPending              int
	MFAUsers, Users, ComparedWeek, BaselinedHosts int
	FourEyes                                      bool
	Versions                                      int
	Incidents                                     []*Alert
	Primary, Secondary                            template.CSS
	Logo                                          template.HTML
}

var frameworks = map[string]string{
	"pci":      "PCI DSS v4.0.1 — Exigences 10 et 11.5",
	"dora":     "Règlement (UE) 2022/2554 — DORA, articles 9 et 10",
	"iso27001": "ISO/IEC 27001:2022 — Annexe A (8.9, 8.15, 8.16, 8.32)",
	"swift":    "SWIFT CSCF — contrôles 6.2 et 6.4",
}

func (a *App) apiReport(w http.ResponseWriter, r *http.Request) {
	fw := r.URL.Query().Get("framework")
	if frameworks[fw] == "" {
		fw = "pci"
	}
	days := clamp(qInt(r, "days", 30), 1, 400)
	from := time.Now().AddDate(0, 0, -days)
	loc := a.loc
	d := reportData{Brand: a.brand(), Org: a.Settings().OrgName, Framework: fw, FrameworkName: frameworks[fw], User: actor(r),
		Period: from.In(loc).Format("02/01/2006") + " — " + time.Now().In(loc).Format("02/01/2006"), Generated: time.Now().In(loc).Format("02/01/2006 15:04 MST"),
		KeyFP: a.signFP, CAFP: a.caFP, Primary: template.CSS(a.brand().Primary), Secondary: template.CSS(a.brand().Secondary),
		Classif: template.CSS(nz(a.brand().ClassificationColor, "#b45309"))}

	evs := a.Store.EventsCopy(func(e *Event) bool { return e.TS.After(from) }, 0)
	for _, e := range evs {
		d.Events++
		if e.Authorized {
			d.Authorized++
		} else if e.Action != "read" {
			d.Unauthorized++
			if len(d.TopUnauth) < 40 && sevRank(e.Severity) >= 2 {
				d.TopUnauth = append(d.TopUnauth, e)
			}
		}
		if e.Blocked {
			d.Blocked++
		}
	}
	s := a.Store
	s.mu.RLock()
	for _, h := range s.Hosts {
		d.Hosts++
		if hostOnline(h) || time.Since(h.RealtimeLastSeen) < 3*time.Minute {
			d.Online++
		}
		if h.RealtimeSensor {
			d.Realtime++
		}
	}
	for _, p := range s.Profiles {
		if p.Enabled {
			d.Profiles++
			d.Paths += len(p.Paths)
		}
	}
	var ack, res time.Duration
	var nA, nR int
	for _, al := range s.Alerts {
		if al.CreatedAt.Before(from) {
			continue
		}
		d.AlertsTotal++
		if al.Status == "new" || al.Status == "acknowledged" || al.Status == "investigating" {
			d.AlertsOpen++
		}
		if al.Severity == "critical" {
			d.AlertsCritical++
		}
		if !al.AckAt.IsZero() {
			ack += al.AckAt.Sub(al.CreatedAt)
			nA++
		}
		if !al.ResolvedAt.IsZero() {
			res += al.ResolvedAt.Sub(al.CreatedAt)
			nR++
		}
	}
	bh := map[string]bool{}
	week := map[string]bool{}
	for _, b := range s.Baselines {
		if b.Status == "signed" && !b.Superseded {
			d.Baselines++
			bh[b.HostID] = true
			d.Drift += len(b.Drift)
			if time.Since(b.LastCheckAt) < 7*24*time.Hour || time.Since(b.CreatedAt) < 7*24*time.Hour {
				week[b.HostID] = true
			}
		}
	}
	d.BaselineHosts, d.BaselinedHosts, d.ComparedWeek = len(bh), len(bh), len(week)
	for _, al := range s.Alerts {
		if al.Kind == "health" && al.CreatedAt.After(from) {
			d.HealthTotal++
			if al.Status == "new" || al.Status == "acknowledged" || al.Status == "investigating" {
				d.HealthOpen++
			}
		}
		if al.Incident != nil && al.Incident.Major && al.CreatedAt.After(from) {
			d.Incidents = append(d.Incidents, al)
		}
	}
	for _, pg := range s.Pages {
		if !pg.Enabled {
			continue
		}
		d.Pages++
		for _, sc := range pg.Scripts {
			if sc.Status == "authorized" {
				d.ScriptsOK++
			} else if sc.Status == "pending" && sc.Present {
				d.ScriptsPending++
			}
		}
	}
	for _, u := range s.Users {
		if !u.Disabled {
			d.Users++
			if u.MFAEnabled {
				d.MFAUsers++
			}
		}
	}
	d.Versions = len(s.Versions)
	d.FourEyes = a.fourEyesEffective()
	for _, c := range s.Changes {
		if c.End.After(from) && len(d.Changes) < 40 {
			d.Changes = append(d.Changes, c)
		}
	}
	s.mu.RUnlock()
	sort.Slice(d.Changes, func(i, j int) bool { return d.Changes[i].Start.After(d.Changes[j].Start) })
	dur := func(t time.Duration, n int) string {
		if n == 0 {
			return "—"
		}
		m := (t / time.Duration(n)).Round(time.Minute)
		if m < time.Hour {
			return fmt.Sprintf("%d min", int(m.Minutes()))
		}
		return fmt.Sprintf("%.1f h", m.Hours())
	}
	d.MTTA, d.MTTR = dur(ack, nA), dur(res, nR)
	d.Audit = a.VerifyAudit()
	a.sealSegments()
	var seals []SealStatus
	d.SealsOK, seals = a.verifySeals()
	d.SealCount = len(seals)

	st := func(ok, warn bool) string {
		if ok {
			return "ok"
		}
		if warn {
			return "warn"
		}
		return "ko"
	}
	cov := d.Hosts > 0 && d.Online == d.Hosts
	fimDeployed := d.Hosts > 0 && d.Profiles > 0
	triaged := d.AlertsOpen == 0
	baselined := d.Hosts > 0 && d.BaselineHosts == d.Hosts
	ev := func(f string, args ...any) string { return fmt.Sprintf(f, args...) }

	common := []control{
		{"FIM-1", "Mécanisme de détection des modifications déployé sur les actifs du périmètre",
			ev("%d actif(s) enrôlé(s), %d en ligne, %d avec capteur noyau temps réel ; %d profil(s) actif(s) couvrant %d chemin(s).", d.Hosts, d.Online, d.Realtime, d.Profiles, d.Paths), st(cov && fimDeployed, fimDeployed)},
		{"FIM-2", "Alerte du personnel en cas de modification non autorisée",
			ev("%d modification(s) non autorisée(s) détectée(s), %d alerte(s) émise(s) dont %d critique(s) ; délai moyen de prise en charge %s, de résolution %s.", d.Unauthorized, d.AlertsTotal, d.AlertsCritical, d.MTTA, d.MTTR), st(triaged, d.AlertsTotal > 0 || d.Unauthorized == 0)},
		{"FIM-3", "Comparaison avec une référence approuvée (baseline)",
			ev("%d référence(s) signée(s) Ed25519 couvrant %d/%d actif(s) ; %d écart(s) en cours.", d.Baselines, d.BaselineHosts, d.Hosts, d.Drift), st(baselined && d.Drift == 0, d.Baselines > 0)},
		{"FIM-4", "Rapprochement avec la gestion des changements",
			ev("%d modification(s) couverte(s) par un changement approuvé ; %d ticket(s) actif(s) sur la période.", d.Authorized, len(d.Changes)), st(len(d.Changes) > 0, true)},
		{"FIM-5", "Intégrité et inaltérabilité des journaux de l'outil",
			ev("Journal d'audit chaîné SHA-256 : %d entrée(s), intégrité %s ; tête signée par la clé %s.", d.Audit.Entries, map[bool]string{true: "vérifiée", false: "ROMPUE"}[d.Audit.OK], d.KeyFP), st(d.Audit.OK, false)},
	}
	common = append(common,
		control{"FIM-6", "Détection et traitement des défaillances des mécanismes de détection",
			ev("%d défaillance(s) d'agent détectée(s) et alertée(s) automatiquement sur la période, %d non résolue(s) ; seuil de silence : %d min ; rétablissement clos automatiquement et tracé.", d.HealthTotal, d.HealthOpen, a.Settings().HealthMinutes), st(d.HealthOpen == 0, true)},
		control{"FIM-7", "Protection des journaux contre l'altération",
			ev("Segments d'événements scellés quotidiennement (SHA-256 chaîné, signature Ed25519) : %d sceau(x), intégrité %s ; détection de troncature et de changement de droits des journaux d'audit des actifs ; transport SIEM %s.", d.SealCount, map[bool]string{true: "vérifiée", false: "ROMPUE"}[d.SealsOK], map[bool]string{true: "chiffré TLS", false: "syslog"}[a.Settings().SyslogProto == "tls"]), st(d.SealsOK, false)},
		control{"FIM-8", "Comparaison au moins hebdomadaire avec la référence approuvée",
			ev("%d/%d actif(s) disposant d'une référence comparé(s) depuis moins de 7 jours ; %d version(s) de contenu de fichiers conservée(s) pour l'analyse des différences.", d.ComparedWeek, d.BaselinedHosts, d.Versions), st(d.BaselinedHosts > 0 && d.ComparedWeek == d.BaselinedHosts, d.ComparedWeek > 0)},
		control{"FIM-9", "Contrôle des accès à la plateforme",
			ev("Authentification à deux facteurs active pour %d/%d compte(s) ; verrouillage après 6 échecs pendant 30 min ; expiration de session après 15 min d'inactivité ; refus des 4 derniers mots de passe ; désactivation après 90 jours d'inactivité ; principe des quatre yeux %s.", d.MFAUsers, d.Users, map[bool]string{true: "actif", false: "INACTIF (désactivé ou moins de deux administrateurs)"}[d.FourEyes]), st(d.Users > 0 && d.MFAUsers == d.Users && d.FourEyes, d.MFAUsers > 0)},
	)
	if fw != "swift" {
		pageStatus := "na"
		if d.Pages > 0 {
			pageStatus = st(d.ScriptsPending == 0, true)
		}
		common = append(common, control{"FIM-10", "Intégrité des scripts et en-têtes des pages de paiement",
			ev("%d page(s) de paiement surveillée(s) ; %d script(s) autorisé(s) avec justification écrite, %d en attente d'autorisation ; contrôle des en-têtes de sécurité et rapports CSP des navigateurs.", d.Pages, d.ScriptsOK, d.ScriptsPending), pageStatus})
	}
	mapping := map[string][]string{
		"pci":      {"11.5.2", "11.5.2", "11.5.2 / 1.2.7", "6.5.1 / 6.5.2", "10.3.2 / 10.3.4", "10.7.2 / 10.7.3", "10.3.3 / 10.3.4 / 10.5.1", "11.5.2", "8.2.8 / 8.3.4 / 8.3.7 / 8.4.2", "6.4.3 / 11.6.1"},
		"dora":     {"Art. 9.2 / 10.1", "Art. 10.1 / 17", "Art. 9.4(c)", "Art. 9.4(e)", "Art. 9.3(b) / 12", "Art. 10.1 / 10.3", "Art. 9.3(b) / 12.1", "Art. 9.4(c)", "Art. 9.4(c)-(d)", "Art. 9.2"},
		"iso27001": {"A.8.16", "A.8.16 / A.5.25", "A.8.9", "A.8.32", "A.8.15", "A.8.16 / A.5.26", "A.8.15", "A.8.9", "A.5.15 / A.8.5", "A.8.26 / A.8.28"},
		"swift":    {"6.2", "6.4", "6.2", "6.2 / 2.2", "6.4", "6.4", "6.4", "6.2", "4.2 / 5.1"},
	}[fw]
	for i, c := range common {
		c.Ref = mapping[i]
		d.Controls = append(d.Controls, c)
	}
	score, n := 0, 0
	for _, c := range d.Controls {
		if c.Status == "na" {
			continue
		}
		n++
		score += map[string]int{"ok": 100, "warn": 50}[c.Status]
	}
	if n > 0 {
		d.Score = score / n
	}
	d.Logo = a.reportLogo(d.Brand)
	a.Audit(actor(r), clientIP(r), "report.generate", fw, d.Period)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:")
	if err := reportTpl.Execute(w, d); err != nil {
		fmt.Fprint(w, "erreur de rendu : ", template.HTMLEscapeString(err.Error()))
	}
}

var reportTpl = template.Must(template.New("r").Funcs(template.FuncMap{
	"dt": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("02/01/2006 15:04")
	},
	"up": strings.ToUpper,
	"actfr": func(a string) string {
		if v := actionLabel[a]; v != "" {
			return v
		}
		return a
	},
	"sevfr": func(s string) string {
		return map[string]string{"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible"}[s]
	},
	"join": strings.Join,
	"nz":   nz,
	"stlabel": func(s string) string {
		return map[string]string{"ok": "Conforme", "warn": "À renforcer", "ko": "Écart", "na": "Non applicable"}[s]
	},
}).Parse(`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Rapport de conformité FIM — {{.FrameworkName}}</title>
<style>
@page{size:A4;margin:16mm 14mm}
*{box-sizing:border-box}body{font-family:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;color:#0f172a;margin:0;font-size:11pt;line-height:1.45}
.wrap{max-width:900px;margin:0 auto;padding:28px}
header{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:3px solid {{.Primary}};padding-bottom:14px;margin-bottom:22px}
.brand{font-weight:800;letter-spacing:.08em;font-size:13pt}.brand small{display:block;font-weight:500;letter-spacing:0;color:#475569;font-size:9pt}
h1{font-size:20pt;margin:0 0 4px}h2{font-size:13pt;margin:26px 0 10px;padding-bottom:4px;border-bottom:1px solid #e2e8f0}
.meta{color:#475569;font-size:9.5pt}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.kpi{border:1px solid #e2e8f0;border-radius:10px;padding:10px 12px}
.kpi b{display:block;font-size:18pt}.kpi span{font-size:8.5pt;color:#475569;text-transform:uppercase;letter-spacing:.04em}
table{width:100%;border-collapse:collapse;font-size:9.5pt}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e2e8f0;vertical-align:top}
th{background:#f8fafc;font-size:8.5pt;text-transform:uppercase;letter-spacing:.04em;color:#475569}
.st{font-weight:700;border-radius:999px;padding:2px 9px;font-size:8.5pt;white-space:nowrap}.ok{background:#dcfce7;color:#166534}.warn{background:#fef9c3;color:#854d0e}.ko{background:#fee2e2;color:#991b1b}.na{background:#f1f5f9;color:#475569}
.score{font-size:30pt;font-weight:800;color:{{.Primary}}}.mono{font-family:ui-monospace,Consolas,monospace;font-size:8.5pt;word-break:break-all}
.note{font-size:8.5pt;color:#64748b;margin-top:26px;border-top:1px solid #e2e8f0;padding-top:10px}
.sign{display:grid;grid-template-columns:1fr 1fr;gap:30px;margin-top:30px}.sign div{border-top:1px solid #94a3b8;padding-top:6px;font-size:9pt;color:#475569;height:60px}
.print{position:fixed;top:14px;right:14px;background:{{.Primary}};color:#0f172a;border:0;border-radius:8px;padding:9px 14px;font-weight:700;cursor:pointer}
.brand img,.brand svg{height:34px;width:auto;max-width:220px;display:block;margin-bottom:6px}
.classif{text-align:center;font-weight:700;letter-spacing:.12em;font-size:8.5pt;text-transform:uppercase;color:#fff;background:{{.Classif}};padding:4px;margin:-28px -28px 18px}
.wmark{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;font-size:90pt;font-weight:800;color:rgba(15,23,42,.05);transform:rotate(-30deg);pointer-events:none;z-index:0;text-transform:uppercase}
.footer{font-size:8.5pt;color:#475569;margin-top:10px;white-space:pre-line}
@media print{.print{display:none}.wrap{padding:0}.classif{margin:0 0 18px}}
</style></head><body><div class="wrap">
{{if .Brand.Classification}}<div class="classif">{{.Brand.Classification}}</div>{{end}}{{if .Brand.ReportWatermark}}<div class="wmark">{{.Brand.ReportWatermark}}</div>{{end}}
<header><div class="brand">{{.Logo}}{{.Brand.Name}}<small>{{if .Brand.ReportTitle}}{{.Brand.ReportTitle}}{{else}}Rapport de conformité — intégrité des fichiers{{end}}</small></div>
<div class="meta">{{.Org}}<br>Généré le {{.Generated}} par {{.User}}</div></header>
<h1>{{.FrameworkName}}</h1>
<p class="meta">Période analysée : {{.Period}} · Référentiel : {{up .Framework}}</p>
<div style="display:flex;gap:24px;align-items:center;margin:18px 0"><div class="score">{{.Score}}/100</div>
<div class="meta">Indice de maîtrise calculé sur les contrôles ci-dessous. Ce rapport rassemble des éléments de preuve produits automatiquement par la plateforme ; il ne constitue pas à lui seul une attestation de conformité, qui relève de l'évaluateur (QSA, auditeur interne ou externe).</div></div>
<div class="kpis">
<div class="kpi"><b>{{.Hosts}}</b><span>Actifs surveillés</span></div>
<div class="kpi"><b>{{.Events}}</b><span>Événements d'intégrité</span></div>
<div class="kpi"><b>{{.Unauthorized}}</b><span>Modifications non autorisées</span></div>
<div class="kpi"><b>{{.Baselines}}</b><span>Références signées</span></div>
<div class="kpi"><b>{{.AlertsTotal}}</b><span>Alertes émises</span></div>
<div class="kpi"><b>{{.AlertsOpen}}</b><span>Alertes ouvertes</span></div>
<div class="kpi"><b>{{.MTTA}}</b><span>Délai moyen de prise en charge</span></div>
<div class="kpi"><b>{{.Blocked}}</b><span>Écritures bloquées (noyau)</span></div>
</div>
<h2>Correspondance des contrôles</h2>
<table><tr><th style="width:90px">Exigence</th><th>Contrôle</th><th>Éléments de preuve</th><th>Statut</th></tr>
{{range .Controls}}<tr><td><b>{{.Ref}}</b></td><td>{{.Title}}</td><td>{{.Evidence}}</td><td><span class="st {{.Status}}">{{stlabel .Status}}</span></td></tr>{{end}}
</table>
<h2>Modifications non autorisées significatives</h2>
{{if .TopUnauth}}<table><tr><th>Date</th><th>Actif</th><th>Fichier</th><th>Action</th><th>Auteur</th><th>Risque</th></tr>
{{range .TopUnauth}}<tr><td>{{dt .TS}}</td><td>{{.Hostname}}</td><td class="mono">{{.Path}}</td><td>{{actfr .Action}}</td><td>{{.Process}} {{.User}}</td><td>{{.Risk}} ({{sevfr .Severity}})</td></tr>{{end}}</table>
{{else}}<p class="meta">Aucune modification non autorisée de sévérité moyenne ou supérieure sur la période.</p>{{end}}
<h2>Changements approuvés rapprochés</h2>
{{if .Changes}}<table><tr><th>Référence</th><th>Objet</th><th>Fenêtre</th><th>État</th><th>Modifications couvertes</th></tr>
{{range .Changes}}<tr><td><b>{{.Ref}}</b><br><span class="meta">{{.Source}}</span></td><td>{{.Title}}</td><td>{{dt .Start}} → {{dt .End}}</td><td>{{.State}}</td><td>{{.Matched}}</td></tr>{{end}}</table>
{{else}}<p class="meta">Aucun changement enregistré sur la période.</p>{{end}}
{{if .Incidents}}<h2>Incidents majeurs (DORA)</h2>
<table><tr><th>Alerte</th><th>Qualifié le</th><th>Notification initiale</th><th>Rapport intermédiaire</th><th>Rapport final</th></tr>
{{range .Incidents}}<tr><td><b>#{{.Seq}}</b> {{.Title}}<br><span class="meta">{{.Hostname}}{{if .Incident.Reference}} · réf. {{.Incident.Reference}}{{end}}</span></td><td>{{dt .Incident.ClassifiedAt}}</td>
<td>échéance {{dt .Incident.InitialDue}}<br>{{if not .Incident.InitialSentAt.IsZero}}<span class="st ok">transmise {{dt .Incident.InitialSentAt}}</span>{{else}}<span class="st warn">à transmettre</span>{{end}}</td>
<td>échéance {{dt .Incident.IntermediateDue}}<br>{{if not .Incident.IntermediateSentAt.IsZero}}<span class="st ok">transmis</span>{{end}}</td>
<td>échéance {{dt .Incident.FinalDue}}<br>{{if not .Incident.FinalSentAt.IsZero}}<span class="st ok">transmis</span>{{end}}</td></tr>{{end}}</table>{{end}}
<h2>Intégrité de l'outil</h2>
<table>
<tr><th>Journal d'audit</th><td>{{if .Audit.OK}}<span class="st ok">Chaîne intègre</span>{{else}}<span class="st ko">Rupture à l'entrée {{.Audit.BrokenAt}} : {{.Audit.Reason}}</span>{{end}} — {{.Audit.Entries}} entrées</td></tr>
<tr><th>Tête de chaîne</th><td class="mono">{{.Audit.Head}}</td></tr>
<tr><th>Signature de la tête</th><td class="mono">{{.Audit.Signature}}</td></tr>
<tr><th>Clé de signature Ed25519</th><td class="mono">{{.KeyFP}}</td></tr>
<tr><th>Sceaux des segments d'événements</th><td>{{if .SealsOK}}<span class="st ok">Intègres</span>{{else}}<span class="st ko">Altération détectée</span>{{end}} — {{.SealCount}} sceau(x) quotidien(s)</td></tr>
<tr><th>Autorité TLS des agents (SHA-256)</th><td class="mono">{{.CAFP}}</td></tr>
</table>
<div class="sign"><div>Responsable de la sécurité des systèmes d'information</div><div>Auditeur / évaluateur</div></div>
{{if .Brand.ReportFooter}}<p class="footer">{{.Brand.ReportFooter}}</p>{{end}}
<p class="note">Document produit par {{.Brand.Name}} {{.Brand.Version}} — {{nz .Brand.LegalName .Brand.Vendor}}{{if .Brand.Copyright}} · {{.Brand.Copyright}}{{end}}. Les références signées peuvent être vérifiées de manière indépendante avec OpenSSL (export depuis la console, rubrique Références).</p>
</div><button class="print" onclick="window.print()">Imprimer / PDF</button></body></html>`))

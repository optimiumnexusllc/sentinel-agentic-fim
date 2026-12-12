// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRollbackPlanAndPolicy(t *testing.T) {
	a := newTestApp(t)
	h := &Host{ID: "h1", Hostname: "srv-pay-01", Platform: "linux", AgentKind: "native", NodeKeyHash: "x"}
	a.Store.mu.Lock()
	a.Store.Hosts[h.ID] = h
	good := []byte("plafond=1000\r\nmot_de_passe=Secret-123\r\n") // CRLF and a secret: the exact bytes come back
	v := a.storeVersion(h, "/etc/banque/limites.conf", good, &Carve{})
	a.Store.mu.Unlock()
	if v == nil || !v.Restorable || v.Redacted == 0 {
		t.Fatalf("version : %+v", v)
	}
	now := time.Now().UTC()
	a.processEvents(h, []*Event{{Source: "audit", Path: "/etc/banque/limites.conf", Action: "modified", SHA256: shaHex("plafond=999999\n"), PrevSHA256: v.SHA256, Process: "/usr/bin/vi", TS: now},
		{Source: "audit", Path: "/var/www/up.php", Action: "created", SHA256: shaHex("evil"), Process: "/usr/sbin/apache2", TS: now},
		{Source: "audit", Path: "/etc/banque/autre.conf", Action: "modified", SHA256: shaHex("b"), PrevSHA256: shaHex("a"), Process: "/usr/bin/vi", TS: now}})
	ev := map[string]*Event{}
	for _, e := range a.Store.Events(nil, 10) {
		ev[e.Path] = e
	}
	plan := func(id string) map[string]any {
		r := httptest.NewRequest("GET", "/api/events/"+id+"/rollback", nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		a.apiRollbackPlan(w, r)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	if p := plan(ev["/etc/banque/autre.conf"].ID); p["possible"] != false || !strings.Contains(p["reason"].(string), "non capturé") {
		t.Fatalf("version absente : %v", p)
	}
	if p := plan(ev["/var/www/up.php"].ID); p["possible"] != true || !strings.Contains(p["summary"].(string), "quarantaine") {
		t.Fatalf("création : %v", p)
	}
	id := ev["/etc/banque/limites.conf"].ID
	if p := plan(id); p["possible"] != true {
		t.Fatalf("modification : %v", p)
	}
	r := httptest.NewRequest("POST", "/api/events/"+id+"/rollback", nil)
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	a.apiRollback(w, r)
	if w.Code != 200 {
		t.Fatalf("demande : %d %s", w.Code, w.Body.String())
	}
	// the host record keeps the content sealed; the signed policy carries it in clear
	a.Store.mu.Lock()
	hj, _ := json.Marshal(h)
	doc, _ := a.signedPolicy(h)
	a.Store.mu.Unlock()
	if strings.Contains(string(hj), base64.StdEncoding.EncodeToString(good)) || strings.Contains(string(hj), "Secret-123") {
		t.Fatal("contenu en clair dans la fiche de l'hôte")
	}
	var pol struct {
		Commands []AgentCommand `json:"commands"`
	}
	json.Unmarshal([]byte(doc), &pol)
	if len(pol.Commands) != 1 || pol.Commands[0].Args["op"] != "restore" || pol.Commands[0].Args["content"] != base64.StdEncoding.EncodeToString(good) ||
		pol.Commands[0].Args["expect"] != shaHex("plafond=999999\n") || pol.Commands[0].Args["content_sealed"] != "" {
		t.Fatalf("commande signée : %+v", pol.Commands)
	}
	// once acknowledged, the sealed content is dropped
	a.Store.mu.Lock()
	a.onAgentAck(h, map[string]any{"id": pol.Commands[0].ID, "status": "done", "detail": "version précédente restaurée"})
	left := h.AgentCommands[len(h.AgentCommands)-1].Args["content_sealed"]
	a.Store.mu.Unlock()
	if left != "" {
		t.Fatal("contenu scellé conservé après exécution")
	}
}

// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Four-eyes principle (segregation of duties — EBA ICT & security risk
// management guidelines, DORA art. 9): operations that weaken monitoring are
// filed as approval requests and executed only after a second administrator
// approves them. The exact request is replayed through the normal handler,
// so validation and audit are identical to a direct call.

package saf

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"time"
)

// fourEyesEffective: the control needs at least two active administrators;
// with a single one it cannot apply (bootstrap) and is reported as a gap.
func (a *App) fourEyesEffective() bool {
	return a.Settings().FourEyes && a.activeAdmins.Load() >= 2
}

// recountAdmins refreshes the lock-free admin counter. Caller holds s.mu.
func (a *App) recountAdmins() {
	n := int32(0)
	for _, u := range a.Store.Users {
		if u.Role == "admin" && !u.Disabled {
			n++
		}
	}
	a.activeAdmins.Store(n)
}

// needsFourEyes is lock-free: callable with or without s.mu held.
func (a *App) needsFourEyes(r *http.Request) bool {
	return approvalFrom(r) == nil && a.fourEyesEffective()
}

// fileApproval records a pending request and answers 202.
func (a *App) fileApproval(w http.ResponseWriter, r *http.Request, kind, summary string, body any) {
	raw := []byte("")
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	ap := &Approval{ID: newID("apr"), Kind: kind, Summary: summary, Method: r.Method, Path: r.URL.Path, Body: string(raw),
		RequestedBy: actor(r), RequestedAt: time.Now().UTC(), Status: "pending"}
	a.Store.mu.Lock()
	a.Store.Approvals[ap.ID] = ap
	a.Store.Put("approvals", ap.ID, ap)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "approval.requested", kind, summary)
	a.hub.Publish("approval", ap)
	writeJSON(w, 202, map[string]any{"approval_required": true, "approval_id": ap.ID,
		"message": "Opération sensible : elle sera exécutée après validation par un second administrateur (principe des quatre yeux)."})
}

func (a *App) apiApprovals(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	out := []*Approval{}
	for _, ap := range a.Store.Approvals {
		if ap.Status == "pending" && time.Since(ap.RequestedAt) > 7*24*time.Hour {
			ap.Status = "expired"
			a.Store.Put("approvals", ap.ID, ap)
		}
		out = append(out, ap)
	}
	a.Store.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.After(out[j].RequestedAt) })
	if len(out) > 300 {
		out = out[:300]
	}
	writeJSON(w, 200, out)
}

func (a *App) apiApprovalDecide(w http.ResponseWriter, r *http.Request) {
	var req struct{ Decision, Comment string }
	if readJSON(r, &req) != nil || (req.Decision != "approve" && req.Decision != "reject") {
		bad(w, "décision invalide")
		return
	}
	me := userFrom(r)
	a.Store.mu.Lock()
	ap := a.Store.Approvals[r.PathValue("id")]
	if ap == nil || ap.Status != "pending" {
		a.Store.mu.Unlock()
		bad(w, "demande introuvable ou déjà traitée")
		return
	}
	if strings.EqualFold(ap.RequestedBy, me.Username) {
		a.Store.mu.Unlock()
		writeJSON(w, 403, map[string]any{"error": "le demandeur ne peut pas valider sa propre demande"})
		return
	}
	ap.DecidedBy, ap.DecidedAt, ap.Comment = me.Username, time.Now().UTC(), req.Comment
	if req.Decision == "reject" {
		ap.Status = "rejected"
		a.Store.Put("approvals", ap.ID, ap)
		a.Store.mu.Unlock()
		a.Audit(me.Username, clientIP(r), "approval.rejected", ap.Kind, ap.Summary+" — demandé par "+ap.RequestedBy)
		a.hub.Publish("approval", ap)
		writeJSON(w, 200, ap)
		return
	}
	a.Store.mu.Unlock()

	// Replay the original request with the requester's identity.
	rq := httptest.NewRequest(ap.Method, ap.Path, bytes.NewReader([]byte(ap.Body)))
	rq.RemoteAddr = r.RemoteAddr
	rq = rq.WithContext(context.WithValue(rq.Context(), approvedKey{}, ap))
	rec := httptest.NewRecorder()
	a.mux.ServeHTTP(rec, rq)

	a.Store.mu.Lock()
	if rec.Code >= 200 && rec.Code < 300 {
		ap.Status = "approved"
	} else {
		ap.Status = "failed"
	}
	res := rec.Body.String()
	if len(res) > 500 {
		res = res[:500]
	}
	ap.Result = fmt.Sprintf("%d %s", rec.Code, strings.TrimSpace(res))
	a.Store.Put("approvals", ap.ID, ap)
	a.Store.mu.Unlock()
	a.Audit(me.Username, clientIP(r), "approval."+ap.Status, ap.Kind, ap.Summary+" — demandé par "+ap.RequestedBy)
	a.hub.Publish("approval", ap)
	writeJSON(w, 200, ap)
}

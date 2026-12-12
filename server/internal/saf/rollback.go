// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — rollback of a change from its event.
//
// Every captured version keeps an exact copy, sealed (AES-256-GCM, key
// derived from the server key). From an event, rollback writes the previous
// content back (modified or deleted file) or moves a created file to the
// agent's quarantine. The order travels in the signed policy with the SHA-256
// of the content and the expected current content: the agent never
// overwrites a newer change. Four-eyes principle when it is active.

package saf

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (a *App) sealBytes(b []byte, aad string) string {
	blk, _ := aes.NewCipher(a.sealKey())
	g, _ := cipher.NewGCM(blk)
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	return "v1:" + aad + ":" + base64.RawStdEncoding.EncodeToString(g.Seal(nonce, nonce, b, []byte(aad)))
}

func (a *App) unsealBytes(s string) ([]byte, error) {
	f := strings.SplitN(s, ":", 3)
	if len(f) != 3 || f[0] != "v1" {
		return nil, errors.New("format inconnu")
	}
	raw, err := base64.RawStdEncoding.DecodeString(f[2])
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(a.sealKey())
	g, _ := cipher.NewGCM(blk)
	if len(raw) < g.NonceSize() {
		return nil, errors.New("donnée tronquée")
	}
	return g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], []byte(f[1]))
}

// rollbackPlan says what rollback would do for an event. Caller holds s.mu.
func (a *App) rollbackPlan(e *Event) (args map[string]string, summary string, err error) {
	h := a.Store.Hosts[e.HostID]
	switch {
	case h == nil:
		return nil, "", errors.New("hôte inconnu")
	case h.AgentKind != "native":
		return nil, "", errors.New("restauration réservée aux hôtes équipés de l'agent natif")
	case e.Source == "db" || e.Source == "ssh":
		return nil, "", errors.New("objet de base de données ou configuration d'équipement : la version précédente est affichée pour une restauration par l'équipe propriétaire")
	case e.Action == "read" || e.Action == "attributes":
		return nil, "", errors.New("seul le contenu d'un fichier est restauré (droits et attributs : correction manuelle)")
	}
	args = map[string]string{"path": e.Path, "event": e.ID}
	switch e.Action {
	case "created":
		if e.SHA256 == "" {
			return nil, "", errors.New("empreinte du fichier créé inconnue")
		}
		args["op"], args["expect"] = "quarantine", strings.ToLower(e.SHA256)
		return args, "Mettre en quarantaine le fichier créé (déplacé dans le répertoire de l'agent, réversible)", nil
	case "modified", "deleted", "renamed":
	default:
		return nil, "", errors.New("action non restaurable : " + e.Action)
	}
	if e.PrevSHA256 == "" {
		return nil, "", errors.New("empreinte du contenu précédent inconnue")
	}
	var v *FileVersion
	for _, x := range a.Store.Versions {
		if x.HostID == e.HostID && x.Path == e.Path && strings.EqualFold(x.SHA256, e.PrevSHA256) && x.Restorable && (v == nil || x.CapturedAt.After(v.CapturedAt)) {
			v = x
		}
	}
	if v == nil {
		return nil, "", errors.New("contenu précédent non capturé (capture de contenu désactivée, fichier trop volumineux ou antérieur à la surveillance)")
	}
	sealed, err := os.ReadFile(filepath.Join(a.versionsDir(), v.ID+".raw"))
	if err != nil {
		return nil, "", errors.New("copie exacte de la version précédente absente")
	}
	data, err := a.unsealBytes(string(sealed))
	if err != nil || sha256Hex(data) != strings.ToLower(v.SHA256) {
		return nil, "", errors.New("copie de la version précédente altérée")
	}
	args["op"], args["sha256"], args["content_sealed"], args["version"] = "restore", v.SHA256, a.sealBytes(data, "rollback"), v.ID
	if e.Action == "deleted" {
		args["expect"] = ""
		if e.Mode != "" {
			args["mode"] = e.Mode
		}
		return args, fmt.Sprintf("Recréer le fichier avec sa version du %s (%d octet(s))", v.CapturedAt.Local().Format("02/01/2006 15:04"), v.Size), nil
	}
	if e.SHA256 == "" {
		return nil, "", errors.New("empreinte du contenu modifié inconnue")
	}
	args["expect"] = strings.ToLower(e.SHA256)
	return args, fmt.Sprintf("Remettre la version du %s (%d octet(s)), si le fichier n'a pas changé depuis", v.CapturedAt.Local().Format("02/01/2006 15:04"), v.Size), nil
}

func rollbackStatus(h *Host, eventID string) []AgentCommand {
	var out []AgentCommand
	if h == nil {
		return out
	}
	for _, c := range h.AgentCommands {
		if c.Kind == "rollback" && c.Args["event"] == eventID {
			cp := c
			cp.Args = map[string]string{"op": c.Args["op"], "path": c.Args["path"]}
			out = append(out, cp)
		}
	}
	return out
}

func (a *App) apiRollbackPlan(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	defer a.Store.mu.RUnlock()
	e := a.Store.EventByID(r.PathValue("id"))
	if e == nil {
		notFound(w)
		return
	}
	_, summary, err := a.rollbackPlan(e)
	out := map[string]any{"possible": err == nil, "summary": summary, "commands": rollbackStatus(a.Store.Hosts[e.HostID], e.ID)}
	if err != nil {
		out["reason"] = err.Error()
	}
	writeJSON(w, 200, out)
}

func (a *App) apiRollback(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.Store.mu.Lock()
	e := a.Store.EventByID(id)
	if e == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	args, summary, err := a.rollbackPlan(e)
	if err != nil {
		a.Store.mu.Unlock()
		bad(w, err.Error())
		return
	}
	h := a.Store.Hosts[e.HostID]
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "event.rollback", fmt.Sprintf("Restauration sur %s : %s — %s", h.Hostname, e.Path, summary), nil)
		return
	}
	for _, c := range h.AgentCommands {
		if c.Kind == "rollback" && c.Args["event"] == id && c.Status == "pending" {
			a.Store.mu.Unlock()
			writeJSON(w, 409, map[string]any{"error": "restauration déjà demandée, en attente de l'agent"})
			return
		}
	}
	now := time.Now()
	c := AgentCommand{ID: newID("cmd"), Kind: "rollback", Args: args, Issued: now.Unix(), Expires: now.Add(2 * time.Hour).Unix(), By: actor(r), Status: "pending"}
	h.AgentCommands = append(h.AgentCommands, c)
	a.Store.Put("hosts", h.ID, h)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "event.rollback", h.Hostname+":"+e.Path, summary+" (événement "+id+")")
	writeJSON(w, 200, map[string]any{"queued": true, "command": c.ID, "summary": summary})
}

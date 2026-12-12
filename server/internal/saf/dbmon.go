// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — database integrity: policy, criticality, risk.

package saf

import (
	"fmt"
	"regexp"
	"strings"
)

// DBTarget is a database whose catalog the native agent reads (see
// agent.DBTarget; the agent validates it again).
type DBTarget struct {
	Name            string   `json:"name"`
	Engine          string   `json:"engine"`
	Host            string   `json:"host,omitempty"`
	Port            int      `json:"port,omitempty"`
	Databases       []string `json:"databases,omitempty"`
	User            string   `json:"user,omitempty"`
	CredFile        string   `json:"cred_file,omitempty"`
	OSUser          string   `json:"os_user,omitempty"`
	Integrated      bool     `json:"integrated,omitempty"`
	TrustCert       bool     `json:"trust_cert,omitempty"`
	Service         string   `json:"service,omitempty"`
	IntervalMinutes int      `json:"interval_minutes,omitempty"`
}

var (
	reDBName  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	reDBIdent = regexp.MustCompile(`^[A-Za-z0-9_.$#@ -]{1,128}$`)
	reDBHost  = regexp.MustCompile(`^(/[A-Za-z0-9_./-]{1,200}|[A-Za-z0-9_.:-]{1,253})$`)
)

// cleanDBTargets validates the databases of an agent policy.
func cleanDBTargets(in []DBTarget) ([]DBTarget, error) {
	seen := map[string]bool{}
	var out []DBTarget
	for _, t := range in {
		t.Name, t.Host, t.User, t.OSUser, t.Service, t.CredFile = strings.TrimSpace(t.Name), strings.TrimSpace(t.Host), strings.TrimSpace(t.User), strings.TrimSpace(t.OSUser), strings.TrimSpace(t.Service), strings.TrimSpace(t.CredFile)
		switch {
		case !reDBName.MatchString(t.Name):
			return nil, fmt.Errorf("base : nom invalide « %s » (lettres, chiffres, . _ -)", t.Name)
		case seen[t.Name]:
			return nil, fmt.Errorf("base « %s » en double", t.Name)
		case t.Engine != "postgres" && t.Engine != "mysql" && t.Engine != "mssql" && t.Engine != "oracle":
			return nil, fmt.Errorf("base « %s » : moteur postgres, mysql, mssql ou oracle", t.Name)
		case t.Host != "" && (!reDBHost.MatchString(t.Host) || strings.Contains(t.Host, "..")):
			return nil, fmt.Errorf("base « %s » : hôte invalide", t.Name)
		case t.Port < 0 || t.Port > 65535:
			return nil, fmt.Errorf("base « %s » : port invalide", t.Name)
		case t.User != "" && !reDBIdent.MatchString(t.User), t.OSUser != "" && !reDBIdent.MatchString(t.OSUser), t.Service != "" && !reDBIdent.MatchString(t.Service):
			return nil, fmt.Errorf("base « %s » : identifiant invalide", t.Name)
		case t.CredFile != "" && (!reDBName.MatchString(t.CredFile) || strings.Contains(t.CredFile, "..")):
			return nil, fmt.Errorf("base « %s » : fichier d'identifiants = nom simple d'un fichier du répertoire db/ de l'agent", t.Name)
		}
		for _, d := range t.Databases {
			if !reDBIdent.MatchString(d) {
				return nil, fmt.Errorf("base « %s » : nom de base invalide « %s »", t.Name, d)
			}
		}
		if t.IntervalMinutes != 0 {
			t.IntervalMinutes = clamp(t.IntervalMinutes, 1, 1440)
		}
		seen[t.Name] = true
		out = append(out, t)
	}
	if len(out) > 50 {
		return nil, fmt.Errorf("50 bases au plus par politique")
	}
	return out, nil
}

// dbKind returns the object kind of a db:// path.
func dbKind(path string) string {
	// db://engine/target[/database]/kind/name
	parts := strings.Split(strings.TrimPrefix(path, "db://"), "/")
	for i := len(parts) - 2; i >= 2; i-- {
		if dbKindNames[parts[i]] != "" {
			return parts[i]
		}
	}
	return ""
}

var dbKindNames = map[string]string{"table": "table", "view": "vue", "matview": "vue matérialisée", "foreign_table": "table externe", "function": "fonction", "procedure": "procédure",
	"trigger": "déclencheur", "role": "rôle", "grant": "privilèges", "schema": "schéma", "extension": "extension", "event_trigger": "déclencheur d'événement",
	"event": "événement planifié", "credential": "mot de passe", "login": "connexion", "principal": "utilisateur", "database": "base", "package": "paquetage",
	"package_body": "corps de paquetage", "type": "type", "type_body": "corps de type"}

func dbKindFR(path string) string { return nz(dbKindNames[dbKind(path)], "objet") }

// dbCriticality: code and privileges first.
func dbCriticality(path string) int {
	switch dbKind(path) {
	case "function", "procedure", "trigger", "event_trigger", "package", "package_body", "role", "grant", "login", "principal", "credential", "extension", "event":
		return 4
	case "table", "view", "matview", "foreign_table", "schema", "type", "type_body", "database":
		return 3
	}
	return 2
}

var dbAdminWords = []string{"SUPERUSER", "BYPASSRLS", "sysadmin", "CONTROL SERVER", "db_owner", "SUPER", "ALL PRIVILEGES", " DBA", "GRANT ANY", "WITH GRANT OPTION", "WITH ADMIN", "IMPERSONATE"}

// dbRisk adds the database-specific reasons (privilege escalation, code that
// writes outside the database, objects created outside a change).
func dbRisk(e *Event, risk *int, minSev *string, reasons *[]string) {
	kind := dbKind(e.Path)
	switch kind {
	case "function", "procedure", "trigger", "package_body", "event":
		e.Mitre = append(e.Mitre, "T1505.001")
	case "role", "login", "principal", "grant", "credential":
		e.Mitre = append(e.Mitre, "T1098")
	}
	up := strings.ToUpper(e.content)
	prev := strings.ToUpper(e.prevContent)
	for _, w := range dbAdminWords {
		if strings.Contains(up, strings.ToUpper(w)) && !strings.Contains(prev, strings.ToUpper(w)) && (kind == "role" || kind == "grant" || kind == "login" || kind == "principal") {
			*risk += 30
			*reasons = append(*reasons, "Privilège d'administration de la base accordé ("+strings.TrimSpace(w)+")")
			if sevRank(*minSev) < sevRank("high") {
				*minSev = "high"
			}
			break
		}
	}
	for _, w := range []string{"INTO OUTFILE", "COPY ", "PG_READ_FILE", "PG_WRITE", "LO_EXPORT", "UTL_FILE", "UTL_HTTP", "XP_CMDSHELL", "OPENROWSET", "SP_OACREATE", "DBMS_SCHEDULER", "PROGRAM '"} {
		if strings.Contains(up, w) && !strings.Contains(prev, w) {
			*risk += 25
			*reasons = append(*reasons, "Code de base de données qui lit, écrit ou exécute hors de la base ("+strings.TrimSpace(w)+")")
			if sevRank(*minSev) < sevRank("high") {
				*minSev = "high"
			}
			break
		}
	}
	if kind == "credential" && e.Action == "modified" {
		*reasons = append(*reasons, "Mot de passe d'un compte de base de données changé")
	}
}

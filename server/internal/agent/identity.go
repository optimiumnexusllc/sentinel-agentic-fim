// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — who is behind a change: account, account type
// (local, domain, directory, Entra ID, system, service), the human behind an
// elevation, and the logon session (console, SSH, RDP, network share,
// service, scheduled task) with its remote address.

package agent

// Identity describes the account and the session that made a change.
type Identity struct {
	Account    string `json:"account,omitempty"`     // DOMAIN\user, user@realm or user
	ID         string `json:"id,omitempty"`          // uid (Linux) or SID (Windows)
	Kind       string `json:"kind,omitempty"`        // local | domain | directory | entra | system | service | unknown
	Domain     string `json:"domain,omitempty"`      // AD domain / Kerberos realm / LDAP domain
	UPN        string `json:"upn,omitempty"`         // user principal name
	Human      string `json:"human,omitempty"`       // account behind sudo/su (Linux loginuid)
	HumanKind  string `json:"human_kind,omitempty"`  //
	Elevation  string `json:"elevation,omitempty"`   // sudo | su | pkexec | doas | run0
	Logon      string `json:"logon,omitempty"`       // console | ssh | rdp | network | service | batch | cron | graphical | unlock | cached | runas
	Session    string `json:"session,omitempty"`     // logon session (logind id, Windows LogonId)
	Remote     string `json:"remote,omitempty"`      // client address of a remote session
	RemoteHost string `json:"remote_host,omitempty"` // client workstation name
	TTY        string `json:"tty,omitempty"`
	Service    string `json:"service,omitempty"`    // systemd unit / Windows service
	LogonTime  int64  `json:"logon_time,omitempty"` // unix seconds
	Auth       string `json:"auth,omitempty"`       // Kerberos | NTLM | Negotiate | …
	LogonSrv   string `json:"logon_server,omitempty"`
}

// remoteLogon reports whether the session comes from another machine.
func (id *Identity) remoteLogon() bool {
	if id == nil {
		return false
	}
	switch id.Logon {
	case "ssh", "rdp", "network":
		return true
	}
	return id.Remote != ""
}

func nzs(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

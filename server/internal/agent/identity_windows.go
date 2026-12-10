// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	secur32                 = syscall.NewLazyDLL("secur32.dll")
	pLsaGetLogonSessionData = secur32.NewProc("LsaGetLogonSessionData")
	pLsaFreeReturnBuffer    = secur32.NewProc("LsaFreeReturnBuffer")
	pEvtQuery               = wevtapi.NewProc("EvtQuery")
	computerName            = strings.ToUpper(nzs(os.Getenv("COMPUTERNAME"), hostnameShort()))
	logonCache              = struct {
		sync.Mutex
		m map[uint64]logonEntry
	}{m: map[uint64]logonEntry{}}
)

func hostnameShort() string {
	h, _ := os.Hostname()
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	if len(h) > 15 {
		h = h[:15]
	}
	return h
}

type lsaUnicodeString struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

func (s lsaUnicodeString) String() string {
	if s.Buffer == nil || s.Length == 0 {
		return ""
	}
	return syscall.UTF16ToString(unsafe.Slice(s.Buffer, s.Length/2))
}

// securityLogonSessionData mirrors the beginning of SECURITY_LOGON_SESSION_DATA
// (only the fields read here; the structure is never copied).
type securityLogonSessionData struct {
	Size                  uint32
	LogonID               struct{ Low, High uint32 }
	UserName              lsaUnicodeString
	LogonDomain           lsaUnicodeString
	AuthenticationPackage lsaUnicodeString
	LogonType             uint32
	Session               uint32
	Sid                   uintptr
	LogonTime             int64
	LogonServer           lsaUnicodeString
	DNSDomainName         lsaUnicodeString
	Upn                   lsaUnicodeString
}

type logonEntry struct {
	id  Identity
	exp time.Time
}

// logonSession describes a logon session: type, time, authentication,
// domain, UPN (LSA), and where it comes from (4624 event, RDP client).
func logonSession(luid uint64) Identity {
	logonCache.Lock()
	if e, ok := logonCache.m[luid]; ok && time.Now().Before(e.exp) {
		logonCache.Unlock()
		return e.id
	}
	logonCache.Unlock()
	var id Identity
	id.Session = fmt.Sprintf("0x%x", luid)
	l := struct{ Low, High uint32 }{uint32(luid), uint32(luid >> 32)}
	var p *securityLogonSessionData
	wtsSession := uint32(0xffffffff)
	if r, _, _ := pLsaGetLogonSessionData.Call(uintptr(unsafe.Pointer(&l)), uintptr(unsafe.Pointer(&p))); r == 0 && p != nil {
		id.Logon = windowsLogonType(p.LogonType)
		id.Auth = p.AuthenticationPackage.String()
		id.UPN = p.Upn.String()
		id.LogonSrv = p.LogonServer.String()
		if d := p.DNSDomainName.String(); d != "" {
			id.Domain = d
		}
		if p.LogonTime > 0 {
			id.LogonTime = (p.LogonTime - 116444736000000000) / 1e7
		}
		wtsSession = p.Session
		pLsaFreeReturnBuffer.Call(uintptr(unsafe.Pointer(p)))
	}
	if id.Logon == "rdp" && wtsSession != 0xffffffff {
		id.Remote, id.RemoteHost = rdpClient(wtsSession)
	}
	logonCache.Lock()
	if len(logonCache.m) > 5000 {
		logonCache.m = map[uint64]logonEntry{}
	}
	logonCache.m[luid] = logonEntry{id, time.Now().Add(10 * time.Minute)}
	logonCache.Unlock()
	// The logon event (origin address, workstation, protocol) is searched in
	// the Security log in the background: on a large log the query can take
	// seconds and must never delay file events. Later events of the session
	// carry it.
	if id.Logon != "service" && id.Logon != "" {
		go complete4624(luid)
	}
	return id
}

var lookups4624 = make(chan struct{}, 2) // at most two Security log queries at a time

func complete4624(luid uint64) {
	select {
	case lookups4624 <- struct{}{}:
	default:
		return
	}
	defer func() { <-lookups4624 }()
	lg, ok := find4624(luid)
	if !ok {
		return
	}
	logonCache.Lock()
	defer logonCache.Unlock()
	e, found := logonCache.m[luid]
	if !found {
		return
	}
	if e.id.Logon == "" {
		e.id.Logon = windowsLogonType(lg.LogonType)
	}
	if e.id.Remote == "" {
		e.id.Remote = lg.IP
	}
	if e.id.RemoteHost == "" {
		e.id.RemoteHost = lg.Workstation
	}
	if e.id.Auth == "" || strings.EqualFold(e.id.Auth, "Negotiate") {
		e.id.Auth = nzs(lg.Package, e.id.Auth)
	}
	logonCache.m[luid] = e
}

// find4624 looks the session's logon event up in the Security log.
func find4624(luid uint64) (logon4624, bool) {
	q, _ := syscall.UTF16PtrFromString(fmt.Sprintf("*[System[(EventID=4624)] and EventData[Data[@Name='TargetLogonId']='0x%x']]", luid))
	ch, _ := syscall.UTF16PtrFromString("Security")
	const evtQueryChannelPath, evtQueryReverseDirection = 0x1, 0x200
	h, _, _ := pEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|evtQueryReverseDirection)
	if h == 0 {
		return logon4624{}, false
	}
	defer pEvtClose.Call(h)
	var ev uintptr
	var n uint32
	if r, _, _ := pEvtNext.Call(h, 1, uintptr(unsafe.Pointer(&ev)), 2000, 0, uintptr(unsafe.Pointer(&n))); r == 0 || n == 0 {
		return logon4624{}, false
	}
	defer pEvtClose.Call(ev)
	buf := make([]uint16, 16384)
	var used, props uint32
	if r, _, _ := pEvtRender.Call(0, ev, evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props))); r == 0 {
		return logon4624{}, false
	}
	return parse4624(syscall.UTF16ToString(buf))
}

// rdpClient returns the address and name of the client of a Remote Desktop session.
func rdpClient(session uint32) (string, string) {
	const wtsClientName, wtsClientAddress = 10, 14
	var buf *uint16
	var n uint32
	name := ""
	if r, _, _ := pWTSQuerySessionInfoW.Call(0, uintptr(session), wtsClientName, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n))); r != 0 && buf != nil {
		name = syscall.UTF16ToString(unsafe.Slice(buf, n/2))
		pWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	}
	var ab *byte
	addr := ""
	if r, _, _ := pWTSQuerySessionInfoW.Call(0, uintptr(session), wtsClientAddress, uintptr(unsafe.Pointer(&ab)), uintptr(unsafe.Pointer(&n))); r != 0 && ab != nil && n >= 24 {
		b := unsafe.Slice(ab, n)
		family := uint32(b[0]) | uint32(b[1])<<8
		if family == 2 { // AF_INET: address bytes 2..5 of the Address array (after 4-byte family)
			addr = net.IP(b[4+2 : 4+6]).String()
		}
		pWTSFreeMemory.Call(uintptr(unsafe.Pointer(ab)))
	}
	return addr, name
}

// windowsIdentity describes the author of an audited access (4663).
func windowsIdentity(ev auditAccess) *Identity {
	id := &Identity{ID: ev.SID, Domain: ev.Domain, Kind: windowsAccountKind(ev.SID, ev.Domain, computerName)}
	id.Account = ev.Name
	if ev.Domain != "" && ev.Domain != "-" {
		id.Account = ev.Domain + `\` + ev.Name
	}
	if ev.LogonID != 0 {
		s := logonSession(ev.LogonID)
		id.Session, id.Logon, id.Auth, id.UPN, id.LogonTime, id.LogonSrv = s.Session, s.Logon, s.Auth, s.UPN, s.LogonTime, s.LogonSrv
		id.Remote, id.RemoteHost = s.Remote, s.RemoteHost
		if s.Domain != "" && id.Kind == "domain" {
			id.Domain = s.Domain // DNS name of the AD domain
		}
		if id.Logon == "service" && id.Kind == "unknown" {
			id.Kind = "service"
		}
	}
	return id
}

// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — Windows attribution ("who changed this file").
//
// ReadDirectoryChangesW says what changed, not who. The agent enables the
// "File System" object-access audit subcategory (by GUID, independent of the
// Windows language), adds a write/delete/permission audit entry to the SACL of
// each monitored root (merged with the bank's own entries, never replacing
// them), and reads Security events 4663 through the Windows Event Log API.
// Each event gives the process image, PID and account; the parent process and
// the executable fingerprint are added. Everything is reversible:
// "sentinel-fim-agent audit-restore" removes only what the agent added.

//go:build windows

package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	fileSystemAuditGUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"
	// failed handle requests (4656 "Audit Failure") are only logged when
	// handle manipulation auditing is enabled for failures as well
	handleAuditGUID = "{0CCE9223-69AE-11D9-BED3-505054503030}"
)

var (
	wevtapi                = syscall.NewLazyDLL("wevtapi.dll")
	pEvtSubscribe          = wevtapi.NewProc("EvtSubscribe")
	pEvtNext               = wevtapi.NewProc("EvtNext")
	pEvtRender             = wevtapi.NewProc("EvtRender")
	pEvtClose              = wevtapi.NewProc("EvtClose")
	pGetNamedSecurityInfoW = advapi32.NewProc("GetNamedSecurityInfoW")
	pSetNamedSecurityInfoW = advapi32.NewProc("SetNamedSecurityInfoW")
	pTreeSetNamedSecInfoW  = advapi32.NewProc("TreeSetNamedSecurityInfoW")
	pSDToString            = advapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	pStringToSD            = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	pGetSDSacl             = advapi32.NewProc("GetSecurityDescriptorSacl")
	pLookupPrivilegeValueW = advapi32.NewProc("LookupPrivilegeValueW")
	pAdjustTokenPrivileges = advapi32.NewProc("AdjustTokenPrivileges")
	pLocalFree             = kernel32.NewProc("LocalFree")
	pCreateEventW          = kernel32.NewProc("CreateEventW")
)

const (
	seFileObject      = 1
	saclSecurityInfo  = 8
	sddlRevision1     = 1
	evtSubscribeNew   = 1
	evtRenderEventXML = 1
)

// enableSecurityPrivilege is required to read or write SACLs.
func enableSecurityPrivilege() error {
	var tok syscall.Token
	p, _ := syscall.GetCurrentProcess()
	if err := syscall.OpenProcessToken(p, syscall.TOKEN_ADJUST_PRIVILEGES|syscall.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	var luid [8]byte
	name, _ := syscall.UTF16PtrFromString("SeSecurityPrivilege")
	if r, _, err := pLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&luid[0]))); r == 0 {
		return err
	}
	tp := struct {
		Count uint32
		Luid  [8]byte
		Attr  uint32
	}{1, luid, 2 /*SE_PRIVILEGE_ENABLED*/}
	r, _, err := pAdjustTokenPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if r == 0 || err != syscall.Errno(0) {
		if en, ok := err.(syscall.Errno); ok && en == 0 {
			return nil
		}
		return fmt.Errorf("SeSecurityPrivilege : %v", err)
	}
	return nil
}

func getSACL(path string) (string, error) {
	p, _ := syscall.UTF16PtrFromString(path)
	var sd uintptr
	if r, _, _ := pGetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(p)), seFileObject, saclSecurityInfo, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd))); r != 0 {
		return "", syscall.Errno(r)
	}
	defer pLocalFree.Call(sd)
	var str *uint16
	if r, _, err := pSDToString.Call(sd, sddlRevision1, saclSecurityInfo, uintptr(unsafe.Pointer(&str)), 0); r == 0 {
		return "", err
	}
	defer pLocalFree.Call(uintptr(unsafe.Pointer(str)))
	return syscall.UTF16ToString(unsafe.Slice(str, 32768)), nil
}

func setSACL(path, sddl string) error {
	s, _ := syscall.UTF16PtrFromString(sddl)
	var sd uintptr
	if r, _, err := pStringToSD.Call(uintptr(unsafe.Pointer(s)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return fmt.Errorf("%v — SDDL %q", err, sddl)
	}
	defer pLocalFree.Call(sd)
	var present, defaulted int32
	var acl uintptr
	if r, _, err := pGetSDSacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&acl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return err
	}
	p, _ := syscall.UTF16PtrFromString(path)
	r, _, _ := pSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(p)), seFileObject, saclSecurityInfo, 0, 0, 0, acl)
	if r == 0 {
		return nil
	}
	// SetNamedSecurityInfo stops at the first child it cannot update (system
	// folders hold such files); the tree variant skips them and goes on
	first := syscall.Errno(r)
	treeSkipped.Store(0)
	r, _, _ = pTreeSetNamedSecInfoW.Call(uintptr(unsafe.Pointer(p)), seFileObject, saclSecurityInfo, 0, 0, 0, acl,
		treeSecInfoSet, treeProgress, progressInvokeOnError, 0)
	if r != 0 {
		return fmt.Errorf("%v (puis arborescence : %v) — SDDL %s", first, syscall.Errno(r), sddl)
	}
	if n := treeSkipped.Load(); n > 0 {
		log.Printf("SACL de %s : %d élément(s) non modifiables ignorés (%v)", path, n, first)
	}
	return nil
}

const (
	treeSecInfoSet        = 1 // TREE_SEC_INFO_SET
	progressInvokeOnError = 3 // ProgressInvokeOnError
)

var treeSkipped atomic.Int64

// treeProgress is called for each child that could not be updated: it is
// counted and the propagation continues (*pInvokeSetting left unchanged).
var treeProgress = syscall.NewCallback(func(name *uint16, status uint32, invoke *uint32, args uintptr, set *int32) uintptr {
	if status != 0 {
		treeSkipped.Add(1)
	}
	return 0
})

type auditState struct {
	Roots          []string `json:"roots"`                // SACLs the agent modified
	PolicyChanged  bool     `json:"policy_changed"`       // subcategory enabled by the agent
	FailureChanged bool     `json:"failure_changed"`      // failure auditing enabled by the agent (blocked attempts)
	HandleChanged  bool     `json:"handle_changed"`       // handle manipulation failures enabled by the agent
	ReadFiles      []string `json:"read_files,omitempty"` // files given the read audit entry (read-access monitoring)
}

func auditStatePath(dataDir string) string { return filepath.Join(dataDir, "audit-state.json") }

func loadAuditState(dataDir string) *auditState {
	st := &auditState{}
	if b, err := os.ReadFile(auditStatePath(dataDir)); err == nil {
		json.Unmarshal(b, st)
	}
	return st
}

func (s *auditState) save(dataDir string) {
	b, _ := json.Marshal(s)
	writeFileAtomic(auditStatePath(dataDir), b, 0o600)
}

// auditpolFailure tells whether failures are audited ("Success and Failure" / "Failure").
func auditpolFailure() bool { return auditpolFailureOf(fileSystemAuditGUID) }

func auditpolFailureOf(guid string) bool {
	out, err := exec.Command("auditpol.exe", "/get", "/subcategory:"+guid, "/r").CombinedOutput()
	if err != nil {
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	f := strings.Split(lines[len(lines)-1], ",")
	if len(f) < 5 {
		return false
	}
	v := strings.ToLower(f[4])
	return strings.Contains(v, "failure") || strings.Contains(v, "échec") || strings.Contains(v, "echec")
}

func auditpolEnabled() bool {
	out, err := exec.Command("auditpol.exe", "/get", "/subcategory:"+fileSystemAuditGUID, "/r").CombinedOutput()
	if err != nil {
		return false
	}
	// CSV: …,Inclusion Setting,… — "Success" or "Success and Failure" (localised: any non "No Auditing" value)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return false
	}
	f := strings.Split(lines[len(lines)-1], ",")
	if len(f) < 5 {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(f[4]))
	return v != "" && !strings.Contains(v, "no auditing") && !strings.Contains(v, "aucun")
}

// winAuditor implements the attribution.
type winAuditor struct {
	a     *Agent
	mu    sync.Mutex
	state *auditState
	stop  chan struct{}
}

func startWinAudit(a *Agent, roots []string) (*winAuditor, error) {
	if err := enableSecurityPrivilege(); err != nil {
		return nil, err
	}
	st := loadAuditState(a.cfg.DataDir)
	if !auditpolEnabled() {
		out, err := exec.Command("auditpol.exe", "/set", "/subcategory:"+fileSystemAuditGUID, "/success:enable").CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("auditpol : %v %s", err, strings.TrimSpace(string(out)))
		}
		st.PolicyChanged = true
		log.Printf("audit « Système de fichiers » activé (succès) pour l'attribution")
	}
	if !auditpolFailureOf(handleAuditGUID) {
		if out, err := exec.Command("auditpol.exe", "/set", "/subcategory:"+handleAuditGUID, "/failure:enable").CombinedOutput(); err == nil {
			st.HandleChanged = true
			st.save(a.cfg.DataDir)
			log.Printf("audit « Manipulation de handle » activé (échecs) pour les tentatives bloquées")
		} else {
			log.Printf("audit de la manipulation de handle : %v %s", err, strings.TrimSpace(string(out)))
		}
	}
	if !auditpolFailure() {
		// refused writes on protected files are logged as audit failures (4656)
		if out, err := exec.Command("auditpol.exe", "/set", "/subcategory:"+fileSystemAuditGUID, "/failure:enable").CombinedOutput(); err == nil {
			st.FailureChanged = true
			st.save(a.cfg.DataDir)
			log.Printf("audit « Système de fichiers » activé (échecs) pour les tentatives bloquées")
		} else {
			log.Printf("audit des échecs (tentatives bloquées) : %v %s", err, strings.TrimSpace(string(out)))
		}
	}
	w := &winAuditor{a: a, state: st, stop: make(chan struct{})}
	go w.applyWhenReady(roots)
	if err := w.subscribe(); err != nil {
		return nil, err
	}
	return w, nil
}

// applyWhenReady waits for the initial scan, so that the propagation of the
// audit entries never races the learning of the integrity state.
func (w *winAuditor) applyWhenReady(roots []string) {
	select {
	case <-w.a.ready:
	case <-w.stop:
		return
	}
	w.applyRoots(roots)
}

func (w *winAuditor) applyRoots(roots []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer w.a.locks.relock() // the failure-audit entries of locked files are put back
	w.a.metaBusy.Add(1)
	defer func() {
		time.Sleep(5 * time.Second) // let the last security notifications settle
		w.a.metaBusy.Add(-1)
	}()
	for _, r := range roots {
		if fi, err := os.Stat(r); err != nil || !fi.IsDir() || onNetworkFS(r) {
			continue // a network share is audited on its own server, not here
		}
		cur, err := getSACL(r)
		if err != nil {
			log.Printf("SACL de %s illisible : %v", r, err)
			continue
		}
		next, changed := mergeSACL(cur)
		if !changed {
			continue
		}
		if err := setSACL(r, next); err != nil {
			log.Printf("SACL de %s : %v", r, err)
			continue
		}
		log.Printf("audit des écritures posé sur %s", r)
		if !contains(w.state.Roots, r) {
			w.state.Roots = append(w.state.Roots, r)
		}
		w.state.save(w.a.cfg.DataDir) // after each root: an interruption leaves nothing unrecorded
	}
	w.state.save(w.a.cfg.DataDir)
}

// applyReadFiles gives the read audit entry to the files of the policy and
// takes it back from the files no longer listed. Returns the files watched.
func (w *winAuditor) applyReadFiles(files []string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	want := map[string]bool{}
	var done []string
	for _, f := range files {
		if fi, err := os.Stat(f); err != nil || fi.IsDir() {
			continue
		}
		f = w.canonical(f)
		want[strings.ToLower(f)] = true
		cur, err := getSACL(f)
		if err != nil {
			log.Printf("SACL de %s illisible : %v", f, err)
			continue
		}
		if next, changed := mergeSACLEntry(cur, readACE); changed {
			if err := setSACL(f, next); err != nil {
				log.Printf("audit des lectures de %s : %v", f, err)
				continue
			}
		}
		done = append(done, f)
	}
	var keep []string
	for _, f := range w.state.ReadFiles {
		if want[strings.ToLower(f)] {
			continue
		}
		if cur, err := getSACL(f); err == nil {
			if next, changed := removeSACLEntry(cur, readACE); changed {
				setSACL(f, next)
			}
		}
	}
	keep = append(keep, done...)
	w.state.ReadFiles = keep
	w.state.save(w.a.cfg.DataDir)
	return done
}

// subscribe reads 4663 events (granted write/delete/permission accesses).
func (w *winAuditor) subscribe() error {
	sig, _, err := pCreateEventW.Call(0, 0, 0, 0)
	if sig == 0 {
		return err
	}
	ch, _ := syscall.UTF16PtrFromString("Security")
	// 4663: access granted (attribution); 4656 with the "Audit Failure"
	// keyword: access refused (a write blocked on a protected file)
	q, _ := syscall.UTF16PtrFromString("*[System[(EventID=4663) or (EventID=4656 and band(Keywords,4503599627370496))]]")
	h, _, err := pEvtSubscribe.Call(0, sig, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), 0, 0, 0, evtSubscribeNew)
	if h == 0 {
		return fmt.Errorf("abonnement au journal Sécurité : %v", err)
	}
	go func() {
		defer pEvtClose.Call(h)
		handles := make([]uintptr, 64)
		buf := make([]uint16, 32768)
		for {
			select {
			case <-w.stop:
				return
			default:
			}
			syscall.WaitForSingleObject(syscall.Handle(sig), 1000)
			for {
				var n uint32
				if r, _, _ := pEvtNext.Call(h, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 0, 0, uintptr(unsafe.Pointer(&n))); r == 0 || n == 0 {
					break
				}
				for _, ev := range handles[:n] {
					var used, props uint32
					if r, _, _ := pEvtRender.Call(0, ev, evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props))); r != 0 {
						w.handle(syscall.UTF16ToString(buf[:used/2]))
					}
					pEvtClose.Call(ev)
				}
			}
		}
	}()
	return nil
}

func (w *winAuditor) handle(x string) {
	ev, ok := parseAuditEvent(x)
	if !ok || ev.PID == int64(os.Getpid()) {
		return
	}
	ev.Object = w.canonical(ev.Object)
	if ev.EventID == 4656 {
		w.blocked(ev)
		return
	}
	if isReadAccess(ev.AccessMask) {
		if w.a.reads.watched(ev.Object) {
			pi := &procInfo{pid: ev.PID, exe: ev.Process, user: ev.User, at: time.Now(), op: "lecture", id: windowsIdentity(ev)}
			pi.exeSHA = exeSHA(ev.Process)
			if ppid, pimg := parentOf(uint32(ev.PID)); ppid > 0 {
				pi.ppid, pi.parent = int64(ppid), pimg
			}
			w.a.reportRead(ev.Object, pi, "rdcw+audit")
		}
		return
	}
	if _, ok := w.a.Patterns().Category(ev.Object); !ok {
		return
	}
	pi := &procInfo{pid: ev.PID, exe: ev.Process, user: ev.User, at: time.Now(), op: accessOperation(ev.AccessMask), id: windowsIdentity(ev)}
	pi.exeSHA = exeSHA(ev.Process)
	if ppid, pimg := parentOf(uint32(ev.PID)); ppid > 0 {
		pi.ppid, pi.parent = int64(ppid), pimg
	}
	w.a.attr.record(ev.Object, pi)
	w.a.Notify(ev.Object, "rdcw", "")
}

func (w *winAuditor) Close() { close(w.stop) }

// parentOf returns the parent PID and image of a process.
func parentOf(pid uint32) (uint32, string) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, ""
	}
	defer syscall.CloseHandle(snap)
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = syscall.Process32First(snap, &pe); err == nil; err = syscall.Process32Next(snap, &pe) {
		if pe.ProcessID == pid {
			pp := pe.ParentProcessID
			img := processImage(pp)
			if img == "" {
				return pp, ""
			}
			return pp, img
		}
	}
	return 0, ""
}

// RestoreAudit removes the SACL entries and the audit policy the agent added.
func RestoreAudit(dataDir string) error {
	if err := enableSecurityPrivilege(); err != nil {
		return err
	}
	st := loadAuditState(dataDir)
	var errs []string
	for _, r := range st.Roots {
		cur, err := getSACL(r)
		if err != nil {
			continue
		}
		if next, changed := removeSACL(cur); changed {
			if err := setSACL(r, next); err != nil {
				errs = append(errs, r+" : "+err.Error())
			}
		}
	}
	for _, f := range st.ReadFiles {
		if cur, err := getSACL(f); err == nil {
			if next, changed := removeSACLEntry(cur, readACE); changed {
				if err := setSACL(f, next); err != nil {
					errs = append(errs, f+" : "+err.Error())
				}
			}
		}
	}
	if st.PolicyChanged {
		exec.Command("auditpol.exe", "/set", "/subcategory:"+fileSystemAuditGUID, "/success:disable").Run()
	}
	if st.FailureChanged {
		exec.Command("auditpol.exe", "/set", "/subcategory:"+fileSystemAuditGUID, "/failure:disable").Run()
	}
	if st.HandleChanged {
		exec.Command("auditpol.exe", "/set", "/subcategory:"+handleAuditGUID, "/failure:disable").Run()
	}
	os.Remove(auditStatePath(dataDir))
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, " ; "))
	}
	return nil
}

// blocked reports a write refused by the protection of a file.
func (w *winAuditor) blocked(ev auditAccess) {
	if !w.a.locks.isLocked(ev.Object) || !w.a.locks.blockedReport(fmt.Sprintf("%s|%d", ev.Object, ev.PID)) {
		return
	}
	cat, _ := w.a.Patterns().Category(ev.Object)
	e := Event{Path: ev.Object, Action: "blocked", Source: "agent:protection", Category: cat, Process: ev.Process, PID: ev.PID,
		User: ev.User, Operation: "écriture refusée par la protection (" + accessOperation(ev.AccessMask) + ")", Identity: windowsIdentity(ev),
		Findings: []Finding{{Code: "write_blocked", Severity: "high", Detail: "tentative de modification d'un fichier protégé, refusée par Windows"}}}
	e.ProcSHA = exeSHA(ev.Process)
	if ppid, pimg := parentOf(uint32(ev.PID)); ppid > 0 {
		e.PPID, e.Parent = int64(ppid), pimg
	}
	w.a.emit(e)
}

// canonical maps an audited object name onto the watcher's form: the
// alternate data stream is the file itself, and the letter case of the
// monitored root is the one the console knows (NTFS names are case-insensitive).
func (w *winAuditor) canonical(p string) string {
	if i := strings.LastIndexByte(p, ':'); i > strings.LastIndexByte(p, '\\') && i > 1 {
		p = p[:i]
	}
	for _, r := range w.a.Patterns().Roots() {
		if len(p) >= len(r) && strings.EqualFold(p[:len(r)], r) && (len(p) == len(r) || p[len(r)] == '\\') {
			return r + p[len(r):]
		}
	}
	return p
}

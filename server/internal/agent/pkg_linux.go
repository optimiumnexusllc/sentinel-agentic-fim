// Copyright (c) Optimium Nexus LLC. All rights reserved.
// Origin of system files: comparison with the package that installed them.
// Debian/Ubuntu: the dpkg database (md5sums, conffiles) is read directly.
// RHEL family/SUSE: rpm's own verifier (rpm -V), once per package.

package agent

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// PkgCheck is the result of the comparison with the installing package.
type PkgCheck struct {
	Manager string `json:"manager"`           // dpkg | rpm
	Package string `json:"package,omitempty"` // owning package
	Status  string `json:"status"`            // ok | modified | config-modified | unowned | unverifiable
	Detail  string `json:"detail,omitempty"`
}

type dpkgEntry struct {
	pkg, md5 string
	conf     bool
}

var pkgdb = struct {
	sync.Mutex
	dpkg     map[string]dpkgEntry
	dpkgTime time.Time
	rpmCache map[string]rpmResult // package → verification
}{rpmCache: map[string]rpmResult{}}

type rpmResult struct {
	at    time.Time
	lines map[string]string // path → flags
}

// verifyPackage compares a file with its package; nil when no package
// manager is present.
func verifyPackage(p string) *PkgCheck {
	if fi, err := os.Stat("/var/lib/dpkg/status"); err == nil {
		return verifyDpkg(p, fi.ModTime())
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		return verifyRpm(p)
	}
	return nil
}

// usrMergeAlternatives: /bin and /usr/bin are the same place on merged systems.
func usrMergeAlternatives(p string) []string {
	out := []string{p}
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/"} {
		if strings.HasPrefix(p, "/usr"+d) {
			out = append(out, strings.TrimPrefix(p, "/usr"))
		} else if strings.HasPrefix(p, d) {
			out = append(out, "/usr"+p)
		}
	}
	return out
}

func verifyDpkg(p string, statusTime time.Time) *PkgCheck {
	pkgdb.Lock()
	if pkgdb.dpkg == nil || !statusTime.Equal(pkgdb.dpkgTime) {
		pkgdb.dpkg, pkgdb.dpkgTime = loadDpkg(), statusTime
	}
	var e dpkgEntry
	ok := false
	for _, c := range usrMergeAlternatives(p) {
		if e, ok = pkgdb.dpkg[c]; ok {
			break
		}
	}
	pkgdb.Unlock()
	if !ok {
		return &PkgCheck{Manager: "dpkg", Status: "unowned", Detail: "fichier installé hors de tout paquet"}
	}
	sum, err := md5File(p)
	switch {
	case err != nil:
		return &PkgCheck{Manager: "dpkg", Package: e.pkg, Status: "unverifiable", Detail: err.Error()}
	case e.md5 == "" || e.md5 == "newconffile":
		return &PkgCheck{Manager: "dpkg", Package: e.pkg, Status: "unverifiable", Detail: "aucune empreinte de référence dans le paquet"}
	case sum == e.md5:
		return &PkgCheck{Manager: "dpkg", Package: e.pkg, Status: "ok", Detail: "identique au fichier livré par le paquet"}
	case e.conf:
		return &PkgCheck{Manager: "dpkg", Package: e.pkg, Status: "config-modified", Detail: "fichier de configuration modifié depuis son installation"}
	}
	return &PkgCheck{Manager: "dpkg", Package: e.pkg, Status: "modified", Detail: "diffère du fichier livré par le paquet (empreinte MD5 du paquet " + e.md5 + ")"}
}

func md5File(p string) (string, error) {
	f, err := openNoAtime(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// loadDpkg indexes every file of the dpkg database with its reference
// checksum (info/*.md5sums for files, status "Conffiles" for configuration).
func loadDpkg() map[string]dpkgEntry {
	m := map[string]dpkgEntry{}
	files, _ := filepath.Glob("/var/lib/dpkg/info/*.md5sums")
	for _, f := range files {
		pkg := strings.TrimSuffix(filepath.Base(f), ".md5sums")
		pkg = strings.SplitN(pkg, ":", 2)[0]
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			if len(line) > 34 && line[32] == ' ' {
				m["/"+strings.TrimLeft(strings.TrimSpace(line[33:]), "/")] = dpkgEntry{pkg: pkg, md5: line[:32]}
			}
		}
		fh.Close()
	}
	fh, err := os.Open("/var/lib/dpkg/status")
	if err != nil {
		return m
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	pkg, inConf := "", false
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "Package: "):
			pkg, inConf = strings.TrimSpace(line[9:]), false
		case line == "Conffiles:":
			inConf = true
		case inConf && strings.HasPrefix(line, " /"):
			f := strings.Fields(line)
			if len(f) >= 2 {
				m[f[0]] = dpkgEntry{pkg: pkg, md5: f[1], conf: true}
			}
		case !strings.HasPrefix(line, " "):
			inConf = false
		}
	}
	return m
}

func verifyRpm(p string) *PkgCheck {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "rpm", "-qf", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n", p).Output()
	if err != nil {
		return &PkgCheck{Manager: "rpm", Status: "unowned", Detail: "fichier installé hors de tout paquet"}
	}
	pkg := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	pkgdb.Lock()
	r, ok := pkgdb.rpmCache[pkg]
	pkgdb.Unlock()
	if !ok || time.Since(r.at) > time.Minute {
		r = rpmResult{at: time.Now(), lines: map[string]string{}}
		// exit status 1 just means "differences found"
		vout, _ := exec.CommandContext(ctx, "rpm", "-V", "--nodeps", "--noscripts", pkg).Output()
		for _, l := range strings.Split(string(vout), "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 && strings.HasPrefix(f[len(f)-1], "/") {
				flags := f[0]
				if len(f) >= 3 {
					flags += " " + f[1] // attribute marker: c (config), d, g, l, r
				}
				r.lines[f[len(f)-1]] = flags
			}
		}
		pkgdb.Lock()
		if len(pkgdb.rpmCache) > 500 {
			pkgdb.rpmCache = map[string]rpmResult{}
		}
		pkgdb.rpmCache[pkg] = r
		pkgdb.Unlock()
	}
	flags, changed := r.lines[p]
	switch {
	case !changed || !strings.Contains(strings.SplitN(flags, " ", 2)[0], "5"):
		return &PkgCheck{Manager: "rpm", Package: pkg, Status: "ok", Detail: "contenu identique au fichier livré par le paquet"}
	case strings.HasSuffix(flags, " c"):
		return &PkgCheck{Manager: "rpm", Package: pkg, Status: "config-modified", Detail: "fichier de configuration modifié (rpm -V : " + flags + ")"}
	}
	return &PkgCheck{Manager: "rpm", Package: pkg, Status: "modified", Detail: "diffère du fichier livré par le paquet (rpm -V : " + flags + ")"}
}

// SigCheck is the Authenticode verification of a Windows executable (unused on Linux).
type SigCheck struct {
	Status string `json:"status"`
	Signer string `json:"signer,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func verifySignatureSHA(string, string) *SigCheck { return nil }

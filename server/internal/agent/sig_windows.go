// Copyright (c) Optimium Nexus LLC. All rights reserved.
// Authenticode verification of Windows executables: embedded signature, or
// membership of a Windows catalog (system files), with the signer's name.
// No network access: revocation is not fetched (cache only).

package agent

import (
	"fmt"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

var (
	wintrust                 = syscall.NewLazyDLL("wintrust.dll")
	pWinVerifyTrust          = wintrust.NewProc("WinVerifyTrust")
	pWTHelperProvDataFromSD  = wintrust.NewProc("WTHelperProvDataFromStateData")
	pWTHelperGetProvSigner   = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	pCATAdminAcquireContext2 = wintrust.NewProc("CryptCATAdminAcquireContext2")
	pCATAdminReleaseContext  = wintrust.NewProc("CryptCATAdminReleaseContext")
	pCATAdminCalcHash2       = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	pCATAdminEnumCatalog     = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	pCATAdminReleaseCatalog  = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	pCATCatalogInfoFromCtx   = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	pCertGetNameStringW      = crypt32.NewProc("CertGetNameStringW")
	pRtlMoveMemory           = kernel32.NewProc("RtlMoveMemory")
	actionGenericVerifyV2    = syscall.GUID{Data1: 0xaac56b, Data2: 0xcd44, Data3: 0x11d0, Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee}}
	sigCache                 = struct {
		sync.Mutex
		m map[string]*SigCheck
	}{m: map[string]*SigCheck{}}
)

type wintrustFileInfo struct {
	CbStruct     uint32
	FilePath     *uint16
	File         uintptr
	KnownSubject uintptr
}

type wintrustCatalogInfo struct {
	CbStruct          uint32
	CatalogVersion    uint32
	CatalogFilePath   *uint16
	MemberTag         *uint16
	MemberFilePath    *uint16
	MemberFile        uintptr
	CalculatedHash    *byte
	CalculatedHashLen uint32
	CatalogContext    uintptr
	CatAdmin          uintptr
}

type wintrustData struct {
	CbStruct           uint32
	PolicyCallbackData uintptr
	SIPClientData      uintptr
	UIChoice           uint32
	RevocationChecks   uint32
	UnionChoice        uint32
	Union              unsafe.Pointer // typed pointer: kept valid if the stack moves
	StateAction        uint32
	StateData          uintptr
	URLReference       *uint16
	ProvFlags          uint32
	UIContext          uint32
	SignatureSettings  uintptr
}

type catalogInfo struct {
	CbStruct    uint32
	CatalogFile [260]uint16
}

const (
	wtdUINone            = 2
	wtdChoiceFile        = 1
	wtdChoiceCatalog     = 2
	wtdStateVerify       = 1
	wtdStateClose        = 2
	wtdCacheOnlyURL      = 0x1000
	wtdRevocationNone    = 0x10
	trustNoSignature     = 0x800B0100
	trustBadDigest       = 0x80096010
	trustExplicitDistrst = 0x800B0111
	certUntrustedRoot    = 0x800B0109
	certExpired          = 0x800B0101
	trustSubjectNotTrust = 0x800B0004
)

// verifySignature checks the Authenticode signature of a PE file. The
// result is cached by content fingerprint.
func verifySignatureSHA(p, sha string) *SigCheck {
	if sha != "" {
		sigCache.Lock()
		c, ok := sigCache.m[sha]
		sigCache.Unlock()
		if ok {
			return c
		}
	}
	c := verifyEmbedded(p)
	if c.Status == "unsigned" {
		if cat := verifyCatalog(p); cat != nil {
			c = cat
		}
	}
	if sha != "" {
		sigCache.Lock()
		if len(sigCache.m) > 5000 {
			sigCache.m = map[string]*SigCheck{}
		}
		sigCache.m[sha] = c
		sigCache.Unlock()
	}
	return c
}

func trustResult(r uintptr, catalog bool, signer string) *SigCheck {
	how := "signature intégrée"
	if catalog {
		how = "catalogue Windows"
	}
	switch uint32(r) {
	case 0:
		return &SigCheck{Status: "valid", Signer: signer, Detail: "signature Authenticode valide (" + how + ")"}
	case trustNoSignature:
		return &SigCheck{Status: "unsigned", Detail: "aucune signature Authenticode"}
	case trustBadDigest:
		return &SigCheck{Status: "invalid", Signer: signer, Detail: "signature présente mais le fichier a été modifié après signature"}
	case trustExplicitDistrst:
		return &SigCheck{Status: "invalid", Signer: signer, Detail: "certificat du signataire explicitement révoqué ou interdit"}
	case certUntrustedRoot:
		return &SigCheck{Status: "untrusted", Signer: signer, Detail: "signé par une autorité non approuvée (certificat auto-signé ou inconnu)"}
	case certExpired:
		return &SigCheck{Status: "untrusted", Signer: signer, Detail: "certificat du signataire expiré sans horodatage"}
	case trustSubjectNotTrust:
		return &SigCheck{Status: "untrusted", Signer: signer, Detail: "signataire non approuvé"}
	}
	return &SigCheck{Status: "invalid", Signer: signer, Detail: fmt.Sprintf("vérification Authenticode en échec (0x%08x)", uint32(r))}
}

// runTrust calls WinVerifyTrust, reads the signer, then closes the state.
func runTrust(d *wintrustData) (uintptr, string) {
	d.CbStruct = uint32(unsafe.Sizeof(*d))
	d.UIChoice, d.StateAction = wtdUINone, wtdStateVerify
	d.ProvFlags = wtdCacheOnlyURL | wtdRevocationNone
	r, _, _ := pWinVerifyTrust.Call(^uintptr(0), uintptr(unsafe.Pointer(&actionGenericVerifyV2)), uintptr(unsafe.Pointer(d)))
	signer := ""
	if d.StateData != 0 {
		if prov, _, _ := pWTHelperProvDataFromSD.Call(d.StateData); prov != 0 {
			if sg, _, _ := pWTHelperGetProvSigner.Call(prov, 0, 0, 0); sg != 0 {
				// CRYPT_PROVIDER_SGNR: cbStruct, sftVerifyAsOf, csCertChain (12), pasCertChain (16);
				// CRYPT_PROVIDER_CERT: cbStruct, pCert (8). Read with RtlMoveMemory:
				// memory owned by Windows, never converted to Go pointers.
				var n uint32
				var chain, cert uintptr
				pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&n)), sg+12, 4)
				if n > 0 {
					pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&chain)), sg+16, unsafe.Sizeof(chain))
				}
				if chain != 0 {
					pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&cert)), chain+8, unsafe.Sizeof(cert))
				}
				if cert != 0 {
					buf := make([]uint16, 256)
					if k, _, _ := pCertGetNameStringW.Call(cert, 4 /*SIMPLE_DISPLAY*/, 0, 0, uintptr(unsafe.Pointer(&buf[0])), 256); k > 1 {
						signer = syscall.UTF16ToString(buf)
					}
				}
			}
		}
	}
	d.StateAction = wtdStateClose
	pWinVerifyTrust.Call(^uintptr(0), uintptr(unsafe.Pointer(&actionGenericVerifyV2)), uintptr(unsafe.Pointer(d)))
	return r, signer
}

func verifyEmbedded(p string) *SigCheck {
	pp, _ := syscall.UTF16PtrFromString(p)
	fi := wintrustFileInfo{FilePath: pp}
	fi.CbStruct = uint32(unsafe.Sizeof(fi))
	d := wintrustData{UnionChoice: wtdChoiceFile, Union: unsafe.Pointer(&fi)}
	r, signer := runTrust(&d)
	return trustResult(r, false, signer)
}

// verifyCatalog looks the file's hash up in the Windows catalogs (how most
// system files are signed) and verifies that catalog.
func verifyCatalog(p string) *SigCheck {
	alg, _ := syscall.UTF16PtrFromString("SHA256")
	var admin uintptr
	if r, _, _ := pCATAdminAcquireContext2.Call(uintptr(unsafe.Pointer(&admin)), 0, uintptr(unsafe.Pointer(alg)), 0, 0); r == 0 {
		return nil
	}
	defer pCATAdminReleaseContext.Call(admin, 0)
	pp, _ := syscall.UTF16PtrFromString(p)
	h, err := syscall.CreateFile(pp, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil
	}
	defer syscall.CloseHandle(h)
	hash := make([]byte, 64)
	n := uint32(len(hash))
	if r, _, _ := pCATAdminCalcHash2.Call(admin, uintptr(h), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0); r == 0 {
		return nil
	}
	hash = hash[:n]
	cat, _, _ := pCATAdminEnumCatalog.Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(n), 0, 0)
	if cat == 0 {
		return nil
	}
	defer pCATAdminReleaseCatalog.Call(admin, cat, 0)
	var ci catalogInfo
	ci.CbStruct = uint32(unsafe.Sizeof(ci))
	if r, _, _ := pCATCatalogInfoFromCtx.Call(cat, uintptr(unsafe.Pointer(&ci)), 0); r == 0 {
		return nil
	}
	tag, _ := syscall.UTF16PtrFromString(strings.ToUpper(fmt.Sprintf("%x", hash)))
	info := wintrustCatalogInfo{CatalogFilePath: &ci.CatalogFile[0], MemberTag: tag, MemberFilePath: pp, MemberFile: uintptr(h),
		CalculatedHash: &hash[0], CalculatedHashLen: n, CatAdmin: admin}
	info.CbStruct = uint32(unsafe.Sizeof(info))
	d := wintrustData{UnionChoice: wtdChoiceCatalog, Union: unsafe.Pointer(&info)}
	r, signer := runTrust(&d)
	return trustResult(r, true, signer)
}

// PkgCheck (package origin) is a Linux notion; Windows system files are
// verified by their catalog signature.
type PkgCheck struct {
	Manager string `json:"manager"`
	Package string `json:"package,omitempty"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

func verifyPackage(string) *PkgCheck { return nil }

// SigCheck is the Authenticode verification of a Windows executable.
type SigCheck struct {
	Status string `json:"status"` // valid | unsigned | invalid | untrusted
	Signer string `json:"signer,omitempty"`
	Detail string `json:"detail,omitempty"`
}

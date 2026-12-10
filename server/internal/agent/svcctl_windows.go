// Copyright (c) Optimium Nexus LLC. All rights reserved.
// Windows service management from the agent's own command line (SCM API).

//go:build windows

package agent

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

var (
	pCreateServiceW        = advapi32.NewProc("CreateServiceW")
	pStartServiceW         = advapi32.NewProc("StartServiceW")
	pControlService        = advapi32.NewProc("ControlService")
	pDeleteService         = advapi32.NewProc("DeleteService")
	pQueryServiceStatus    = advapi32.NewProc("QueryServiceStatus")
	pChangeServiceConfig2W = advapi32.NewProc("ChangeServiceConfig2W")
)

const serviceName = "SentinelFimAgent"

func openSCM() (uintptr, error) {
	h, _, err := pOpenSCManagerW.Call(0, 0, 0xF003F /*ALL_ACCESS*/)
	if h == 0 {
		return 0, fmt.Errorf("gestionnaire de services : %v (exécuter en administrateur)", err)
	}
	return h, nil
}

func openSvc(access uintptr) (uintptr, uintptr, error) {
	scm, err := openSCM()
	if err != nil {
		return 0, 0, err
	}
	n, _ := syscall.UTF16PtrFromString(serviceName)
	s, _, err := pOpenServiceW.Call(scm, uintptr(unsafe.Pointer(n)), access)
	if s == 0 {
		pCloseServiceHandle.Call(scm)
		return 0, 0, fmt.Errorf("service %s : %v", serviceName, err)
	}
	return scm, s, nil
}

// ServiceInstall registers the agent as an automatic service with restart
// on failure (5 s, 15 s, 60 s) and a description.
func ServiceInstall(exe, config string) error {
	scm, err := openSCM()
	if err != nil {
		return err
	}
	defer pCloseServiceHandle.Call(scm)
	n, _ := syscall.UTF16PtrFromString(serviceName)
	d, _ := syscall.UTF16PtrFromString("SENTINEL-AGENTIC-FIM Agent")
	cmd, _ := syscall.UTF16PtrFromString(fmt.Sprintf(`"%s" service -config "%s"`, exe, config))
	s, _, err := pCreateServiceW.Call(scm, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(d)), 0xF01FF, 0x10, 2 /*AUTO_START*/, 1, uintptr(unsafe.Pointer(cmd)), 0, 0, 0, 0, 0)
	if s == 0 {
		return fmt.Errorf("création du service : %v", err)
	}
	defer pCloseServiceHandle.Call(s)
	desc, _ := syscall.UTF16PtrFromString("Surveillance de l'intégrité des fichiers et du registre (SENTINEL-AGENTIC-FIM)")
	pChangeServiceConfig2W.Call(s, 1 /*DESCRIPTION*/, uintptr(unsafe.Pointer(&desc)))
	type scAction struct{ Type, Delay uint32 }
	acts := []scAction{{1, 5000}, {1, 15000}, {1, 60000}}
	fa := struct {
		Reset           uint32
		Reboot, Command *uint16
		Count           uint32
		Actions         *scAction
	}{86400, nil, nil, 3, &acts[0]}
	pChangeServiceConfig2W.Call(s, 2 /*FAILURE_ACTIONS*/, uintptr(unsafe.Pointer(&fa)))
	flag := uint32(1)
	pChangeServiceConfig2W.Call(s, 4 /*FAILURE_ACTIONS_FLAG*/, uintptr(unsafe.Pointer(&flag)))
	return nil
}

func ServiceStart() error {
	scm, s, err := openSvc(0x0010 /*START*/)
	if err != nil {
		return err
	}
	defer pCloseServiceHandle.Call(scm)
	defer pCloseServiceHandle.Call(s)
	if r, _, err := pStartServiceW.Call(s, 0, 0); r == 0 {
		return err
	}
	return nil
}

func ServiceStop() error {
	scm, s, err := openSvc(0x0020 /*STOP*/ | 0x0004 /*QUERY_STATUS*/)
	if err != nil {
		return fmt.Errorf("%v (protection contre l'arrêt active ? la lever depuis la console)", err)
	}
	defer pCloseServiceHandle.Call(scm)
	defer pCloseServiceHandle.Call(s)
	var st serviceStatus
	if r, _, err := pControlService.Call(s, ctrlStop, uintptr(unsafe.Pointer(&st))); r == 0 {
		return err
	}
	for i := 0; i < 30; i++ {
		pQueryServiceStatus.Call(s, uintptr(unsafe.Pointer(&st)))
		if st.CurrentState == svcStopped {
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("le service ne s'est pas arrêté")
}

func ServiceUninstall() error {
	ServiceStop()
	scm, s, err := openSvc(0x10000 /*DELETE*/)
	if err != nil {
		return err
	}
	defer pCloseServiceHandle.Call(scm)
	defer pCloseServiceHandle.Call(s)
	if r, _, err := pDeleteService.Call(s); r == 0 {
		return err
	}
	return nil
}

func ServiceState() string {
	scm, s, err := openSvc(0x0004)
	if err != nil {
		return "absent"
	}
	defer pCloseServiceHandle.Call(scm)
	defer pCloseServiceHandle.Call(s)
	var st serviceStatus
	pQueryServiceStatus.Call(s, uintptr(unsafe.Pointer(&st)))
	return map[uint32]string{1: "arrêté", 2: "démarrage", 3: "arrêt en cours", 4: "en cours d'exécution", 7: "en pause"}[st.CurrentState]
}

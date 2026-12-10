// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — Windows service control (Service Control Manager),
// implemented directly on advapi32 (no third-party package).

//go:build windows

package agent

import (
	"context"
	"errors"
	"syscall"
	"unsafe"
)

var (
	pStartServiceCtrlDispatcherW  = advapi32.NewProc("StartServiceCtrlDispatcherW")
	pRegisterServiceCtrlHandlerEx = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	pSetServiceStatus             = advapi32.NewProc("SetServiceStatus")
)

const (
	svcWin32OwnProcess = 0x10
	svcStopped         = 1
	svcStartPending    = 2
	svcStopPending     = 3
	svcRunning         = 4
	acceptStop         = 1
	acceptShutdown     = 4
	ctrlStop           = 1
	ctrlInterrogate    = 4
	ctrlShutdown       = 5
	errNotAService     = 1063 // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
)

type serviceStatus struct {
	ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint uint32
}

type serviceTableEntry struct {
	name *uint16
	proc uintptr
}

var (
	svcHandle uintptr
	svcState  serviceStatus
	svcCancel context.CancelFunc
	svcRun    func(context.Context)
	svcName   *uint16
)

// ErrNotService means the process was started from a console.
var ErrNotService = errors.New("pas lancé par le gestionnaire de services")

func setSvcStatus(state, accepts uint32) {
	svcState = serviceStatus{ServiceType: svcWin32OwnProcess, CurrentState: state, ControlsAccepted: accepts}
	if state == svcStartPending || state == svcStopPending {
		svcState.WaitHint = 30000
		svcState.CheckPoint++
	}
	pSetServiceStatus.Call(svcHandle, uintptr(unsafe.Pointer(&svcState)))
}

func ctrlHandler(ctrl, evType, evData, ctx uintptr) uintptr {
	switch ctrl {
	case ctrlStop, ctrlShutdown:
		setSvcStatus(svcStopPending, 0)
		if svcCancel != nil {
			svcCancel()
		}
	case ctrlInterrogate:
		pSetServiceStatus.Call(svcHandle, uintptr(unsafe.Pointer(&svcState)))
	}
	return 0
}

func serviceMain(argc, argv uintptr) uintptr {
	h, _, _ := pRegisterServiceCtrlHandlerEx.Call(uintptr(unsafe.Pointer(svcName)), syscall.NewCallback(ctrlHandler), 0)
	svcHandle = h
	setSvcStatus(svcStartPending, 0)
	ctx, cancel := context.WithCancel(context.Background())
	svcCancel = cancel
	setSvcStatus(svcRunning, acceptStop|acceptShutdown)
	svcRun(ctx)
	setSvcStatus(svcStopped, 0)
	return 0
}

// RunService hands the process to the Service Control Manager. It returns
// ErrNotService when started interactively.
func RunService(name string, run func(context.Context)) error {
	svcRun = run
	svcName, _ = syscall.UTF16PtrFromString(name)
	table := []serviceTableEntry{{svcName, syscall.NewCallback(serviceMain)}, {nil, 0}}
	r, _, err := pStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		if en, ok := err.(syscall.Errno); ok && en == errNotAService {
			return ErrNotService
		}
		return err
	}
	return nil
}

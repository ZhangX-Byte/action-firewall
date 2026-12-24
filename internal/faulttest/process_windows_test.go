package faulttest

import (
	"fmt"
	"os/exec"
	"syscall"
)

const exeSuffix = ".exe"

var (
	ntdll           = syscall.NewLazyDLL("ntdll.dll")
	suspendProcess  = ntdll.NewProc("NtSuspendProcess")
	resumeProcess   = ntdll.NewProc("NtResumeProcess")
	consoleCtrl     = syscall.NewLazyDLL("kernel32.dll").NewProc("GenerateConsoleCtrlEvent")
	ctrlBreak       = uintptr(1)
	suspendOrResume = uint32(0x0800)
)

// ownGroup lets a test send a console event to the process alone.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

func ntCall(proc *syscall.LazyProc, pid int) error {
	h, err := syscall.OpenProcess(suspendOrResume, false, uint32(pid))
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	if status, _, _ := proc.Call(uintptr(h)); status != 0 {
		return fmt.Errorf("%s: status %#x", proc.Name, status)
	}
	return nil
}

func suspend(pid int) error { return ntCall(suspendProcess, pid) }
func resume(pid int) error  { return ntCall(resumeProcess, pid) }

// terminate asks the process to stop. Go programs receive CTRL_BREAK as
// os.Interrupt, which serve handles like SIGTERM. It needs a console.
func terminate(pid int) error {
	if ok, _, err := consoleCtrl.Call(ctrlBreak, uintptr(pid)); ok == 0 {
		return err
	}
	return nil
}

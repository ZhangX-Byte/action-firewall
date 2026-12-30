//go:build windows

package mcpconnect

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	defaultStdioGraceDuration = 400 * time.Millisecond

	winCreateSuspended        = 0x00000004
	winCreateNewProcessGroup  = 0x00000200
	winCreateUnicodeEnv       = 0x00000400
	winCreateNoWindow         = 0x08000000
	winJobLimitKillOnJobClose = 0x00002000
	winJobExtLimitInfoClass   = 9
	winHandleFlagInherit      = 0x00000001
	winWaitObject0            = 0x00000000
)

var (
	modKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW        = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = modKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject      = modKernel32.NewProc("TerminateJobObject")
	procResumeThread            = modKernel32.NewProc("ResumeThread")
)

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// managedStdioProcess owns a Windows stdio child process tree inside a Job
// Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. The child is
// created suspended (CREATE_SUSPENDED), assigned to the Job Object BEFORE its
// primary thread runs (preventing unmanaged descendants), and resumed.
type managedStdioProcess struct {
	pid          int
	procHandle   syscall.Handle
	jobHandle    syscall.Handle
	stdinW       *os.File
	stdoutR      *os.File
	grace        time.Duration
	waitDone     chan struct{}
	stopCtxWatch chan struct{}
	closeOnce    sync.Once
}

func startManagedStdio(ctx context.Context, command string, args, env []string, grace time.Duration) (*managedStdioProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if grace <= 0 {
		grace = defaultStdioGraceDuration
	}
	exePath, err := exec.LookPath(command)
	if err != nil {
		return nil, err
	}

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create stdio stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return nil, fmt.Errorf("create stdio stdout pipe: %w", err)
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	closeChildEnds := func() {
		_ = stdinR.Close()
		_ = stdoutW.Close()
		_ = devNull.Close()
	}
	closeAllPipes := func() {
		closeChildEnds()
		_ = stdinW.Close()
		_ = stdoutR.Close()
	}

	// Mark ONLY the child-side stdio handles inheritable.
	for _, f := range []*os.File{stdinR, stdoutW, devNull} {
		if err := syscall.SetHandleInformation(syscall.Handle(f.Fd()), winHandleFlagInherit, winHandleFlagInherit); err != nil {
			closeAllPipes()
			return nil, fmt.Errorf("set child handle inherit: %w", err)
		}
	}
	for _, f := range []*os.File{stdinW, stdoutR} {
		_ = syscall.SetHandleInformation(syscall.Handle(f.Fd()), winHandleFlagInherit, 0)
	}

	jobHandle, err := createKillOnCloseJobObject()
	if err != nil {
		closeAllPipes()
		return nil, err
	}

	appPtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		_ = syscall.CloseHandle(jobHandle)
		closeAllPipes()
		return nil, err
	}
	cmdLineStr := buildWindowsCmdLine(exePath, args)
	cmdLinePtr, err := syscall.UTF16PtrFromString(cmdLineStr)
	if err != nil {
		_ = syscall.CloseHandle(jobHandle)
		closeAllPipes()
		return nil, err
	}
	envBlock := createWindowsEnvBlock(env)

	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = syscall.STARTF_USESTDHANDLES
	si.StdInput = syscall.Handle(stdinR.Fd())
	si.StdOutput = syscall.Handle(stdoutW.Fd())
	si.StdErr = syscall.Handle(devNull.Fd())

	var pi syscall.ProcessInformation
	flags := uint32(winCreateSuspended | winCreateNewProcessGroup | winCreateUnicodeEnv | winCreateNoWindow)
	var envPtr *uint16
	if len(envBlock) > 0 {
		envPtr = &envBlock[0]
	}
	err = syscall.CreateProcess(appPtr, cmdLinePtr, nil, nil, true, flags, envPtr, nil, &si, &pi)
	closeChildEnds()
	if err != nil {
		_ = syscall.CloseHandle(jobHandle)
		_ = stdinW.Close()
		_ = stdoutR.Close()
		return nil, err
	}

	// Assign to Job Object BEFORE resuming the primary thread so zero
	// unmanaged descendants can ever spawn outside the Job Object.
	r1, _, assignErr := procAssignProcessToJobObj.Call(uintptr(jobHandle), uintptr(pi.Process))
	if r1 == 0 {
		_ = syscall.TerminateProcess(pi.Process, 1)
		_ = syscall.CloseHandle(pi.Thread)
		_ = syscall.CloseHandle(pi.Process)
		_ = syscall.CloseHandle(jobHandle)
		_ = stdinW.Close()
		_ = stdoutR.Close()
		return nil, fmt.Errorf("assign child process to Windows Job Object: %w", assignErr)
	}

	r2, _, resumeErr := procResumeThread.Call(uintptr(pi.Thread))
	_ = syscall.CloseHandle(pi.Thread)
	if r2 == ^uintptr(0) {
		_, _, _ = procTerminateJobObject.Call(uintptr(jobHandle), 1)
		_ = syscall.CloseHandle(pi.Process)
		_ = syscall.CloseHandle(jobHandle)
		_ = stdinW.Close()
		_ = stdoutR.Close()
		return nil, fmt.Errorf("resume child process thread: %w", resumeErr)
	}

	p := &managedStdioProcess{
		pid:          int(pi.ProcessId),
		procHandle:   pi.Process,
		jobHandle:    jobHandle,
		stdinW:       stdinW,
		stdoutR:      stdoutR,
		grace:        grace,
		waitDone:     make(chan struct{}),
		stopCtxWatch: make(chan struct{}),
	}

	go func() {
		_, _ = syscall.WaitForSingleObject(p.procHandle, syscall.INFINITE)
		close(p.waitDone)
	}()

	go func() {
		select {
		case <-ctx.Done():
			_ = p.Close()
		case <-p.stopCtxWatch:
		}
	}()

	return p, nil
}

func createKillOnCloseJobObject() (syscall.Handle, error) {
	r1, _, err := procCreateJobObjectW.Call(0, 0)
	if r1 == 0 {
		return 0, fmt.Errorf("CreateJobObjectW: %w", err)
	}
	job := syscall.Handle(r1)
	var info jobObjectExtendedLimitInfo
	info.BasicLimitInformation.LimitFlags = winJobLimitKillOnJobClose
	r2, _, setErr := procSetInformationJobObject.Call(
		uintptr(job),
		uintptr(winJobExtLimitInfoClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r2 == 0 {
		_ = syscall.CloseHandle(job)
		return 0, fmt.Errorf("SetInformationJobObject(KILL_ON_JOB_CLOSE): %w", setErr)
	}
	return job, nil
}

func buildWindowsCmdLine(exe string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, syscall.EscapeArg(exe))
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

func createWindowsEnvBlock(env []string) []uint16 {
	if len(env) == 0 {
		return []uint16{0, 0}
	}
	var out []uint16
	for _, kv := range env {
		u16, err := syscall.UTF16FromString(kv)
		if err != nil {
			continue
		}
		out = append(out, u16...)
	}
	out = append(out, 0)
	return out
}

func (p *managedStdioProcess) PID() int  { return p.pid }
func (p *managedStdioProcess) PGID() int { return p.pid }

func (p *managedStdioProcess) Read(b []byte) (int, error)  { return p.stdoutR.Read(b) }
func (p *managedStdioProcess) Write(b []byte) (int, error) { return p.stdinW.Write(b) }

func (p *managedStdioProcess) Close() error {
	p.closeOnce.Do(func() {
		close(p.stopCtxWatch)
		_ = p.stdinW.Close()

		timer := time.NewTimer(p.grace)
		select {
		case <-p.waitDone:
			timer.Stop()
		case <-timer.C:
		}

		// Always terminate the Job Object so any remaining descendants are
		// guaranteed to exit even if the direct child exited on EOF.
		if p.jobHandle != 0 {
			_, _, _ = procTerminateJobObject.Call(uintptr(p.jobHandle), 1)
		}
		select {
		case <-p.waitDone:
		case <-time.After(2 * time.Second):
		}

		_ = p.stdoutR.Close()
		if p.procHandle != 0 {
			_ = syscall.CloseHandle(p.procHandle)
			p.procHandle = 0
		}
		if p.jobHandle != 0 {
			_ = syscall.CloseHandle(p.jobHandle)
			p.jobHandle = 0
		}
	})
	return nil
}

type managedStdioReader struct{ p *managedStdioProcess }

func (r managedStdioReader) Read(b []byte) (int, error) { return r.p.Read(b) }
func (r managedStdioReader) Close() error               { return r.p.Close() }

type managedStdioWriter struct{ p *managedStdioProcess }

func (w managedStdioWriter) Write(b []byte) (int, error) { return w.p.Write(b) }
func (w managedStdioWriter) Close() error                { return w.p.Close() }

var _ io.ReadCloser = managedStdioReader{}
var _ io.WriteCloser = managedStdioWriter{}

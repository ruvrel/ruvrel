package main

// What only Windows has.

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"unsafe"
)

const notSeen = "the environment and command line of running programs"

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	advapi32         = syscall.NewLazyDLL("advapi32.dll")
	lockFileEx       = kernel32.NewProc("LockFileEx")
	setConsoleMode   = kernel32.NewProc("SetConsoleMode")
	localFree        = kernel32.NewProc("LocalFree")
	textToDescriptor = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	descriptorDacl   = advapi32.NewProc("GetSecurityDescriptorDacl")
	setNamedSecurity = advapi32.NewProc("SetNamedSecurityInfoW")
	setSecurity      = advapi32.NewProc("SetSecurityInfo")
)

const (
	fileObject   = 1
	kernelObject = 6

	daclInformation      = 0x4
	protectedInformation = 0x80000000 // nothing is inherited from the folder
)

// withDacl hands a list of who may do what, written in Windows' own notation,
// to use.
func withDacl(text string, use func(dacl uintptr) uintptr) error {
	t, err := syscall.UTF16PtrFromString(text)
	if err != nil {
		return err
	}
	var descriptor, dacl uintptr
	var present, byDefault int32
	if ok, _, e := textToDescriptor.Call(uintptr(unsafe.Pointer(t)), 1, uintptr(unsafe.Pointer(&descriptor)), 0); ok == 0 {
		return e
	}
	defer localFree.Call(descriptor)
	ok, _, e := descriptorDacl.Call(descriptor, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&byDefault)))
	if ok == 0 {
		return e
	}
	if present == 0 || dacl == 0 {
		return errors.New("no list")
	}
	if code := use(dacl); code != 0 {
		return syscall.Errno(code)
	}
	return nil
}

// closeMemory lets only the system open ruvrel. "OW" takes from the user's other
// programs the right to change that again.
func closeMemory() error {
	self, err := syscall.GetCurrentProcess()
	if err == nil {
		err = withDacl("D:P(A;;GA;;;SY)(A;;0x101000;;;OW)", func(dacl uintptr) uintptr {
			code, _, _ := setSecurity.Call(uintptr(self), kernelObject, daclInformation|protectedInformation, 0, 0, dacl, 0)
			return code
		})
	}
	if err != nil {
		return errors.New("this system does not let ruvrel protect its memory")
	}
	return nil
}

// ownerOnly closes a file to everyone but its user, the system and
// administrators.
func ownerOnly(path string) error {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return err
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return withDacl("D:P(A;;FA;;;"+sid+")(A;;FA;;;SY)(A;;FA;;;BA)", func(dacl uintptr) uintptr {
		code, _, _ := setNamedSecurity.Call(uintptr(unsafe.Pointer(name)), fileObject, daclInformation|protectedInformation, 0, 0, dacl, 0)
		return code
	})
}

// openToOthers cannot be told from the mode on Windows, so ruvrel on always
// closes the file.
func openToOthers(mode os.FileMode) bool { return false }

func makePrivate(path string, mode os.FileMode) (os.FileMode, error) {
	beforeReplace(path)
	if ownerOnly(path) != nil {
		return 0, errors.New("this storage cannot keep .env private. Move the project to your home folder")
	}
	// Windows keeps no 600. The list above does that work, and the mode only
	// says whether the file is read-only.
	info, err := os.Lstat(path)
	if err != nil {
		return 0, errors.New("cannot read .env")
	}
	return info.Mode().Perm(), nil
}

// beforeReplace takes "read-only" off: Windows does not replace such a file.
func beforeReplace(path string) {
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		os.Chmod(path, privateMode)
	}
}

// systemUser is 0, like root, when ruvrel was started as administrator.
func systemUser() int {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return 0
	}
	defer token.Close()
	const tokenElevation = 20
	var elevated, size uint32
	err = syscall.GetTokenInformation(token, tokenElevation, (*byte)(unsafe.Pointer(&elevated)), 4, &size)
	if err != nil || elevated != 0 {
		return 0
	}
	return 1
}

func lockFile(f *os.File, wait bool) error {
	flags := uintptr(2) // only one may have it
	if !wait {
		flags |= 1
	}
	var at syscall.Overlapped
	if ok, _, e := lockFileEx.Call(f.Fd(), flags, 0, 1, 0, uintptr(unsafe.Pointer(&at))); ok == 0 {
		return e
	}
	return nil
}

func oneName(path string, info os.FileInfo) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var d syscall.ByHandleFileInformation
	return syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &d) == nil && d.NumberOfLinks == 1
}

func programs() map[int]string {
	all := map[int]string{}
	list, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return all
	}
	defer syscall.CloseHandle(list)
	var x syscall.ProcessEntry32
	x.Size = uint32(unsafe.Sizeof(x))
	for err = syscall.Process32First(list, &x); err == nil; err = syscall.Process32Next(list, &x) {
		all[int(x.ProcessID)] = syscall.UTF16ToString(x.ExeFile[:])
	}
	return all
}

// runningLeaks cannot look into other programs here. ruvrel check says so.
func runningLeaks(env string, look []needle) []place { return nil }

// become starts the command and waits, because a Windows program cannot turn
// into another one.
func become(path string, argv, environ []string) (int, error) {
	cmd := exec.Command(path, argv[1:]...)
	cmd.Env = environ
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	keys := make(chan os.Signal, 16) // Ctrl-C belongs to the command
	signal.Notify(keys, os.Interrupt)
	defer signal.Stop(keys)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	cmd.Wait()
	return cmd.ProcessState.ExitCode(), nil
}

func openTerminal() (in, out *os.File, err error) {
	if in, err = os.OpenFile("CONIN$", os.O_RDWR, 0); err != nil {
		return nil, nil, err
	}
	if out, err = os.OpenFile("CONOUT$", os.O_RDWR, 0); err != nil {
		in.Close()
		return nil, nil, err
	}
	return in, out, nil
}

// changeConsole switches parts of the console mode off and on.
func changeConsole(f *os.File, off, on uint32) (restore func(), err error) {
	var old uint32
	if err := syscall.GetConsoleMode(syscall.Handle(f.Fd()), &old); err != nil {
		return nil, err
	}
	if ok, _, e := setConsoleMode.Call(f.Fd(), uintptr(old&^off|on)); ok == 0 {
		return nil, e
	}
	return func() { setConsoleMode.Call(f.Fd(), uintptr(old)) }, nil
}

func hideTyping(in *os.File) (restore func(), err error) {
	const processed, line, echo = 1, 2, 4
	return changeConsole(in, processed|line|echo, 0)
}

func secondScreen(out *os.File) (restore func(), err error) {
	const processed, terminalSigns = 1, 4
	return changeConsole(out, 0, processed|terminalSigns)
}

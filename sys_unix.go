//go:build linux || darwin

package main

// What Linux, Android and macOS have in common.

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

func systemUser() int { return os.Geteuid() }

// lockFile takes a lock that ends with the program. Without wait it fails when
// another program has it.
func lockFile(f *os.File, wait bool) error {
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	return syscall.Flock(int(f.Fd()), how)
}

// oneName is false for a file that has a second name elsewhere.
func oneName(path string, info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Nlink) == 1
}

// openToOthers reports whether other users of the device can open the file.
func openToOthers(mode os.FileMode) bool { return mode&^privateMode != 0 }

// makePrivate closes a file to the other users of the device. It is checked
// again, because some storage (an SD card) accepts the change and ignores it.
func makePrivate(path string, mode os.FileMode) (os.FileMode, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, errors.New("cannot read .env")
	}
	defer f.Close()
	if f.Chmod(mode&privateMode) != nil {
		return 0, errors.New("other users of this device can open .env, and ruvrel cannot change that. Make sure the file is yours")
	}
	info, err := f.Stat()
	if err != nil || info.Mode().Perm()&^privateMode != 0 {
		return 0, errors.New("this storage cannot keep .env private. Move the project to your home folder")
	}
	return info.Mode().Perm(), nil
}

// ownerOnly prepares a new empty file for secret content. Go creates it as 600.
func ownerOnly(path string) error { return nil }

func beforeReplace(path string) {}

// become turns ruvrel into the command: the terminal, signals and exit code are
// the command's own, and no ruvrel stays behind. It returns only on failure.
func become(path string, argv, environ []string) (int, error) {
	return 0, syscall.Exec(path, argv, environ)
}

func ioctl(f *os.File, request uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), request, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

func openTerminal() (in, out *os.File, err error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	return tty, tty, err
}

// hideTyping makes the terminal show nothing of what is typed, and give every
// key at once.
func hideTyping(in *os.File) (restore func(), err error) {
	var old syscall.Termios
	if err := ioctl(in, getTermios, unsafe.Pointer(&old)); err != nil {
		return nil, err
	}
	quiet := old
	quiet.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG
	quiet.Cc[syscall.VMIN], quiet.Cc[syscall.VTIME] = 1, 0
	if err := ioctl(in, setTermios, unsafe.Pointer(&quiet)); err != nil {
		return nil, err
	}
	return func() { ioctl(in, setTermios, unsafe.Pointer(&old)) }, nil
}

// secondScreen reports whether the terminal understands the signs that open
// and close a second screen.
func secondScreen(out *os.File) (restore func(), err error) { return func() {}, nil }

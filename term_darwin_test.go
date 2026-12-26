package main

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

func newTerminal() (master, tty *os.File, err error) {
	if master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0); err != nil {
		return nil, nil, err
	}
	var name [128]byte
	if err = ioctl(master, syscall.TIOCPTYGRANT, nil); err == nil {
		err = ioctl(master, syscall.TIOCPTYUNLK, nil)
	}
	if err == nil {
		err = ioctl(master, syscall.TIOCPTYGNAME, unsafe.Pointer(&name))
	}
	if err == nil {
		end := bytes.IndexByte(name[:], 0)
		tty, err = os.OpenFile(string(name[:end]), os.O_RDWR|syscall.O_NOCTTY, 0)
	}
	return master, tty, err
}

package main

// What only Linux and Android have.

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	getTermios = syscall.TCGETS
	setTermios = syscall.TCSETS

	notSeen = "" // what runningLeaks cannot see here
)

const (
	prGetDumpable = 3
	prSetDumpable = 4
)

// closeMemory stops other programs of the same user from reading ruvrel's memory
// and environment, where the real values are. It asks again afterwards: proot
// answers yes and does nothing.
func closeMemory() error {
	_, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetDumpable, 0, 0, 0, 0, 0)
	open, _, e2 := syscall.RawSyscall6(syscall.SYS_PRCTL, prGetDumpable, 0, 0, 0, 0, 0)
	if e != 0 || e2 != 0 || open != 0 {
		return errors.New("this system does not let ruvrel protect its memory. In Termux, use ruvrel in Termux itself, not inside proot")
	}
	return nil
}

// programs gives the number and name of every running program.
func programs() map[int]string {
	all := map[int]string{}
	names, _ := os.ReadDir("/proc")
	for _, n := range names {
		pid, err := strconv.Atoi(n.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile("/proc/" + n.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (name) state ... The name can hold spaces and brackets.
		open, shut := bytes.IndexByte(stat, '('), bytes.LastIndexByte(stat, ')')
		if open < 0 || shut < open {
			continue
		}
		if f := bytes.Fields(stat[shut+1:]); len(f) > 0 && f[0][0] != 'Z' && f[0][0] != 'X' {
			all[pid] = string(stat[open+1 : shut])
		}
	}
	return all
}

// runningLeaks looks at programs that already run. Their first environment,
// their command line and their open files can be read by any program of the
// same user.
func runningLeaks(env string, look []needle) []place {
	var found []place
	self := os.Getpid()
	for pid := range programs() {
		if pid == self {
			continue
		}
		dir := "/proc/" + strconv.Itoa(pid)
		name := "a running program"
		if comm, err := os.ReadFile(dir + "/comm"); err == nil {
			name = "running program " + strings.TrimSpace(string(comm))
		}
		name += " (" + strconv.Itoa(pid) + ")"
		for _, n := range look {
			if strings.Contains(name, n.value) {
				name = "running program " + strconv.Itoa(pid)
			}
		}
		for _, part := range []string{"environ", "cmdline"} {
			data, err := os.ReadFile(dir + "/" + part)
			if err != nil {
				continue
			}
			for _, n := range look {
				if findWhole(data, n.value) >= 0 {
					found = append(found, place{name, 0, "it was started with the value of " + n.name, true})
				}
			}
		}
		fds, _ := os.ReadDir(dir + "/fd")
		for _, fd := range fds {
			if to, err := os.Readlink(dir + "/fd/" + fd.Name()); err == nil && to == env {
				found = append(found, place{name, 0, "it has .env open", true})
				break
			}
		}
	}
	return found
}

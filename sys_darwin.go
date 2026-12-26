package main

// What only macOS has.

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

const (
	getTermios = syscall.TIOCGETA
	setTermios = syscall.TIOCSETA

	notSeen = "programs that have .env open now"
)

const ptDenyAttach = 31

// closeMemory stops debuggers from opening ruvrel.
func closeMemory() error {
	if _, _, e := syscall.Syscall6(syscall.SYS_PTRACE, ptDenyAttach, 0, 0, 0, 0, 0); e != 0 {
		return errors.New("this system does not let ruvrel protect its memory")
	}
	return nil
}

// listPrograms asks the system's own ps. Its lines start with a number.
func listPrograms(options ...string) (map[int]string, error) {
	cmd := exec.Command("/bin/ps", options...)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	all := map[int]string{}
	for _, line := range strings.Split(string(out), "\n") {
		number, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		if pid, err := strconv.Atoi(number); err == nil && pid != os.Getpid() && pid != cmd.Process.Pid {
			all[pid] = strings.TrimSpace(rest)
		}
	}
	return all, nil
}

func programs() map[int]string {
	all, _ := listPrograms("-axo", "pid=,ucomm=")
	return all
}

// runningLeaks looks at the command line and, as far as macOS shows it, the
// environment of programs that already run.
func runningLeaks(env string, look []needle) []place {
	all, err := listPrograms("-axwwE", "-o", "pid=,command=")
	if err != nil {
		return []place{{"running programs", 0, "ruvrel could not look at them", true}}
	}
	var found []place
	for pid, text := range all {
		for _, n := range look {
			if findWhole([]byte(text), n.value) >= 0 {
				found = append(found, place{"running program " + strconv.Itoa(pid), 0, "it was started with the value of " + n.name, true})
			}
		}
	}
	return found
}

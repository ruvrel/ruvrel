//go:build linux || darwin

package main

import (
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// onTerminal starts ruvrel in a new terminal of its own. answer gets everything
// shown so far and returns what to type next, or "".
func (b *box) onTerminal(answer func(shown string) string, args ...string) (string, int) {
	b.t.Helper()
	master, tty, err := newTerminal()
	if err != nil {
		b.t.Fatal("no new terminal can be opened here: ", err)
	}
	defer master.Close()
	c := b.cmd(args...)
	c.Env = append(c.Env, "RUVREL_TTY=1")
	c.Stdin, c.Stdout, c.Stderr = tty, tty, tty
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := c.Start(); err != nil {
		b.t.Fatal(err)
	}
	tty.Close()
	guard := time.AfterFunc(30*time.Second, func() { c.Process.Kill() })
	defer guard.Stop()
	shown, buf := "", make([]byte, 4096)
	for {
		n, err := master.Read(buf)
		if err != nil {
			break
		}
		shown += string(buf[:n])
		if text := answer(shown); text != "" {
			master.WriteString(text)
		}
	}
	c.Wait()
	return shown, c.ProcessState.ExitCode()
}

// The password and the code are typed and shown on a real terminal here.
func TestOnARealTerminal(t *testing.T) {
	b := newBox(t)
	find := regexp.MustCompile(`(?:[0-9A-Z]{5}-){4}([0-9A-Z]{5})`)
	asked := 0
	answers := func(shown string) string {
		n := strings.Count(shown, "password: ") + strings.Count(shown, "again: ") + strings.Count(shown, "signs of the code: ")
		if n <= asked {
			return ""
		}
		asked = n
		switch n {
		case 1, 2:
			return password + "\r"
		case 3:
			return "wrong\r"
		}
		return strings.ToLower(find.FindStringSubmatch(shown)[1]) + "\r"
	}
	shown, code := b.onTerminal(answers, "on")
	if code != 0 || asked != 4 || strings.Contains(shown, password) || strings.Contains(shown, mark) {
		t.Fatalf("%d, asked %d times: %q", code, asked, shown)
	}
	// Outside the second screen, which keeps no history, there is no code.
	in, out := strings.Index(shown, "\x1b[?1049h"), strings.LastIndex(shown, "\x1b[?1049l")
	if in < 0 || out < in || find.MatchString(shown[:in]) || find.MatchString(shown[out:]) {
		t.Errorf("the code stays on the screen: %q", shown)
	}
	if strings.Contains(b.read(envName), mark) {
		t.Error("not hidden")
	}

	typed := false
	once := func(text string) func(string) string {
		typed = false
		return func(shown string) string {
			if typed || !strings.Contains(shown, "password: ") {
				return ""
			}
			typed = true
			return text
		}
	}
	if shown, code := b.onTerminal(once("\x03"), "off"); code != 1 || strings.Contains(b.read(envName), mark) {
		t.Errorf("Ctrl-C at the password: %d %q", code, shown)
	}
	shown, code = b.onTerminal(once(password+"\r"), "run", "--", "sh", "-c", `[ -t 0 ] && [ "$API_KEY" = `+keyValue+` ] && stty -a | grep -q " echo " && exit 5`)
	if code != 5 {
		t.Errorf("the terminal is not as it was: %d %q", code, shown)
	}
	if shown, code := b.onTerminal(once(password+"\r"), "off"); code != 0 {
		t.Errorf("%q", shown)
	}
	b.whole()
}

func TestNoTerminalNoPassword(t *testing.T) {
	b := newBox(t)
	b.must("on")
	c := b.cmd("run", "--", "echo", "STARTED")
	c.Env = append(c.Env, "RUVREL_TTY=1")
	c.Stdin = strings.NewReader(password + "\n")
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // as an AI tool starts it
	out, _ := c.CombinedOutput()
	if c.ProcessState.ExitCode() != 1 || strings.Contains(string(out), "STARTED") || !strings.Contains(string(out), "terminal is needed") {
		t.Errorf("%s", out)
	}
}

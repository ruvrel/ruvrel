package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// The other tests need a Unix shell. These start the real program on Windows:
// this test binary acts as ruvrel when RUVREL_SELF is set.
func TestMain(m *testing.M) {
	if os.Getenv("RUVREL_SELF") == "1" {
		os.Unsetenv("RUVREL_SELF")
		keyRounds = 1000
		checkRoot = func() error { return nil } // test machines run as administrator
		ask = func(string) ([]byte, error) { return []byte(winPassword), nil }
		showCode = func(string) error { return nil }
		if keys := os.Getenv("RUVREL_KEYS"); keys != "" { // the real console code
			if err := pressKeys(keys + "\r"); err != nil {
				os.Stderr.WriteString("pressKeys: " + err.Error())
				os.Exit(99)
			}
			ask = askPassword
		}
		main()
	}
	os.Exit(m.Run())
}

const (
	winPassword = "seven quiet camels"
	winValue    = "sk-" + mark + "-one"
	winReal     = testMarker + "\r\nAPI_KEY=" + winValue + "\r\nPORT=3000\r\n"
)

func winBox(t *testing.T) (dir string, ruvrel func(args ...string) (string, int)) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	dir = filepath.Join(home, "work", testFolder)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, envName), []byte(winReal), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, func(args ...string) (string, int) {
		c := exec.Command(os.Args[0], args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "RUVREL_SELF=1", "USERPROFILE="+home, "HOME="+home)
		out, _ := c.CombinedOutput()
		return string(out), c.ProcessState.ExitCode()
	}
}

func TestWindows(t *testing.T) {
	dir, ruvrel := winBox(t)
	env := filepath.Join(dir, envName)
	read := func() string { b, _ := os.ReadFile(env); return string(b) }
	must := func(args ...string) string {
		t.Helper()
		out, code := ruvrel(args...)
		if code != 0 {
			t.Fatalf("ruvrel %v: %d %s", args, code, out)
		}
		return out
	}
	for _, lost := range []bool{false, true} {
		os.Chmod(env, 0o400) // read-only
		must("on")
		if text := read(); strings.Contains(text, mark) || !strings.Contains(text, "sk-fake-") {
			t.Fatalf("not hidden: %q", text)
		}
		for _, f := range []string{env, filepath.Join(dir, spareName)} {
			// S-1-1-0 everyone, S-1-5-11 signed-in users, S-1-5-32-545 users
			out, err := exec.Command("icacls", f).CombinedOutput()
			if err != nil || strings.Contains(string(out), "Everyone") || strings.Contains(string(out), `\Users:`) ||
				strings.Contains(string(out), "Authenticated Users") || strings.Contains(string(out), "(I)") {
				t.Errorf("others can open %s: %s", f, out)
			}
		}
		if out := must("run", "--", "cmd", "/c", "echo %API_KEY%"); !strings.Contains(out, winValue) {
			t.Errorf("run gave %q", out)
		}
		if _, code := ruvrel("run", "--", "cmd", "/c", "exit 7"); code != 7 {
			t.Errorf("exit code %d", code)
		}
		if out, code := ruvrel("run", "--", `C:\x\Claude.EXE`); code != 1 || !strings.Contains(out, "without ruvrel") {
			t.Errorf("claude: %d %s", code, out)
		}
		if out := must("check"); !strings.Contains(out, "command line of running programs") {
			t.Error("check hides what it cannot see: " + out)
		}
		if lost {
			os.RemoveAll(filepath.Join(filepath.Dir(filepath.Dir(dir)), ".ruvrel"))
		}
		os.Chmod(env, 0o400)
		must("off")
		if read() != winReal {
			t.Fatalf(".env is not the original: %q", read())
		}
	}
}

func TestWindowsOneName(t *testing.T) {
	dir, ruvrel := winBox(t)
	if err := os.Link(filepath.Join(dir, envName), filepath.Join(dir, "copy")); err != nil {
		t.Skip(err)
	}
	if out, code := ruvrel("on"); code != 1 || !strings.Contains(out, "hard link") {
		t.Errorf("%d %s", code, out)
	}
}

func TestWindowsLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	a, _ := os.Create(path)
	b, _ := os.OpenFile(path, os.O_RDWR, 0)
	defer b.Close()
	if err := lockFile(a, false); err != nil {
		t.Fatal(err)
	}
	if lockFile(b, false) == nil {
		t.Error("two programs have the lock")
	}
	a.Close()
	if err := lockFile(b, false); err != nil {
		t.Error("the lock stays after its program ended")
	}
}

// pressKeys puts keys in this program's own console, as a keyboard would.
func pressKeys(text string) error {
	in, out, err := openTerminal()
	if err != nil {
		return err
	}
	defer in.Close()
	defer out.Close()
	restore, err := secondScreen(out) // the backup code needs this
	if err != nil {
		return err
	}
	restore()
	type record struct {
		kind, _           uint16
		down              int32
		repeat, key, scan uint16
		char              uint16
		control           uint32
	}
	var records []record
	for _, c := range syscall.StringToUTF16(text) {
		if c != 0 {
			records = append(records, record{kind: 1, down: 1, repeat: 1, char: c})
		}
	}
	var n uint32
	ok, _, e := kernel32.NewProc("WriteConsoleInputW").Call(in.Fd(), uintptr(unsafe.Pointer(&records[0])), uintptr(len(records)), uintptr(unsafe.Pointer(&n)))
	if ok == 0 || int(n) != len(records) {
		return e
	}
	return nil
}

func TestWindowsConsole(t *testing.T) {
	dir, ruvrel := winBox(t)
	if out, code := ruvrel("on"); code != 0 {
		t.Fatal(out)
	}
	home := filepath.Dir(filepath.Dir(dir))
	for _, c := range []struct {
		keys string
		code int
	}{{"\x03", 1}, {winPassword, 0}} {
		x := exec.Command(os.Args[0], "off")
		x.Dir = dir
		x.Env = append(os.Environ(), "RUVREL_SELF=1", "RUVREL_KEYS="+c.keys, "USERPROFILE="+home, "HOME="+home)
		x.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x10} // a new console
		out, _ := x.CombinedOutput()
		if x.ProcessState.ExitCode() != c.code || strings.Contains(string(out), winPassword) {
			t.Errorf("%q: %d %s", c.keys, x.ProcessState.ExitCode(), out)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, envName)); string(b) != winReal {
		t.Error("not brought back")
	}
}

// The test machines of GitHub run everything as administrator.
func TestWindowsAdministrator(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") == "" {
		t.Skip("only known on GitHub's machines")
	}
	if systemUser() != 0 || noRoot(systemUser(), false, nil, "", "") == nil {
		t.Error("ruvrel would run as administrator")
	}
}

func TestWindowsMemoryIsClosed(t *testing.T) {
	if os.Getenv("RUVREL_HOLD") != "" { // the program that is looked at
		if os.Getenv("RUVREL_HOLD") == "closed" {
			if err := closeMemory(); err != nil {
				t.Fatal(err)
			}
		}
		os.Stdout.WriteString("HOLDING\n")
		os.Stdin.Read(make([]byte, 1))
		return
	}
	// GitHub's administrator may debug every program, whatever its rights say.
	// An ordinary user has no such privilege, so it is given up first.
	if err := dropPrivileges(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"open", "closed"} {
		x := exec.Command(os.Args[0], "-test.run=^TestWindowsMemoryIsClosed$")
		x.Env = append(os.Environ(), "RUVREL_HOLD="+c)
		in, _ := x.StdinPipe()
		out, _ := x.StdoutPipe()
		if err := x.Start(); err != nil {
			t.Fatal(err)
		}
		seen := ""
		for buf := make([]byte, 100); !strings.Contains(seen, "HOLDING"); {
			n, err := out.Read(buf)
			if err != nil {
				t.Fatalf("%s: %s", c, seen)
			}
			seen += string(buf[:n])
		}
		const readMemory, changeRights = 0x10, 0x40000
		for _, want := range []uint32{readMemory, changeRights} {
			h, err := syscall.OpenProcess(want, false, uint32(x.Process.Pid))
			if err == nil {
				syscall.CloseHandle(h)
			}
			if (err == nil) != (c == "open") {
				t.Errorf("%s: right %x: %v", c, want, err)
			}
		}
		in.Close()
		x.Wait()
	}
}

func dropPrivileges() error {
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	var token syscall.Token
	if err := syscall.OpenProcessToken(self, syscall.TOKEN_ADJUST_PRIVILEGES|syscall.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	const all = 1
	if ok, _, e := advapi32.NewProc("AdjustTokenPrivileges").Call(uintptr(token), all, 0, 0, 0, 0); ok == 0 {
		return e
	}
	return nil
}

func TestWindowsTrapAndReport(t *testing.T) {
	dir, ruvrel := winBox(t)
	home := filepath.Dir(filepath.Dir(dir))
	if out, code := ruvrel("report"); code != 0 && code != 1 || strings.Contains(out, mark) {
		t.Errorf("report: %d %s", code, out)
	}
	page, err := os.ReadFile(filepath.Join(dir, "ruvrel-report.html"))
	if err != nil || strings.Contains(string(page), mark) {
		t.Errorf("the report is missing or shows a value: %v", err)
	}
	if out, code := ruvrel("on"); code != 0 {
		t.Fatal(out)
	}
	if out, code := ruvrel("trap"); code != 0 || !strings.Contains(out, "does not prove") {
		t.Errorf("empty trap: %d %s", code, out)
	}
	decoy, _ := os.ReadFile(filepath.Join(dir, envName))
	for _, place := range []string{`.claude\projects\x`, `AppData\Roaming\Cursor\User`} {
		folder := filepath.Join(home, place)
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(folder, "a.jsonl")
		if err := os.WriteFile(file, decoy, 0o600); err != nil {
			t.Fatal(err)
		}
		out, code := ruvrel("trap")
		if code != 1 || !strings.Contains(out, "API_KEY") || !strings.Contains(out, "~/"+filepath.ToSlash(place)+"/a.jsonl") {
			t.Errorf("%s: %d %s", place, code, out)
		}
		os.Remove(file)
	}
	if out, code := ruvrel("off"); code != 0 {
		t.Fatal(out)
	}
}

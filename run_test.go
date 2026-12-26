//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The tests start the real program: this test binary acts as ruvrel when
// RUVREL_SELF is set.
func TestMain(m *testing.M) {
	if os.Getenv("RUVREL_SELF") == "1" {
		os.Unsetenv("RUVREL_SELF")
		// Each password is one line of this variable.
		typed := strings.Split(os.Getenv("RUVREL_TYPED"), "\n")
		os.Unsetenv("RUVREL_TYPED")
		keyRounds = 1000
		if closeMemory() != nil && os.Getenv("GITHUB_ACTIONS") == "" { // proot
			protectMemory = func() error { return nil }
		}
		checkRoot = func() error { // the tests themselves may run as root
			if os.Getenv("RUVREL_ROOT") != "" {
				return noRoot(0, true, nil, "", "")
			}
			return nil
		}
		ask = func(string) ([]byte, error) {
			if len(typed) == 0 {
				return nil, errCancelled
			}
			next := typed[0]
			typed = typed[1:]
			return []byte(next), nil
		}
		showCode = func(code string) error {
			if os.Getenv("RUVREL_NOCODE") != "" {
				return errCancelled
			}
			return os.WriteFile(filepath.Join(os.Getenv("HOME"), "code"), []byte(code), 0o600)
		}
		if os.Getenv("RUVREL_TTY") != "" { // the real terminal code
			ask, showCode = askPassword, showCodeOnce
		}
		onAndroid = os.Getenv("RUVREL_ANDROID") != ""
		main()
	}
	os.Exit(m.Run())
}

type box struct {
	t         *testing.T
	home, dir string
	real      string
	extra     []string // more environment variables
	typed     []string // passwords to type; nil means the usual one
}

const password = "seven quiet camels"

// passwords answers a first run (twice the same) and any later one.
func (b *box) passwords() string {
	if b.typed == nil {
		return password + "\n" + password
	}
	return strings.Join(b.typed, "\n")
}

func newBox(t *testing.T) *box {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	b := &box{t: t, home: home, dir: filepath.Join(home, "work", testFolder)}
	b.real = testMarker + "\nAPI_KEY=sk-" + mark + "-one\nDB=postgres://u:" + mark + "pw@h/d\nPORT=3000\n"
	if err := os.MkdirAll(b.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	b.write(envName, b.real)
	os.Chmod(filepath.Join(b.dir, envName), 0o600)
	return b
}

func (b *box) write(name, text string) {
	if err := os.WriteFile(filepath.Join(b.dir, name), []byte(text), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

func (b *box) read(name string) string {
	s, _ := os.ReadFile(filepath.Join(b.dir, name))
	return string(s)
}

func (b *box) cmd(args ...string) *exec.Cmd {
	c := exec.Command(os.Args[0], args...)
	c.Dir = b.dir
	c.Env = append([]string{"RUVREL_SELF=1", "RUVREL_TYPED=" + b.passwords(), "HOME=" + b.home, "PATH=" + os.Getenv("PATH"), "GITHUB_ACTIONS=" + os.Getenv("GITHUB_ACTIONS")}, b.extra...)
	return c
}

func (b *box) ruvrel(args ...string) (stdout, stderr string, code int) {
	c := b.cmd(args...)
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	c.Run()
	return o.String(), e.String(), c.ProcessState.ExitCode()
}

func (b *box) sh(script string) (string, string, int) {
	return b.ruvrel("run", "--", "sh", "-c", script)
}

// whole checks that ruvrel is off, the real file is back and nothing was left.
func (b *box) whole() {
	b.t.Helper()
	if b.read(envName) != b.real {
		b.t.Errorf(".env is not the original: %q", b.read(envName))
	}
	if i, err := os.Lstat(filepath.Join(b.dir, envName)); err != nil || i.Mode() != 0o600 {
		b.t.Error(".env has other permissions")
	}
	if b.stored() != "" {
		b.t.Error("the hidden copy was left in storage")
	}
	if b.read(spareName) != "" {
		b.t.Error("the second copy was left in the project")
	}
	if left, _ := filepath.Glob(filepath.Join(b.dir, tempName+"*")); len(left) > 0 {
		b.t.Errorf("left in the project: %v", left)
	}
}

// stored is the path of the hidden copy, or "".
func (b *box) stored() string {
	f, _ := filepath.Glob(filepath.Join(b.home, ".ruvrel", "*", "hidden"))
	if len(f) != 1 {
		return ""
	}
	return f[0]
}

// must runs ruvrel and stops the test when it fails.
func (b *box) must(args ...string) string {
	b.t.Helper()
	out, e, code := b.ruvrel(args...)
	if code != 0 {
		b.t.Fatalf("ruvrel %v: %d %s%s", args, code, out, e)
	}
	if strings.Contains(out+e, mark) {
		b.t.Errorf("ruvrel %v showed a secret", args)
	}
	return out + e
}

// While ruvrel is on, no command is needed to be safe: whatever reads the folder
// finds the decoy.
func TestOnHidesFromEveryProgram(t *testing.T) {
	b := newBox(t)
	b.must("on")
	look := exec.Command("sh", "-c", "cat .env; echo ---; grep -r "+mark+" . ; find \"$HOME/.ruvrel\" -type f -exec cat {} + | grep -a "+mark+"; echo end")
	look.Dir, look.Env = b.dir, []string{"HOME=" + b.home, "PATH=" + os.Getenv("PATH")}
	out, _ := look.CombinedOutput()
	if !strings.Contains(string(out), "API_KEY=sk-fake-") || !strings.Contains(string(out), "PORT=3000") ||
		!strings.Contains(string(out), "end") || strings.Contains(string(out), mark) {
		t.Errorf("%s", out)
	}
	contains(t, b.must("on"), "on already")
	b.must("off")
	b.whole()
	if _, e, code := b.ruvrel("off"); code != 1 || !strings.Contains(e, "not on") {
		t.Error("a second off should only say that ruvrel is not on: " + e)
	}
}

func TestRunGivesTheRealValues(t *testing.T) {
	b := newBox(t)
	b.real += "PEM=\"line one\\nline \\\"two\\\"\"\nRAW='a\\nb'\nTWICE=first-value\nTWICE=second-value # note\nEMPTY=\n"
	b.write(envName, b.real)
	b.must("on")
	b.extra = []string{"API_KEY=old-shell-value", "PORT=4000", "OTHER=stays"}
	out, e, code := b.sh(`printf "%s\n" "$API_KEY|$DB|$PORT|$OTHER|$PEM|$RAW|$TWICE|"; printenv | grep -c ^API_KEY=; cat .env; exit 42`)
	want := keyValue + "|postgres://u:" + mark + "pw@h/d|4000|stays|line one\nline \"two\"|a\\nb|second-value|\n1\n"
	if code != 42 || !strings.HasPrefix(out, want) {
		t.Errorf("%d\n%s\n%s", code, out, e)
	}
	if !strings.Contains(out, "API_KEY=sk-fake-") || strings.Contains(e, mark) {
		t.Error("the file must stay the decoy, and ruvrel must show nothing")
	}
	// Nothing real may be on the disk while the project runs.
	out, _, _ = b.sh(`grep -rl "$API_KEY" . "$HOME" 2>/dev/null; echo end`)
	if out != "end\n" {
		t.Errorf("a real value is on the disk: %s", out)
	}
	b.must("off")
	b.whole()
}

func TestRunBecomesTheCommand(t *testing.T) {
	b := newBox(t)
	b.must("on")
	c := b.cmd("run", "--", "sh", "-c", "read x; echo got $x $$; kill -9 $$")
	c.Stdin = strings.NewReader("hello\n")
	out, _ := c.Output()
	if string(out) != "got hello "+strconv.Itoa(c.Process.Pid)+"\n" || c.ProcessState.String() != "signal: killed" {
		t.Errorf("%q %s", out, c.ProcessState)
	}
	b.extra = []string{"TERMUX_VERSION=0.118", "PREFIX=/usr"}
	b.write("show", "#!/bin/sh\nfor a in \"$@\"; do echo \"[$a]\"; done; exit 9\n")
	os.Chmod(b.dir+"/show", 0o755)
	if out, e, code := b.ruvrel("run", "--", "./show", "two words", "$HOME", "-c", ""); code != 9 || out != "[two words]\n[$HOME]\n[-c]\n[]\n" {
		t.Errorf("%d %q %s", code, out, e)
	}
	// Two programs of one project may run at once.
	first := b.cmd("run", "--", "sh", "-c", "touch ready; exec sleep 3")
	first.Start()
	for i := 0; i < 300; i++ {
		if _, err := os.Stat(b.dir + "/ready"); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if out, e, _ := b.sh("echo second"); out != "second\n" {
		t.Error("the second program was refused: " + e)
	}
	first.Process.Signal(syscall.SIGTERM)
	first.Wait()
}

// The old meaning of run was to start Claude. Now that would give it the keys.
func TestRunRefusesAITools(t *testing.T) {
	b := newBox(t)
	b.must("on")
	bin := filepath.Join(b.home, "bin")
	os.MkdirAll(bin, 0o755)
	for _, name := range []string{"claude", "npx", "node"} {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho STARTED\n"), 0o755)
	}
	b.extra = []string{"PATH=" + bin + ":" + os.Getenv("PATH")}
	for _, c := range [][]string{{"claude"}, {bin + "/claude", "--model", "x"}, {"npx", "@anthropic-ai/claude-code@latest"}, {"npx", "-y", "@openai/codex"}, {"env", "A=1", "claude"}} {
		out, e, code := b.ruvrel(append([]string{"run", "--"}, c...)...)
		if code != 1 || out != "" || !strings.Contains(e, "without ruvrel") {
			t.Errorf("%v: %d %q %q", c, code, out, e)
		}
	}
	if out, e, _ := b.ruvrel("run", "--", "node", "server.js"); out != "STARTED\n" {
		t.Error("an ordinary program was refused: " + e)
	}
}

func TestRunFailsClosed(t *testing.T) {
	b := newBox(t)
	refused := func(why, want string) {
		t.Helper()
		if out, e, code := b.sh("echo STARTED"); code != 1 || out != "" || !strings.Contains(e, want) {
			t.Errorf("%s: %d %q %q", why, code, out, e)
		}
	}
	refused("off", "Type: ruvrel on")
	b.must("on")
	b.typed = []string{"wrong password 1", "wrong password 2", "wrong password 3", password}
	refused("wrong password", "three times")
	b.typed = []string{}
	refused("no password", "cancelled")
	b.typed = nil
	if _, _, code := b.ruvrel("run", "--", "no-such-command-here"); code != 1 {
		t.Error("a missing command was accepted")
	}
	b.write("bad", "\x7fELF not a program")
	os.Chmod(b.dir+"/bad", 0o755)
	if _, e, code := b.ruvrel("run", "--", "./bad"); code != 1 || !strings.Contains(e, "could not start") {
		t.Error("a broken program was accepted: " + e)
	}
	b.write(envName, b.real)
	refused("the real file is open", "Type: ruvrel on")
	good, _ := os.ReadFile(b.stored())
	os.WriteFile(b.stored(), []byte("damaged"), 0o600)
	refused("damaged copy", "damaged")
	os.WriteFile(b.stored(), good, 0o600)
	b.must("off")
	b.whole()
}

// Each case must refuse and leave the folder alone.
func TestOnFailsClosed(t *testing.T) {
	cases := map[string]func(b *box){
		"no .env":           func(b *box) { os.Remove(filepath.Join(b.dir, envName)) },
		"unclear .env":      func(b *box) { b.write(envName, testMarker+"\n"+mark) },
		"nothing to hide":   func(b *box) { b.write(envName, testMarker+"\nPORT=3000\n") },
		"storage is a file": func(b *box) { os.WriteFile(b.home+"/.ruvrel", nil, 0o600) },
		"code not written":  func(b *box) { b.extra = []string{"RUVREL_NOCODE=1"} },
		"no password":       func(b *box) { b.typed = []string{} },
		"link": func(b *box) {
			os.Rename(b.dir+"/.env", b.home+"/elsewhere")
			os.Symlink(b.home+"/elsewhere", b.dir+"/.env")
		},
		"hard link": func(b *box) { os.Link(b.dir+"/.env", b.dir+"/copy") },
	}
	for name, spoil := range cases {
		b := newBox(t)
		spoil(b)
		before := b.read(envName)
		_, e, code := b.ruvrel("on")
		if code == 0 || !strings.Contains(e, "NOT protected") {
			t.Errorf("%s: %d %s", name, code, e)
		}
		if b.read(envName) != before || strings.Contains(e, mark) || b.stored() != "" {
			t.Errorf("%s: changed or shown: %s", name, e)
		}
		if _, err := os.Stat(b.home + "/.ruvrel/key"); err == nil {
			t.Errorf("%s: a key was stored", name)
		}
	}
}

func TestDecoyIsTouchedWhileOn(t *testing.T) {
	b := newBox(t)
	b.must("on")
	b.write(envName, b.read(envName)+"NEW=1\n")
	if _, e, code := b.ruvrel("on"); code != 1 || !strings.Contains(e, "NOT hidden") {
		t.Error("new values were passed over in silence: " + e)
	}
	if out, _, code := b.ruvrel("check"); code != 1 || !strings.Contains(out, "edited while ruvrel was on") {
		t.Error(out)
	}
	contains(t, b.must("off"), changedEnv)
	b.whole()
	if !strings.Contains(b.read(changedEnv), "NEW=1") {
		t.Error("the edited decoy was lost")
	}

	b.must("on")
	os.Remove(b.dir + "/.env")
	contains(t, b.must("on"), "in place again")
	if !strings.Contains(b.read(envName), "sk-fake-") {
		t.Error("no decoy")
	}
	outside := b.home + "/outside"
	os.WriteFile(outside, []byte("outside\n"), 0o600)
	os.Remove(b.dir + "/.env")
	os.Symlink(outside, b.dir+"/.env")
	b.must("off")
	b.whole()
	if s, _ := os.ReadFile(outside); string(s) != "outside\n" {
		t.Error("a file outside the project was changed")
	}

	b.must("on")
	os.Remove(b.dir + "/.env")
	os.MkdirAll(b.dir+"/.env/x", 0o755)
	if _, e, code := b.ruvrel("off"); code != 1 || !strings.Contains(e, "still safe") || b.stored() == "" {
		t.Error("a folder named .env was not reported: " + e)
	}
	os.RemoveAll(b.dir + "/.env")
	b.must("off")
	b.whole()
}

// ruvrel can be cut off between any two steps, like a phone that turns off.
func TestCutOff(t *testing.T) {
	b := newBox(t)
	b.must("on")
	b.write(envName, b.real) // on: the copy is stored, the decoy not yet in place
	b.write(tempName+"123", b.real)
	if out, _, code := b.ruvrel("check"); code != 1 || !strings.Contains(out, "real file is open") {
		t.Error(out)
	}
	contains(t, b.must("on"), "in place again")
	if strings.Contains(b.read(envName), mark) || b.read(tempName+"123") != "" {
		t.Error("a real value is still open")
	}
	b.write(envName, b.real) // off: the real file is back, the copy not yet deleted
	b.must("off")
	b.whole()
}

func TestRenamedProjectIsNotLost(t *testing.T) {
	for _, spare := range []bool{true, false} {
		b := newBox(t)
		b.must("on")
		old := b.dir
		b.dir = filepath.Join(b.home, "elsewhere", testFolder)
		os.MkdirAll(filepath.Dir(b.dir), 0o755)
		os.Rename(old, b.dir)
		if spare {
			if out, e, _ := b.sh("echo $API_KEY"); out != keyValue+"\n" {
				t.Errorf("run after a move: %s", e)
			}
			b.must("off")
			b.whole() // nothing is left under the old name either
			continue
		}
		os.Remove(filepath.Join(b.dir, spareName))
		for _, c := range []string{"off", "on"} {
			if _, e, code := b.ruvrel(c); code != 1 || !strings.Contains(e, old) {
				t.Errorf("%s does not say where the real file is: %s", c, e)
			}
		}
		os.Rename(b.dir, old)
		b.dir = old
		b.must("off")
		b.whole()
	}
}

func TestDamagedCopyIsNotUsed(t *testing.T) {
	b := newBox(t)
	b.must("on")
	os.Remove(filepath.Join(b.dir, spareName))
	decoy, path := b.read(envName), b.stored()
	os.WriteFile(path, []byte("damaged"), 0o600)
	for _, c := range []string{"on", "off"} {
		if _, _, code := b.ruvrel(c); code != 1 || b.read(envName) != decoy {
			t.Errorf("%s used a damaged copy", c)
		}
	}
	if s, _ := os.ReadFile(path); string(s) != "damaged" {
		t.Error("the damaged copy was changed")
	}
}

func TestOnMakesEnvPrivate(t *testing.T) {
	for _, c := range []struct{ before, after os.FileMode }{
		{0o644, 0o600}, {0o666, 0o600}, {0o600, 0o600}, {0o440, 0o400}, {0o400, 0o400},
	} {
		b := newBox(t)
		path := filepath.Join(b.dir, envName)
		os.Chmod(path, c.before)
		if out, _, _ := b.ruvrel("check"); strings.Contains(out, "other users") != (c.before != c.after) {
			t.Errorf("%o: check says %q", c.before, out)
		}
		if told := strings.Contains(b.must("on"), "Now only you can"); told != (c.before != c.after) {
			t.Errorf("%o: told = %v", c.before, told)
		}
		for _, step := range []string{"on", "off"} {
			if i, _ := os.Stat(path); i.Mode() != c.after {
				t.Errorf("%o became %o after %s", c.before, i.Mode(), step)
			}
			if step == "on" {
				b.must("off")
			}
		}
		if b.read(envName) != b.real {
			t.Errorf("%o: .env is not the original", c.before)
		}
	}
}

func TestBackupCodeAndNewPassword(t *testing.T) {
	b := newBox(t)
	b.must("on")
	saved, _ := os.ReadFile(b.home + "/code")
	code := string(saved)
	if len(code) != 29 {
		t.Fatalf("a code of %d signs", len(code))
	}
	stored, _ := exec.Command("grep", "-ra", code[:11], b.home+"/.ruvrel").Output()
	if len(stored) > 0 {
		t.Error("the backup code is stored")
	}
	const next = "nine loud green boats"
	b.typed = []string{strings.ToLower(strings.ReplaceAll(code, "-", " ")), next, next}
	contains(t, b.must("password"), "changed")
	b.typed = []string{password, password, password}
	if _, _, code := b.ruvrel("off"); code != 1 {
		t.Error("the old password still works")
	}
	b.typed = []string{next}
	b.must("on") // opens what was hidden before the change
	b.typed = []string{code}
	b.must("off") // the backup code still works
	b.whole()

	b.typed = []string{next, "short", "short", "short"}
	if _, e, code := b.ruvrel("password"); code != 1 || !strings.Contains(e, "was not changed") {
		t.Error(e)
	}
	b.typed = []string{next}
	b.must("on")
	b.must("off")
	b.whole()
}

// An ordinary project: any folder name, no test line.
func TestOrdinaryProject(t *testing.T) {
	b := newBox(t)
	dir := filepath.Join(filepath.Dir(b.dir), "my shop")
	os.Rename(b.dir, dir)
	b.dir = dir
	b.real = "API_KEY=" + keyValue + "\nPORT=3000\n"
	b.write(envName, b.real)
	b.must("on")
	if out, e, _ := b.sh("echo $API_KEY"); out != keyValue+"\n" || strings.Contains(b.read(envName), mark) {
		t.Error(e)
	}
	b.must("off")
	b.whole()
}

// Without closed memory there is no protection, so nothing starts.
func TestMemoryIsClosedOrNothingStarts(t *testing.T) {
	err := closeMemory()
	if err != nil && os.Getenv("GITHUB_ACTIONS") != "" {
		t.Fatal(err)
	}
	defer func() { protectMemory = closeMemory }()
	protectMemory = func() error { return errors.New("open memory") }
	b := newBox(t)
	t.Setenv("HOME", b.home)
	t.Chdir(b.dir)
	old := checkRoot
	defer func() { checkRoot = old }()
	checkRoot = func() error { return nil }
	for _, args := range [][]string{{"on"}, {"run", "--", "sh"}, {"off"}, {"password"}, {"check"}} {
		var out, e bytes.Buffer
		if code := dispatch(args, &out, &e); code != 1 || !strings.Contains(e.String(), "open memory") {
			t.Errorf("ruvrel %v went on: %d %s", args, code, e.String())
		}
	}
	b.whole()
}

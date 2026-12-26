//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoRoot(t *testing.T) {
	dir := t.TempDir()
	put := func(name, text string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const helper = "#!/x/sh\necho No su program found on this device\n"
	put("usr/bin/su", helper, 0o755)
	real := put("sys/su", "\x7fELF", 0o755)
	off := put("off/su", "\x7fELF", 0o644)
	prefix := filepath.Join(dir, "usr")
	path := filepath.Join(prefix, "bin")

	for _, c := range []struct {
		name    string
		uid     int
		android bool
		places  []string
		path    string
		ok      bool
	}{
		{"phone without root", 10123, true, []string{off, dir + "/none/su"}, path, true},
		{"known place", 10123, true, []string{real}, path, false},
		{"in PATH", 10123, true, nil, path + ":" + filepath.Dir(real), false},
		{"as root on a phone", 0, true, nil, path, false},
		{"as root on a computer", 0, false, nil, path, false},
		{"a computer always has su", 1000, false, []string{real}, path, true},
	} {
		if err := noRoot(c.uid, c.android, c.places, c.path, prefix); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// A helper that was replaced by something else counts as su.
	put("usr/bin/su", "#!/x/sh\nexec /hidden/su\n", 0o755)
	if noRoot(10123, true, nil, path, prefix) == nil {
		t.Error("a replaced helper was accepted")
	}
}

func TestNothingStartsWithRoot(t *testing.T) {
	b := newBox(t)
	b.extra = []string{"RUVREL_ROOT=1"}
	if _, e, code := b.ruvrel("on"); code != exitNotOK || !strings.Contains(e, "root") {
		t.Errorf("code %d, %q", code, e)
	}
	b.whole()
	b.extra = nil
	b.must("on")
	b.extra = []string{"RUVREL_ROOT=1"}
	if out, e, code := b.sh("echo started"); code != exitNotOK || out != "" || !strings.Contains(e, "root") {
		t.Errorf("code %d, %q, %q", code, out, e)
	}
	b.must("off") // the user's own file must always come back
	b.whole()
}

// Claude runs in a Linux inside Termux, with a home folder of its own.
func TestOnLooksInContainerHomes(t *testing.T) {
	for _, home := range []string{"root", "home/kin"} {
		b := newBox(t)
		prefix := filepath.Join(b.home, "usr")
		dir := filepath.Join(prefix, "var/lib/proot-distro/containers/ubuntu/rootfs", home)
		os.MkdirAll(dir, 0o755)
		b.extra = []string{"PREFIX=" + prefix}
		b.must("on")
		b.must("off")
		os.WriteFile(filepath.Join(dir, ".bashrc"), []byte("\nexport K=sk-"+mark+"-one\n"), 0o600)
		_, e, code := b.ruvrel("on")
		if code != exitNotOK {
			t.Errorf("%s: a secret in the container was not noticed: %s", home, e)
		}
		out, _, _ := b.ruvrel("check")
		if !strings.Contains(out, "ubuntu:/"+home+"/.bashrc:2") || strings.Contains(out, mark) {
			t.Errorf("%s: check says %q", home, out)
		}
	}
}

//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func (b *box) list() string {
	f, _ := filepath.Glob(filepath.Join(b.home, ".ruvrel", "*", "receipts"))
	if len(f) != 1 {
		b.t.Fatalf("lists: %v", f)
	}
	return f[0]
}

func contains(t *testing.T, text string, words ...string) {
	t.Helper()
	for _, w := range words {
		if !strings.Contains(text, w) {
			t.Errorf("missing %q in\n%s", w, text)
		}
	}
}

func TestReceipts(t *testing.T) {
	b := newBox(t)
	if _, e, code := b.ruvrel("receipt"); code != 1 || !strings.Contains(e, "no receipt") {
		t.Error("a receipt before anything was done")
	}
	b.file("node_modules/x", "")
	b.file("a.js", `password = "aB3dE5fG7hJ9kL1"`)
	b.must("on")
	out := b.must("receipt")
	contains(t, out, "Ruvrel receipt 1\n", "ruvrel on: 2 values", "encrypted with your password", "1 place in other files",
		"Not checked  1 item", "Signed by", "Decoy        "+hash([]byte(b.read(envName))), "not prove")
	b.sh(": " + mark + "-typed-in-the-command")
	all := out + b.must("receipt")
	contains(t, all, "Ruvrel receipt 2\n", "ruvrel run: sh got the real values")
	b.write(envName, "A=1\n")
	b.must("off")
	all += b.must("receipt")
	contains(t, all, "Ruvrel receipt 3\n", "ruvrel off", "decoy was edited")

	// Neither the screen nor the stored file may hold a secret, the command
	// line, the folder, or a hash that lets someone test a guess.
	stored, _ := os.ReadFile(b.list())
	for _, bad := range []string{mark, b.dir, testFolder, hash([]byte(b.real)), hash([]byte(keyValue)), hash([]byte(mark + "pw"))} {
		if strings.Contains(all+string(stored), bad) {
			t.Errorf("the receipts hold %q", bad)
		}
	}
	if i, _ := os.Stat(b.list()); i.Mode() != 0o600 {
		t.Error("other users can read the receipts")
	}
	b.whole()
}

func TestNoReceiptWhenRefused(t *testing.T) {
	b := newBox(t)
	b.file("a.js", keyValue)
	b.ruvrel("on")
	if _, _, code := b.ruvrel("receipt"); code != 1 {
		t.Error("a refused ruvrel on has a receipt")
	}
}

func TestReceiptNoticesChanges(t *testing.T) {
	edits := map[string]func(string) string{
		"a number":       func(s string) string { return strings.Replace(s, `"hidden_values":2`, `"hidden_values":9`, 1) },
		"a removed line": func(s string) string { l := strings.SplitAfter(s, "\n"); return l[0] + l[2] },
		"changed order":  func(s string) string { l := strings.SplitAfter(s, "\n"); return l[1] + l[0] + l[2] },
		"half a line":    func(s string) string { return s[:len(s)-20] },
		"emptied":        func(s string) string { return "" },
	}
	for name, edit := range edits {
		b := newBox(t)
		b.must("on")
		for i := 0; i < 2; i++ {
			b.sh("true")
		}
		if out, _, code := b.ruvrel("receipt"); code != 0 || !strings.Contains(out, "receipt 3\n") {
			t.Fatal(out)
		}
		old, _ := os.ReadFile(b.list())
		os.WriteFile(b.list(), []byte(edit(string(old))), 0o600)
		if _, e, code := b.ruvrel("receipt"); code != 1 || !strings.Contains(e, "changed or damaged") {
			t.Errorf("%s was not noticed: %s", name, e)
		}
		// The next run works, and the damaged list is kept.
		b.sh("true")
		if out, _, code := b.ruvrel("receipt"); code != 0 || !strings.Contains(out, "receipt 1\n") {
			t.Errorf("%s: no new receipt: %s", name, out)
		}
		if _, err := os.Stat(filepath.Dir(b.list()) + "/receipts-damaged"); err != nil {
			t.Errorf("%s: the damaged list is gone", name)
		}
	}
}

func TestReceiptFailureKeepsEnv(t *testing.T) {
	b := newBox(t)
	b.must("on")
	l := b.list()
	os.Remove(l)
	os.Mkdir(l, 0o700) // a folder where the file should be
	_, e, code := b.sh("exit 7")
	if code != 7 || !strings.Contains(e, "could not be written") {
		t.Errorf("%d %s", code, e)
	}
	b.must("off")
	b.whole()
}

func TestOldReceiptsAreDropped(t *testing.T) {
	old := keepReceipts
	keepReceipts = 20
	defer func() { keepReceipts = old }()
	p := &project{state: filepath.Join(t.TempDir(), "x")}
	key, k, _, err := newKeyFile([]byte(password), 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < keepReceipts+2; i++ {
		if err := p.addReceipt(receipt{}, k); err != nil {
			t.Fatal(err)
		}
	}
	_, list, err := p.readReceipts(key.Public)
	if err != nil || len(list) != keepReceipts || list[0].Number != 3 {
		t.Fatal(err, len(list))
	}
}

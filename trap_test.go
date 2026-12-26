//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func (b *box) record(path, text string) {
	full := filepath.Join(b.home, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

func TestTrap(t *testing.T) {
	b := newBox(t)
	if _, e, code := b.ruvrel("trap"); code != exitNotOK || !strings.Contains(e, "not on") {
		t.Error("trap worked while ruvrel is off")
	}
	b.must("on")
	decoy := b.read(envName)
	b.record(".claude/projects/x/clean.jsonl", "nothing here, only fake-XXXXXXXXXXX")
	contains(t, b.must("trap"), "Claude Code", "no value of the decoy", "does not prove")

	// The value lies across two pieces of a large record, in JSON.
	line := `{"result":"` + strings.ReplaceAll(strings.TrimSpace(decoy), "\n", `\n`) + `"}`
	b.record(".claude/projects/x/caught.jsonl", strings.Repeat("a", 1<<18-len(line)/2)+line+strings.Repeat("b", 1<<19))
	b.file("src/copy.js", decoy)
	out, _, code := b.ruvrel("trap")
	contains(t, out, "Claude Code: API_KEY, DB", "~/.claude/projects/x/caught.jsonl", "this project: API_KEY, DB", "src/copy.js", "2 files")
	if code != exitNotOK || strings.Contains(out, "clean.jsonl") || strings.Contains(out, mark) {
		t.Errorf("code %d\n%s", code, out)
	}
	for _, m := range func() []needle { l, _ := marksOf([]byte(decoy)); return l }() {
		if strings.Contains(out, m.value) {
			t.Error("the value of the decoy was printed")
		}
	}
	b.must("off")
	b.whole()
}

func TestEveryDecoyIsDifferent(t *testing.T) {
	in := []byte("A=x\nKEY=sk-" + mark + "-1234567\nGH=github_pat_" + mark + "12\nDB=postgres://u:" + mark + "@h/d\n")
	seen := map[string]bool{}
	for range 50 {
		m, err := makeMirage(in)
		if err != nil {
			t.Fatal(err)
		}
		marks, old := marksOf(m.Decoy)
		if len(marks) != 4 || old {
			t.Fatalf("%d marks in\n%s", len(marks), m.Decoy)
		}
		for _, x := range marks {
			if seen[x.value] || len(x.value) < minTail {
				t.Fatalf("a weak mark %q", x.value)
			}
			seen[x.value] = true
		}
		again, err := makeMirage(m.Decoy)
		if err != nil || !again.onlyDecoys() {
			t.Fatal("a decoy is not recognized")
		}
		for _, x := range again.secrets {
			if sensitive(x.name, x.value) {
				t.Errorf("a decoy counts as a secret: %s", x.name)
			}
		}
	}
	old, _ := makeMirage([]byte("A=fake-XXXXXXXXXXX\nDB=postgres://fake:fake@fake.invalid/XXXXX\nK=sk-decoy-0000000\n"))
	if !old.onlyDecoys() {
		t.Error("the decoy of an older ruvrel is not recognized")
	}
	if marks, isOld := marksOf([]byte("A=fake-XXXXXXXXXXX\n")); len(marks) != 0 || !isOld {
		t.Error("an old decoy counts as traceable")
	}
}

//go:build linux || darwin

package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gitDo starts the real git in a folder.
func (b *box) gitDo(dir string, args ...string) string {
	b.t.Helper()
	c := exec.Command("git", append([]string{"-c", "user.name=x", "-c", "user.email=x@x.invalid", "-c", "init.defaultBranch=main"}, args...)...)
	c.Dir = dir
	c.Env = append(os.Environ(), "HOME="+b.home, "GIT_CONFIG_NOSYSTEM=1")
	out, err := c.CombinedOutput()
	if err != nil {
		b.t.Fatalf("git %v: %v %s", args, err, out)
	}
	return string(out)
}

func needGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not here")
	}
}

const inGit = "the value of API_KEY from .env, kept by Git"

func TestGitKeepsOldEnv(t *testing.T) {
	needGit(t)
	for _, c := range []struct {
		name string
		do   func(b *box)
	}{
		{"committed, then removed", func(b *box) {
			b.gitDo(b.dir, "rm", "-q", "--cached", ".env")
			b.gitDo(b.dir, "commit", "-qm", "b")
		}},
		{"only added", func(b *box) { b.gitDo(b.dir, "update-ref", "-d", "HEAD") }},
		{"in a pack", func(b *box) { b.gitDo(b.dir, "gc", "-q") }},
		{"in a worktree", func(b *box) {
			b.gitDo(b.dir, "gc", "-q")
			side := filepath.Join(b.home, "side")
			b.gitDo(b.dir, "worktree", "add", "-q", side)
			b.dir = side
			b.write(envName, b.real)
			b.write(".gitignore", ".env*\n")
		}},
		{"in a folder of the project", func(b *box) {
			b.dir = filepath.Join(b.dir, "part")
			os.Mkdir(b.dir, 0o755)
			b.write(envName, b.real)
		}},
	} {
		b := newBox(t)
		b.gitDo(b.dir, "init", "-q")
		b.gitDo(b.dir, "add", "-f", ".env")
		b.gitDo(b.dir, "commit", "-qm", "a")
		b.write(".gitignore", ".env*\n")
		c.do(b)
		_, e, code := b.ruvrel("on")
		if code != exitNotOK || !strings.Contains(e, "NOT protected") || b.read(envName) != b.real {
			t.Errorf("%s: on gave %d %s", c.name, code, e)
		}
		out, _, code := b.ruvrel("check")
		if code != exitNotOK || !strings.Contains(out, inGit) || strings.Contains(out, mark) {
			t.Errorf("%s: check gave %d %s", c.name, code, out)
		}
		// A new key is the way out.
		b.real = strings.ReplaceAll(b.real, mark, "Br4ndNewInvented")
		b.write(envName, b.real)
		if out := b.must("on"); strings.Contains(out, "warning") {
			t.Errorf("%s: %s", c.name, out)
		}
		b.must("off")
	}
}

// Every object that git shows must be read the same way by ruvrel.
func TestGitPacksAreReadLikeGitDoes(t *testing.T) {
	needGit(t)
	for _, near := range []string{"true", "false"} { // both kinds of difference
		b := newBox(t)
		b.gitDo(b.dir, "init", "-q")
		r := rand.New(rand.NewSource(1))
		var lines []string
		for i := range 3000 {
			lines = append(lines, fmt.Sprintf("line %d %x", i, r.Int63()))
		}
		for i := range 25 {
			lines[r.Intn(len(lines))] = fmt.Sprintf("changed in round %d", i)
			b.write("big.txt", strings.Join(lines, "\n"))
			b.gitDo(b.dir, "add", "big.txt")
			b.gitDo(b.dir, "commit", "-qm", fmt.Sprint(i))
		}
		b.gitDo(b.dir, "-c", "repack.useDeltaBaseOffset="+near, "repack", "-adfq")
		packs, _ := filepath.Glob(filepath.Join(b.dir, ".git/objects/pack/*.pack"))
		if len(packs) != 1 {
			t.Fatal(packs)
		}
		f, _ := os.Open(packs[0])
		defer f.Close()
		info, _ := f.Stat()
		index, _ := os.ReadFile(strings.TrimSuffix(packs[0], ".pack") + ".idx")
		g := &gitStore{found: map[string]bool{}, left: gitBudget}
		p := newPack(g, f, info.Size(), index, 20)
		if p == nil {
			t.Fatal("the pack was refused")
		}
		differences := 0
		for i := range p.count {
			name := fmt.Sprintf("%x", p.index[8+1024+20*i:][:20])
			at, _ := p.offset(i)
			if part, _, err := p.raw(at); err == nil && part.kind >= gitNear {
				differences++
			}
			o, err := p.read(at)
			kind := strings.TrimSpace(b.gitDo(b.dir, "cat-file", "-t", name))
			if err != nil || o.kind != gitKinds[kind] || string(o.data) != b.gitDo(b.dir, "cat-file", kind, name) {
				t.Fatalf("%s %s is read differently: %v", kind, name, err)
			}
		}
		if differences < 20 {
			t.Errorf("only %d differences: this test shows little", differences)
		}
	}
}

func TestGitThatCannotBeRead(t *testing.T) {
	needGit(t)
	b := newBox(t)
	b.gitDo(b.dir, "init", "-q")
	b.write("a.txt", strings.Repeat("some text\n", 500))
	b.write(".gitignore", ".env*\n")
	b.gitDo(b.dir, "add", "a.txt")
	b.gitDo(b.dir, "commit", "-qm", "a")
	b.gitDo(b.dir, "gc", "-q")
	git := filepath.Join(b.dir, ".git")
	look := []needle{{"API_KEY", "not-there-1"}}
	if g := searchGit(git, look); g.missed {
		t.Error("a good store counts as not read")
	}
	defer func(n int64) { gitBudget = n }(gitBudget)
	gitBudget = 10
	if g := searchGit(git, look); !g.missed {
		t.Error("ruvrel gave up and does not say so")
	}
	gitBudget = 1 << 24
	// Damage must never crash ruvrel.
	r := rand.New(rand.NewSource(2))
	for _, end := range []string{"*.pack", "*.idx"} {
		files, _ := filepath.Glob(filepath.Join(git, "objects/pack", end))
		good, _ := os.ReadFile(files[0])
		os.Chmod(files[0], 0o600)
		for range 400 {
			bad := append([]byte(nil), good...)
			for range 1 + r.Intn(4) {
				bad[r.Intn(len(bad))] = byte(r.Int())
			}
			os.WriteFile(files[0], bad[:len(bad)-r.Intn(2)*r.Intn(len(bad))], 0o600)
			searchGit(git, look)
		}
		os.WriteFile(files[0], good[:len(good)/2], 0o600)
		if g := searchGit(git, look); !g.missed {
			t.Errorf("half of %s counts as read", end)
		}
		_, e, code := b.ruvrel("on")
		if code != exitOK || !strings.Contains(e, "not everything that Git keeps") {
			t.Errorf("%d %s", code, e)
		}
		b.must("off")
		os.WriteFile(files[0], good, 0o600)
	}
}

func TestRealValuesInAIRecords(t *testing.T) {
	twice := func(s string) string {
		a, _ := json.Marshal(s)
		c, _ := json.Marshal(map[string]string{"text": string(a)})
		return string(c)
	}
	for _, text := range []string{
		"x sk-" + mark + "-one y",
		twice("1\tsk-" + mark + "-one\nPORT=3000"),
		strings.Repeat("a", 1<<18-20) + " sk-" + mark + "-one " + strings.Repeat("b", 1<<19),
	} {
		b := newBox(t)
		b.record(".claude/projects/x/old.jsonl", text)
		_, e, code := b.ruvrel("on")
		if code != exitNotOK || !strings.Contains(e, "NOT protected") {
			t.Errorf("on gave %d %s", code, e)
		}
		out, _, code := b.ruvrel("check")
		if code != exitNotOK || !strings.Contains(out, "~/.claude/projects/x/old.jsonl  the value of API_KEY from .env, kept by Claude Code") || strings.Contains(out, mark) {
			t.Errorf("check gave %d %s", code, out)
		}
	}
	// Part of a longer word is another value.
	b := newBox(t)
	b.record(".claude/projects/x/old.jsonl", "sk-"+mark+"-oneandmore")
	b.must("on")
	// Quotes inside the value.
	b = newBox(t)
	b.real = "API_KEY='in\"vented\\" + mark + "'\n"
	b.write(envName, b.real)
	b.record(".codex/sessions/a.jsonl", twice(b.real))
	if out, _, code := b.ruvrel("check"); code != exitNotOK || !strings.Contains(out, "kept by Codex") {
		t.Errorf("%d %s", code, out)
	}
}

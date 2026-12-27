//go:build linux || darwin

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Whatever happens to one copy, the other one brings .env back.
func TestSecondCopy(t *testing.T) {
	cases := map[string]func(b *box){
		"ruvrel folder deleted": func(b *box) { os.RemoveAll(b.home + "/.ruvrel") },
		"key deleted":           func(b *box) { os.Remove(b.home + "/.ruvrel/key") },
		"key damaged":           func(b *box) { os.WriteFile(b.home+"/.ruvrel/key", []byte("junk"), 0o600) },
		"hidden deleted":        func(b *box) { os.Remove(b.stored()) },
		"hidden damaged":        func(b *box) { os.WriteFile(b.stored(), []byte("junk"), 0o600) },
		"spare deleted":         func(b *box) { os.Remove(b.dir + "/" + spareName) },
		"spare damaged":         func(b *box) { b.write(spareName, "junk") },
	}
	for name, spoil := range cases {
		for _, first := range []string{"off", "on", "run"} {
			b := newBox(t)
			b.must("on")
			code := b.read("../../code")
			spoil(b)
			switch first {
			case "on":
				if name == "ruvrel folder deleted" { // the key could be anybody's
					if _, e, code := b.ruvrel("on"); code != 1 || !strings.Contains(e, "ruvrel off, then: ruvrel on") {
						t.Errorf("%s: %d %s", name, code, e)
					}
					break
				}
				b.must("on")
			case "run":
				if out, e, _ := b.sh("echo $API_KEY"); out != keyValue+"\n" {
					t.Errorf("%s: run: %s", name, e)
				}
			}
			if first != "off" { // both copies must be good again
				if name != "ruvrel folder deleted" && b.stored() == "" || b.read(spareName) == "" {
					t.Errorf("%s: %s did not repair the copies", name, first)
				}
				os.RemoveAll(b.home + "/.ruvrel")
			}
			b.typed = []string{code}
			b.must("off")
			if name == "spare damaged" && first == "off" {
				os.Remove(b.dir + "/" + spareName) // unknown content is left alone
			}
			b.whole()
		}
	}
}

func TestSecondCopyShowsNothing(t *testing.T) {
	b := newBox(t)
	b.must("on")
	text := b.read(spareName)
	for _, bad := range []string{mark, "API_KEY", "SU5WRU5URUQ", b.dir, b.home, password, hash([]byte(b.real))} {
		if text == "" || strings.Contains(text, bad) {
			t.Errorf("the second copy shows %q", bad)
		}
	}
	if i, _ := os.Stat(b.dir + "/" + spareName); i.Mode() != 0o600 {
		t.Error("other users can read it")
	}
	if out, _, code := b.ruvrel("check"); code != 0 || strings.Contains(out, spareName) {
		t.Error(out)
	}
	// Any other content under this name is searched like every file.
	b.must("off")
	b.write(spareName, "K="+keyValue)
	if out, _, code := b.ruvrel("check"); code != 1 || !strings.Contains(out, "value of API_KEY") {
		t.Error(out)
	}
	if _, _, code := b.ruvrel("on"); code != 1 || b.read(spareName) != "K="+keyValue {
		t.Error("an unknown file was written over")
	}
}

func TestSecondCopyGetsTheNewPassword(t *testing.T) {
	b := newBox(t)
	b.must("on")
	const next = "nine loud green boats"
	b.typed = []string{password, next, next}
	b.must("password")
	os.RemoveAll(b.home + "/.ruvrel")
	b.typed = []string{password, password, password}
	if _, _, code := b.ruvrel("off"); code != 1 {
		t.Error("the old password still opens the second copy")
	}
	b.typed = []string{next}
	b.must("off")
	b.whole()
}

// A project from another phone, or from before ruvrel's folder was lost.
func TestSecondCopyWithAnotherKey(t *testing.T) {
	b := newBox(t)
	b.must("on")
	os.RemoveAll(b.home + "/.ruvrel")
	other := *b
	other.dir = filepath.Join(b.home, "other", testFolder)
	os.MkdirAll(other.dir, 0o755)
	other.write(envName, b.real)
	const next = "nine loud green boats"
	other.typed = []string{next, next}
	other.must("on") // makes a new key
	if out, e, _ := b.sh("echo $API_KEY"); out != keyValue+"\n" {
		t.Error(e)
	}
	os.Remove(b.dir + "/.env")
	os.MkdirAll(b.dir+"/.env/x", 0o755)
	if _, e, code := b.ruvrel("off"); code != 1 || !strings.Contains(e, "still safe") || b.read(spareName) == "" {
		t.Error(e)
	}
	os.RemoveAll(b.dir + "/.env")
	b.must("off")
	if b.read(envName) != b.real || b.read(spareName) != "" {
		t.Error("not brought back")
	}
	other.must("off")
	other.whole()
}

func TestSecondCopyStaysOutOfGit(t *testing.T) {
	for _, c := range []struct {
		here, above string
		ok          bool
	}{
		{"", "", false}, {".env\n", "", false}, {".env.ruvrel\n", "", true}, {".env*\n!.env.ruvrel\n", "", false},
		{"/.env.ruvrel\n", "", true}, {"", ".env*\n", true}, {"", "/.env.ruvrel\n", false},
		{"!.env.ruvrel\n", ".env*\n", false}, {"!*.ruvrel\n", ".env*\n", false}, {".env*\n", "!.env.ruvrel\n", true},
	} {
		b := newBox(t)
		up := filepath.Dir(b.dir)
		os.Mkdir(up+"/.git", 0o755) // the project is a folder inside a larger one
		b.write(".gitignore", c.here)
		os.WriteFile(up+"/.gitignore", []byte(c.above), 0o600)
		_, e, code := b.ruvrel("on")
		if (code == 0) != c.ok || !c.ok && (!strings.Contains(e, ">> .gitignore") || b.read(spareName) != "" || b.read(envName) != b.real) {
			t.Errorf("%+v: %d %s", c, code, e)
		}
		if c.ok {
			b.must("off")
			os.WriteFile(up+"/.git/index", []byte("DIRC....\x00.env.ruvrel\x00"), 0o600)
			if _, e, code := b.ruvrel("on"); code != 1 || !strings.Contains(e, "already tracks") {
				t.Error(e)
			}
		}
	}
}

// Somebody gives you a project and its password. The key inside it must never
// protect your own projects: that person has it too.
func TestKeyOfAStrangerIsNotTaken(t *testing.T) {
	stranger := newBox(t)
	stranger.must("on")
	for _, first := range []string{"run", "check", "off"} {
		b := newBox(t)
		mine := b.dir
		b.dir = filepath.Join(b.home, "given")
		os.MkdirAll(b.dir, 0o755)
		b.write(envName, stranger.read(envName))
		b.write(spareName, stranger.read(spareName))
		b.typed = []string{password}
		if first == "run" {
			if out, e, _ := b.sh("echo $API_KEY"); out != keyValue+"\n" || !strings.Contains(e, "brought along") {
				t.Error(out, e)
			}
		} else {
			b.ruvrel(first)
		}
		if _, err := os.Stat(b.home + "/.ruvrel/key"); err == nil {
			t.Fatalf("%s: the key of a stranger was stored", first)
		}
		os.Remove(filepath.Join(b.dir, envName))
		b.dir = mine
		b.typed = []string{"nine loud green boats", "nine loud green boats"}
		b.must("on")
		var a, c spareFile
		json.Unmarshal([]byte(stranger.read(spareName)), &a)
		json.Unmarshal([]byte(b.read(spareName)), &c)
		k, err := a.Key.open([]byte(password))
		if err != nil {
			t.Fatal(err)
		}
		if c.open(k) != nil {
			t.Errorf("%s: the stranger can open the file", first)
		}
	}
}

// Another program can write in ruvrel's folder. A changed key file must not make
// the right password look wrong.
func TestChangedKeyFile(t *testing.T) {
	b := newBox(t)
	b.must("on")
	other := newBox(t)
	other.typed = []string{"nine loud green boats", "nine loud green boats"}
	other.must("on")
	key, foreign := b.home+"/.ruvrel/key", other.home+"/.ruvrel/key"
	good, _ := os.ReadFile(key)
	bad, _ := os.ReadFile(foreign)

	// Replaced by a good key of somebody else: the right one comes back.
	os.WriteFile(key, bad, 0o600)
	if out, e, code := b.sh("echo $API_KEY"); code != 0 || out != keyValue+"\n" || !strings.Contains(e, "right one is back") {
		t.Error(out, e)
	}
	if now, _ := os.ReadFile(key); string(now) != string(good) {
		t.Error("the key file is not the right one")
	}
	if aside, _ := os.ReadFile(key + "-damaged"); string(aside) != string(bad) {
		t.Error("the other key file was not kept")
	}

	// The password of the other key opens nothing here.
	os.WriteFile(key, bad, 0o600)
	b.typed = []string{"nine loud green boats", "nine loud green boats", "nine loud green boats"}
	if _, _, code := b.ruvrel("off"); code != 1 || strings.Contains(b.read(envName), mark) {
		t.Error("opened with the password of another key")
	}
	b.typed = nil

	// Only the locked box is changed.
	var f keyFile
	json.Unmarshal(good, &f)
	f.Box[20] ^= 1
	broken, _ := json.Marshal(f)
	os.WriteFile(key, broken, 0o600)
	b.must("off")
	b.whole()
}

// A key that another project still needs stays where it is.
func TestKeyOfAnotherProjectStays(t *testing.T) {
	b := newBox(t)
	b.must("on")
	key := b.home + "/.ruvrel/key"
	os.Rename(key, key+"-old")
	other := *b
	other.dir = filepath.Join(b.home, "other", testFolder)
	os.MkdirAll(other.dir, 0o755)
	other.write(envName, b.real)
	other.typed = []string{"nine loud green boats", "nine loud green boats"}
	other.must("on")
	new, _ := os.ReadFile(key)
	b.must("off")
	if now, _ := os.ReadFile(key); string(now) != string(new) {
		t.Error("the key of the other project was replaced")
	}
	other.must("off")
	if b.read(envName) != b.real || other.read(envName) != b.real {
		t.Error("not brought back")
	}
}

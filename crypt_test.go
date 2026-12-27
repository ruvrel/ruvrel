//go:build linux || darwin

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealedBoxOpensOnlyUnchanged(t *testing.T) {
	key := bytes.Repeat([]byte{7}, keySize)
	data := []byte(mark)
	box, err := seal(key, data, "a")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unseal(key, box, "a"); err != nil || !bytes.Equal(got, data) {
		t.Fatal("does not open")
	}
	if other, _ := seal(key, data, "a"); bytes.Equal(other, box) || bytes.Contains(box, data) {
		t.Error("the box shows something about its content")
	}
	for i := range box {
		bad := bytes.Clone(box)
		bad[i] ^= 1
		if _, err := unseal(key, bad, "a"); err == nil {
			t.Fatalf("byte %d was changed and nobody noticed", i)
		}
	}
	if _, err := unseal(key, box, "b"); err == nil {
		t.Error("opened for another purpose")
	}
	if _, err := unseal(key, box[:5], "a"); err == nil {
		t.Error("opened a cut box")
	}
}

func TestKeyFile(t *testing.T) {
	f, k, _, err := newKeyFile([]byte(password), 10)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := f.open([]byte(password)); err != nil || !bytes.Equal(again.file, k.file) {
		t.Fatal("the right password does not work")
	}
	if _, err := f.open([]byte(password + " ")); err != errPassword {
		t.Error("a wrong password worked")
	}
	text, _ := json.Marshal(f)
	if bytes.Contains(text, []byte(password)) {
		t.Error("the password is in the key file")
	}
	// Changing any number beside the box must close it.
	for name, change := range map[string]func(*keyFile){
		"rounds": func(f *keyFile) { f.Rounds = 9 },
		"salt":   func(f *keyFile) { f.Salt = bytes.Repeat([]byte{1}, saltSize) },
		"public": func(f *keyFile) { f.Public = bytes.Repeat([]byte{1}, 32) },
	} {
		c := *f
		change(&c)
		if _, err := c.open([]byte(password)); err == nil {
			t.Errorf("%s was changed and nobody noticed", name)
		}
	}
	// The same password twice must not give the same keys.
	if _, k2, _, _ := newKeyFile([]byte(password), 10); bytes.Equal(k.file, k2.file) {
		t.Error("two key files share a key")
	}
}

func TestWeakPasswords(t *testing.T) {
	for _, p := range []string{"", "short", "elevenchars", "aaaaaaaaaaaaaaaa", "1212121212121212", "123456789012", "212612345678", "password1234", "P@ssw0rd2026!", "qwertyuiop12", "Admin123456!", "azertyuiop2026", "abcabcabcabcdef", "iloveyou2026", "\xff\xfe34567890123"} {
		if weakPassword([]byte(p)) == "" {
			t.Errorf("%q was accepted", p)
		}
	}
	for _, p := range []string{password, "ثلاثة جمال هادئة", "correct horse battery", "nine loud green boats", "xK9#mQ2$vL7p", "ruvrel hides my camels"} {
		if why := weakPassword([]byte(p)); why != "" {
			t.Errorf("%q: %s", p, why)
		}
	}
}

func TestReadHidden(t *testing.T) {
	read := func(typed string) (string, error) {
		r := strings.NewReader(typed)
		got, err := readHidden(r.Read)
		return string(got), err
	}
	for typed, want := range map[string]string{
		"abc\r":          "abc",
		"abx\x7fc\n":     "abc",
		"\x7f\x7fab\r":   "ab",
		"wrong\x15abc\r": "abc",
		"جمx\x7f\x7fل\r": "جل",
	} {
		if got, err := read(typed); err != nil || got != want {
			t.Errorf("%q gave %q, %v", typed, got, err)
		}
	}
	for _, typed := range []string{"abc\x03", "abc", "\x04", strings.Repeat("a", 2000) + "\r"} {
		if got, err := read(typed); err == nil {
			t.Errorf("%.10q was accepted as %.10q", typed, got)
		}
	}
}

func TestBackupCode(t *testing.T) {
	f, k, code, err := newKeyFile([]byte(password), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, typed := range []string{code, strings.ToLower(code), strings.ReplaceAll(code, "-", ""), " " + strings.ReplaceAll(code, "0", "o"), strings.ReplaceAll(code, "1", "l")} {
		if again, err := f.open([]byte(typed)); err != nil || !bytes.Equal(again.file, k.file) {
			t.Error("the backup code does not work")
		}
	}
	other := "0"
	if code[0] == '0' {
		other = "2"
	}
	for _, typed := range []string{code[:28], code + "0", other + code[1:], "", strings.Repeat("0", 25)} {
		if _, err := f.open([]byte(typed)); err != errPassword {
			t.Error("a wrong code worked")
		}
	}
	if _, _, second, _ := newKeyFile([]byte(password), 10); second == code {
		t.Error("two equal codes")
	}
}

func TestKeyFileFailsClosed(t *testing.T) {
	b := newBox(t)
	b.must("on")
	os.Remove(filepath.Join(b.dir, spareName)) // without it nothing can repair the key
	decoy := b.read(envName)
	keyPath := filepath.Join(b.home, ".ruvrel", "key")
	good, _ := os.ReadFile(keyPath)
	for why, bad := range map[string]string{
		"empty key file":  "",
		"broken key file": string(good[:50]),
		"fewer rounds":    strings.Replace(string(good), ":1000,", ":1,", 1),
		"endless rounds":  strings.Replace(string(good), ":1000,", ":999999999999,", 1),
	} {
		if bad == string(good) {
			t.Fatal("the test changes nothing")
		}
		os.WriteFile(keyPath, []byte(bad), 0o600)
		for _, c := range []string{"on", "off", "password"} {
			if _, _, code := b.ruvrel(c); code != 1 || b.read(envName) != decoy || b.read(spareName) != "" {
				t.Errorf("%s: %s went on", why, c)
			}
		}
	}
	os.WriteFile(keyPath, good, 0o600)
	b.must("off")
	b.whole()
}

func TestHiddenCopyIsEncrypted(t *testing.T) {
	b := newBox(t)
	b.must("on")
	path := b.stored()
	data, _ := os.ReadFile(path)
	for _, word := range []string{mark, "API_KEY", "real", "SU5WRU5URUQ"} {
		if bytes.Contains(data, []byte(word)) {
			t.Errorf("the hidden copy shows %q", word)
		}
	}
	if i, _ := os.Stat(path); i.Mode() != 0o600 {
		t.Error("other users can read it")
	}

	// A copy taken from one project does not open in another.
	state := filepath.Dir(path)
	other := &project{dir: "/elsewhere", state: state}
	this := &project{dir: b.dir, state: state, store: filepath.Dir(state)}
	f, err := this.readKeyFile()
	if err != nil {
		t.Fatal(err)
	}
	k, err := f.open([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	if h, err := this.load(k); err != nil || string(h.Real) != b.real {
		t.Error("the right project cannot open it")
	}
	if _, err := other.load(k); err == nil {
		t.Error("another project opened it")
	}
}

func TestNoNetwork(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Skip("the go command is not here")
	}
	for _, dep := range strings.Fields(string(out)) {
		if dep == "net" || strings.HasPrefix(dep, "net/") {
			t.Errorf("ruvrel can reach the network through %s", dep)
		}
		if strings.Contains(strings.Split(dep, "/")[0], ".") {
			t.Errorf("ruvrel uses code from outside Go: %s", dep)
		}
	}
}

// open returns the working keys.
func (f *keyFile) open(typed []byte) (*keys, error) {
	main, err := f.mainKey(typed)
	if err != nil {
		return nil, err
	}
	defer clear(main)
	return f.derive(main)
}

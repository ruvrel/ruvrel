//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const keyValue = "sk-" + mark + "-one" // the API_KEY that newBox writes

func (b *box) file(name, text string) {
	os.MkdirAll(filepath.Dir(filepath.Join(b.dir, name)), 0o755)
	b.write(name, text)
}

func (b *box) git(gitignore string) {
	os.MkdirAll(b.dir+"/.git", 0o755)
	if gitignore != "" {
		b.write(".gitignore", gitignore)
	}
}

func TestCheckCleanProject(t *testing.T) {
	b := newBox(t)
	b.file("src/app.js", "const key = process.env.API_KEY; const port = 3000\n")
	b.file(".env.example", "API_KEY=your-key-here-1234567890\n")
	b.git("node_modules\n.env\n")
	out, e, code := b.ruvrel("check")
	if code != 0 || !strings.Contains(out, ".env  2 values: API_KEY, DB") || !strings.Contains(out, "only .env itself is open") {
		t.Errorf("%d\n%s%s", code, out, e)
	}
	b.whole()
}

// Each file shows a secret. check must name the place, never the value, and
// the sure ones must stop ruvrel on.
func TestCheckFindsPlaces(t *testing.T) {
	letters := "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
	cases := []struct {
		file, text, want string
		sure             bool
	}{
		{"src/app.js", "\n\nkey('" + keyValue + "')", "src/app.js:3  the value of API_KEY", true},
		{"note.txt", "pw " + mark + "pw", "note.txt:1  the value of DB", true},
		{"data.bin", "\x00\x01" + keyValue + "\x00", "data.bin:1  the value of API_KEY", true},
		{".git/config", "url = https://" + keyValue + "@h/x", ".git/config:1  the value of API_KEY", true},
		{keyValue + ".txt", "", "whose name holds the value of API_KEY", true},
		{".env.local", "TOKEN=" + mark + "\nHOST=localhost\n", ".env.local  another env file with 1 secret", true},
		{"api/.env", "PASSWORD=" + mark, "api/.env  another env file with 1 secret", true},
		{"prod.env", mark, "prod.env  another env file, and it is not clear", true},
		{"a.py", "k = 'sk-proj-" + letters + "'", "a.py:1  looks like an OpenAI key", false},
		{"b.py", "k = 'ghp_" + letters + "'", "b.py:1  looks like a GitHub token", false},
		{"c.yml", "u: postgres://me:" + letters + "@db/x", "c.yml:1  looks like a password inside an address", false},
		{"d.js", `const password = "` + letters + `"`, "d.js:1  looks like a password or key", false},
		{"e.pem", "-----BEGIN PRIVATE KEY-----\n" + letters, "e.pem:1  looks like a private key", false},
	}
	for _, c := range cases {
		b := newBox(t)
		b.write(".gitignore", ".env*\n")
		b.file(c.file, c.text)
		out, e, code := b.ruvrel("check")
		if code != 1 || !strings.Contains(out, c.want) {
			t.Errorf("%s: %d\n%s%s", c.file, code, out, e)
		}
		if strings.Contains(out+e, mark) || strings.Contains(out+e, letters) {
			t.Errorf("%s: check showed a secret", c.file)
		}
		_, e, code = b.ruvrel("on")
		if refused := code == 1; refused != c.sure {
			t.Errorf("%s: refused = %v", c.file, refused)
		}
		if !strings.Contains(e, "ruvrel check") || strings.Contains(e, mark) {
			t.Errorf("%s: %s", c.file, e)
		}
		if !c.sure {
			if out, _, _ := b.ruvrel("check"); !strings.Contains(out, c.want) || !strings.Contains(out, "ruvrel is ON") {
				t.Errorf("%s: check while on: %s", c.file, out)
			}
			b.must("off")
		}
		b.whole()
	}
}

func TestCheckIgnoresOrdinaryText(t *testing.T) {
	b := newBox(t)
	b.real = testMarker + "\nDB_HOST=localhost\nPASSWORD=password\nPIN=1234\nAPI_KEY=changeme12345\nNAME=my-shop-2026\n"
	b.write(envName, b.real)
	b.file("a.js", "connect('localhost', password, 1234, 'changeme12345', 'my-shop-2026')\nconst token = getToken('user-session-2')\nhttps://user:${PASS}@host\n")
	out, e, code := b.ruvrel("check")
	if code != 0 || !strings.Contains(out, "2 values too short or too common") {
		t.Errorf("%d\n%s%s", code, out, e)
	}
	// Part of a longer word is not the value itself.
	b = newBox(t)
	b.file("a.js", "x"+mark+"pwned")
	if out, _, code := b.ruvrel("check"); code != 0 {
		t.Error(out)
	}
}

func TestCheckSaysWhatItDidNotRead(t *testing.T) {
	b := newBox(t)
	b.file("node_modules/x/i.js", keyValue)
	b.file("big.log", strings.Repeat("x", maxFileSize+1))
	os.Symlink("/etc/passwd", b.dir+"/link")
	b.git(".env")
	out, _, _ := b.ruvrel("check")
	for _, w := range []string{"folder node_modules", "1 file larger than 5 MB", "1 link", "old versions kept by Git"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
}

func TestCheckGit(t *testing.T) {
	b := newBox(t)
	b.git("!.env\n")
	if out, _, code := b.ruvrel("check"); code != 1 || !strings.Contains(out, "no line for .env") {
		t.Error(out)
	}
	b.write(".gitignore", ".env\n")
	b.write(".git/index", "DIRC\x00\x00\x00\x02"+strings.Repeat("\x01", 60)+"\x00\x04.env\x00")
	if out, _, code := b.ruvrel("check"); code != 1 || !strings.Contains(out, "already tracks .env") {
		t.Error(out)
	}
}

func TestCheckStrangeCases(t *testing.T) {
	b := newBox(t)
	b.file("a\x1b[31m.txt", keyValue)
	if out, _, _ := b.ruvrel("check"); strings.Contains(out, "\x1b") {
		t.Error("a file name reached the terminal as it is")
	}
	if _, _, code := b.ruvrel("check", "extra"); code != exitBadUse {
		t.Error("extra words were accepted")
	}

	b = newBox(t)
	os.Remove(b.dir + "/.env")
	if out, _, code := b.ruvrel("check"); code != 0 || !strings.Contains(out, "no .env") {
		t.Error(out)
	}
	b = newBox(t)
	b.must("on")
	b.file("a.js", keyValue) // found although .env is only a decoy now
	if out, _, code := b.ruvrel("check"); code != 1 || !strings.Contains(out, "a.js:1  the value of API_KEY") || strings.Contains(out, mark) {
		t.Error(out)
	}
}

// Several secrets on one long line, as in a packed file: each kind is found
// wherever it stands.
func TestCheckPackedFile(t *testing.T) {
	long := "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
	for _, before := range []int{0, 90, 5000, 200000} {
		b := newBox(t)
		b.file("p.js", strings.Repeat("a(1);", before/5)+`x={token:"short",k:"ghp_`+long+`"}`)
		if out, _, code := b.ruvrel("check"); code != 1 || !strings.Contains(out, "p.js:1  looks like a GitHub token") {
			t.Errorf("%d: %s", before, out)
		}
	}
}

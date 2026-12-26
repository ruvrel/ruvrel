package main

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

// Every value in these tests is invented. mark is put inside each invented
// secret, so one search shows whether any of them reached the output.
const mark = "INVENTED"

// The folder and first line of the .env files in these tests.
const (
	testFolder = "ruvrel-test"
	testMarker = "# ruvrel test: invented values only"
)

func TestMirageHardFile(t *testing.T) {
	real := strings.Join([]string{
		"# old key: " + mark + "-in-comment",
		"",
		"OPENAI_API_KEY=sk-" + mark + "-12345",
		"export GITHUB_TOKEN=ghp_" + mark + "1234567890",
		`DB_PASSWORD="` + mark + ` with spaces # and hash"`,
		"SINGLE='" + mark + ` "inside" it'`,
		"DATABASE_URL=postgres://admin:" + mark + "@db.example.com:5432/shop",
		"SPACED = " + mark + "   # note " + mark,
		`PRIVATE_KEY="-----BEGIN ` + mark,
		mark + "/second+line==",
		`-----END"`,
		`ESCAPED="a \" ` + mark + `"`,
		"PORT=3000",
		"DEBUG=true",
		"NODE_ENV=production",
		"EMPTY=",
		"#OLD_SECRET=" + mark,
		"LOGIN_TOKEN=true",
		"PIN=1234",
	}, "\n") + "\n"

	m, err := makeMirage([]byte(real))
	if err != nil {
		t.Fatal(err)
	}
	decoy := string(m.Decoy)
	t.Log("\n" + decoy)

	if strings.Contains(decoy, mark) {
		t.Error("an invented secret reached the decoy")
	}
	want := []string{"OPENAI_API_KEY", "GITHUB_TOKEN", "DB_PASSWORD", "SINGLE", "DATABASE_URL",
		"SPACED", "PRIVATE_KEY", "ESCAPED", "PORT", "DEBUG", "NODE_ENV", "EMPTY", "LOGIN_TOKEN", "PIN"}
	if !slices.Equal(m.Names, want) {
		t.Errorf("names = %v", m.Names)
	}
	if kept := []string{"PORT", "DEBUG", "NODE_ENV", "EMPTY"}; !slices.Equal(m.Kept, kept) {
		t.Errorf("kept = %v", m.Kept)
	}
	if m.Hidden != 10 {
		t.Errorf("hidden = %d", m.Hidden)
	}
	for _, line := range []string{"PORT=3000", "OPENAI_API_KEY=sk-fake-", "DATABASE_URL=postgres://fake:fake@fake.invalid/", "export GITHUB_TOKEN=ghp_fake-"} {
		if !strings.Contains(decoy, line) {
			t.Errorf("missing %q", line)
		}
	}
	for _, line := range []string{"LOGIN_TOKEN=true", "PIN=1234"} {
		if strings.Contains(decoy, line) {
			t.Errorf("%q was not hidden", line)
		}
	}
}

func TestMirageRefusesUnclearFiles(t *testing.T) {
	cases := map[string]string{
		"key alone on a line":   "A=1\n" + mark,
		"quote never closed":    `A="` + mark + "\nB=2",
		"text after the quote":  `A="x"` + mark,
		"name with a space":     "MY " + mark + "=1",
		"key piece with ==":     mark + "ab3dEFGH1234==",
		"key piece with =":      mark + "ab3dEFGH1234=",
		"key pasted unquoted":   "K=-----BEGIN KEY-----\n" + mark + "/abc+d\n-----END KEY-----",
		"zero byte":             "A=" + mark + "\x00",
		"not UTF-8":             "A=" + mark + "\xff",
		"UTF-16 file":           "\xff\xfeA\x00=\x00",
		"old Mac line endings":  "A=" + mark + "\rB=2",
		"larger than the limit": "A=" + strings.Repeat("x", maxEnvSize),
	}
	for name, in := range cases {
		m, err := makeMirage([]byte(in))
		if err == nil || m != nil {
			t.Errorf("%s: was accepted", name)
			continue
		}
		if strings.Contains(err.Error(), mark) {
			t.Errorf("%s: the error shows the secret", name)
		}
	}
}

func TestMirageHidesExactLength(t *testing.T) {
	seen := map[int]bool{}
	for n := 1; n <= 16; n++ {
		m, err := makeMirage([]byte("A=" + strings.Repeat("q", n)))
		if err != nil {
			t.Fatal(err)
		}
		seen[len(m.Decoy)] = true
	}
	if len(seen) != 1 {
		t.Errorf("short values give %d different lengths", len(seen))
	}
	long := 400
	m, err := makeMirage([]byte("A=" + strings.Repeat("q", long)))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(m.Decoy) - 2; got < long || got > long+7 {
		t.Errorf("length %d became %d", long, got)
	}
}

func TestMirageKeepsFileStyle(t *testing.T) {
	m, err := makeMirage([]byte("\xef\xbb\xbfA=" + mark + "\r\n\r\nB='" + mark + "'\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(m.Decoy); strings.Count(got, "\r\n") != 3 || strings.Count(got, "\n") != 3 || !strings.HasPrefix(got, "A=fake-") {
		t.Errorf("got %q", got)
	}
	if m, err := makeMirage(nil); err != nil || len(m.Decoy) != 0 {
		t.Error("an empty file should give an empty decoy")
	}
}

func TestMirageNeverRepeatsTheValue(t *testing.T) {
	first, _ := makeMirage([]byte("A=x"))
	again, err := makeMirage(first.Decoy) // a real value equal to our own decoy
	if err != nil {
		t.Fatal(err)
	}
	if string(again.Decoy) == string(first.Decoy) {
		t.Error("the decoy is the same as the real value")
	}
}

// Thousands of messy files. Whatever happens, no invented secret may come out,
// neither in the decoy nor in the error.
func TestMirageRandomFiles(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	accepted := 0
	for n := 0; n < 200000; n++ {
		var b strings.Builder
		for l := r.Intn(6) + 1; l > 0; l-- {
			s := mark + fmt.Sprint(r.Intn(1000))
			q := []string{`"`, `'`, "`", ""}[r.Intn(4)]
			name := []string{"A", "PORT", "API_KEY", "x.y-z", "NODE_ENV", "DEBUG"}[r.Intn(6)]
			switch r.Intn(12) {
			case 0:
				b.WriteString("# " + s)
			case 1:
				b.WriteString(s)
			case 2:
				b.WriteString(name + "=" + q + s + "\n" + s + q)
			case 3:
				b.WriteString(name + "=" + q + s)
			case 4:
				b.WriteString(name + "=" + q + s + q + " # " + s)
			case 5:
				b.WriteString("export  " + name + " = " + q + "sk-" + s + "\\" + q + s + q)
			case 6:
				b.WriteString(name + "=" + q + "https://" + s + ":" + s + "@h/" + s + q)
			case 7:
				b.WriteString(name + "=true#" + s)
			case 8:
				b.WriteString(name + "=3000 " + s)
			case 9:
				b.WriteString(name + "=#" + s)
			default:
				b.WriteString(name + "=" + q + s + q)
			}
			b.WriteString([]string{"\n", "\r\n", "\n\n", " \t\n"}[r.Intn(4)])
		}
		m, err := makeMirage([]byte(b.String()))
		if err != nil {
			if strings.Contains(err.Error(), mark) {
				t.Fatalf("the error shows a secret for %q", b.String())
			}
			continue
		}
		accepted++
		if strings.Contains(string(m.Decoy), mark) {
			t.Fatalf("a secret came out\nin:  %q\nout: %q", b.String(), m.Decoy)
		}
	}
	t.Logf("%d accepted, %d refused", accepted, 200000-accepted)
	if accepted < 10000 {
		t.Error("too few files accepted for a useful test")
	}
}

// go test -fuzz=FuzzMirage tries strange input on its own.
func FuzzMirage(f *testing.F) {
	f.Add([]byte("A=1\nB=\"x\ny\"\n# c\nexport C='z'"))
	f.Add([]byte("PORT=3000\r\nU=https://a:b@c/d"))
	f.Fuzz(func(t *testing.T, in []byte) {
		m, err := makeMirage(in)
		if err != nil {
			return
		}
		again, err := makeMirage(m.Decoy)
		if err != nil {
			t.Fatalf("the decoy cannot be read back: %v", err)
		}
		if !slices.Equal(again.Names, m.Names) || !slices.Equal(again.Kept, m.Kept) {
			t.Fatal("the decoy has other names")
		}
	})
}

//go:build linux || darwin || windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// secret is one hidden value of .env. It stays in memory and is never shown.
type secret struct{ name, value string }

// place is a spot where a secret is readable although ruvrel is on.
type place struct {
	file string
	line int // 0 when the whole file is meant
	what string
	sure bool // false when it only looks like a secret
}

// scan is the result of reading a project. It holds no secret.
type scan struct {
	places  []place
	skipped []string // folders that were not opened
	links   int
	large   int
	closed  int // files that could not be read
	simple  int // values too short or too plain to look for
	files   int
	records int    // records of AI tools that could not be read
	git     string // how far old versions in Git were read, or ""
}

// Both are said under "Not checked": in old versions only the values of .env
// are looked for, not everything that looks like a secret.
const (
	gitPartly = "old versions kept by Git"
	gitRead   = "old versions kept by Git, except for the values of .env"
)

const maxFileSize = 5 << 20 // 5 MB

// Folders filled by tools. They are named in the report, never passed in silence.
var skipFolders = []string{"node_modules", "vendor", ".venv", "venv", "__pycache__", ".gradle"}

func (s *scan) sure() int {
	n := 0
	for _, p := range s.places {
		if p.sure {
			n++
		}
	}
	return n
}

// placeholder recognizes values written as examples, and ruvrel's own decoys.
func placeholder(v string) bool {
	low := strings.ToLower(v)
	for _, w := range []string{"example", "changeme", "change_me", "change-me", "placeholder", "your_", "your-", "yourkey", "dummy", "xxxx", "fake-", "decoy-", "mirage-", "....", "****", ".invalid/", "${", "{{", "<"} {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

func has(s string, f func(rune) bool) bool { return strings.IndexFunc(s, f) >= 0 }

// sensitive tells a real secret from an ordinary setting such as a host name.
// It decides only what is searched for: ruvrel on hides both kinds.
func sensitive(name, value string) bool {
	if value == "" || placeholder(value) {
		return false
	}
	upper := strings.ToUpper(name)
	for _, w := range []string{"PASS", "PWD", "SECRET", "TOKEN", "KEY", "AUTH", "CRED", "PRIVATE", "DSN", "WEBHOOK", "PIN"} {
		if strings.Contains(upper, w) {
			return true
		}
	}
	for _, s := range knownStarts {
		if strings.HasPrefix(value, s) && len(value) >= len(s)+8 {
			return true
		}
	}
	if urlPassword(value) != "" || strings.Contains(value, "PRIVATE KEY-----") {
		return true
	}
	return len(value) >= 20 && !strings.ContainsAny(value, " /:.") &&
		has(value, unicode.IsDigit) && has(value, unicode.IsLetter)
}

// searchable is false for values like "1234" or "password": they appear in
// ordinary text, so finding them would prove nothing.
func searchable(v string) bool {
	if len(v) < 8 {
		return false
	}
	mixed := has(v, func(r rune) bool { return !unicode.IsLetter(r) }) ||
		has(v, unicode.IsUpper) && has(v, unicode.IsLower)
	return mixed || len(v) >= 12
}

type needle struct{ name, value string }

func needles(m *Mirage) (list []needle, simple int) {
	if m == nil {
		return nil, 0
	}
	for _, s := range m.secrets {
		if !sensitive(s.name, s.value) {
			continue
		}
		found := false
		for _, v := range []string{s.value, urlPassword(s.value)} {
			if searchable(v) {
				list = append(list, needle{s.name, v})
				found = true
			}
		}
		if !found {
			simple++
		}
	}
	return list, simple
}

func wordByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_'
}

// findWhole finds a value that is not just a part of a longer word.
func findWhole(data []byte, value string) int {
	v := []byte(value)
	for from := 0; ; {
		i := bytes.Index(data[from:], v)
		if i < 0 {
			return -1
		}
		i += from
		end := i + len(v)
		before := i > 0 && wordByte(data[i-1]) && wordByte(v[0])
		after := end < len(data) && wordByte(data[end]) && wordByte(v[len(v)-1])
		if !before && !after {
			return i
		}
		from = i + 1
	}
}

func lineOf(data []byte, at int) int { return bytes.Count(data[:at], []byte("\n")) + 1 }

type pattern struct {
	what string
	re   *regexp.Regexp // the last group, or the whole match, is the secret
	hint []string       // lower case; re runs only near one of these words
}

var patterns = []pattern{
	{"looks like a private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=]{20}`), []string{"private key-----"}},
	{"looks like an Anthropic key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{16,}`), []string{"sk-ant-"}},
	{"looks like an OpenAI key", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}`), []string{"sk-"}},
	{"looks like a GitHub token", regexp.MustCompile(`\b(?:gh[opsur]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`), []string{"ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_"}},
	{"looks like a GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{16,}`), []string{"glpat-"}},
	{"looks like a Stripe key", regexp.MustCompile(`\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}`), []string{"k_live_", "k_test_"}},
	{"looks like a Slack token", regexp.MustCompile(`\bxox[abeprs]-[A-Za-z0-9-]{16,}`), []string{"xox"}},
	{"looks like an AWS key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), []string{"akia"}},
	{"looks like a Google key", regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{30,}`), []string{"aiza"}},
	{"looks like an npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}`), []string{"npm_"}},
	{"looks like a password inside an address", regexp.MustCompile(`\b[a-z][a-z0-9+.-]*://[^\s:/@"'<>]*:([^\s/@"'<>$]{4,})@`), []string{"://"}},
	{"looks like a password or key written in the file", regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|passw(?:or)?d|private[_-]?key)["']?\s*[:=]\s*["']([^"'\s]{12,})["']`), []string{"key", "secret", "token", "passw"}},
}

// likely looks only around the hint words, which keeps large projects fast.
func likely(data []byte) []place {
	low := bytes.ToLower(data)
	if len(low) != len(data) { // some letters change size in lower case
		low = data
	}
	var found []place
	seen := map[int]bool{} // one report for each line
	for n, p := range patterns {
		for _, h := range p.hint {
			done := 0 // text before this was already read for this word
			for {
				i := bytes.Index(low[done:], []byte(h))
				if i < 0 {
					break
				}
				i += done
				lo, hi := window(data, i, len(h))
				done = i + len(h)
				at := p.re.FindSubmatchIndex(data[lo:hi])
				if at == nil {
					continue
				}
				done = max(done, lo+at[1])
				v := string(data[lo+at[len(at)-2] : lo+at[len(at)-1]])
				if placeholder(v) {
					continue
				}
				if n == len(patterns)-1 && !(has(v, unicode.IsDigit) && has(v, unicode.IsLetter)) {
					continue
				}
				if line := lineOf(data, lo+at[0]); !seen[line] && len(found) < 200 {
					seen[line] = true
					found = append(found, place{line: line, what: p.what})
				}
			}
		}
	}
	slices.SortFunc(found, func(a, b place) int { return a.line - b.line })
	return found
}

// window is the text around position i: back to the start of the line, and
// far enough ahead for a long key.
func window(data []byte, i, size int) (lo, hi int) {
	lo = max(0, i-100)
	if nl := bytes.LastIndexByte(data[lo:i], '\n'); nl >= 0 {
		lo += nl + 1
	}
	return lo, min(len(data), i+size+500)
}

// otherEnvFile matches .env.local, prod.env or a .env in a subfolder. Example
// files are read like any other file.
func otherEnvFile(name string) bool {
	if name != envName && !strings.HasPrefix(name, envName+".") && !strings.HasSuffix(name, ".env") {
		return false
	}
	for _, w := range []string{"example", "sample", "template", "dist", "ruvrel-changed"} {
		if strings.Contains(name, w) {
			return false
		}
	}
	return true
}

// scanProject reads every file except the .env that ruvrel hides. It changes nothing.
func scanProject(dir string, m *Mirage) (*scan, error) {
	s := &scan{}
	var look []needle
	look, s.simple = needles(m)

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == dir {
				return errors.New("cannot read this folder")
			}
			s.closed++
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		if d.IsDir() {
			if rel == ".git" {
				s.gitConfig(path, look)
				return filepath.SkipDir
			}
			if slices.Contains(skipFolders, d.Name()) {
				s.skipped = append(s.skipped, rel)
				return filepath.SkipDir
			}
			return nil
		}
		if rel == envName {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			s.links++
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		s.file(path, rel, look)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *scan) file(path, rel string, look []needle) {
	info, err := os.Lstat(path)
	if err != nil {
		s.closed++
		return
	}
	if info.Size() > maxFileSize {
		s.large++
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		s.closed++
		return
	}
	if rel == spareName && parseSpare(data) != nil {
		return // only encrypted data
	}
	s.files++

	// A file name can hold a secret too.
	shown := rel
	for _, n := range look {
		if strings.Contains(rel, n.value) {
			shown = "(a file whose name holds the value of " + n.name + ")"
			s.places = append(s.places, place{shown, 0, "the name itself", true})
			break
		}
	}

	exact := map[int]bool{}
	named := map[string]bool{}
	for _, n := range look {
		if at := findWhole(data, n.value); at >= 0 && !named[n.name] {
			named[n.name] = true
			line := lineOf(data, at)
			exact[line] = true
			s.places = append(s.places, place{shown, line, "the value of " + n.name + " from .env", true})
		}
	}

	if otherEnvFile(filepath.Base(rel)) {
		other, err := makeMirage(data)
		if err != nil {
			s.places = append(s.places, place{shown, 0, "another env file, and it is not clear", true})
			return
		}
		count := 0
		for _, o := range other.secrets {
			if sensitive(o.name, o.value) {
				count++
			}
		}
		if count > 0 {
			s.places = append(s.places, place{shown, 0, "another env file with " + plural(count, "secret"), true})
		}
		return
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return // not text
	}
	for _, p := range likely(data) {
		if !exact[p.line] {
			p.file = shown
			s.places = append(s.places, p)
		}
	}
}

// gitConfig reads the one Git file that often holds a token in clear text.
func (s *scan) gitConfig(git string, look []needle) {
	path := filepath.Join(git, "config")
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		s.file(path, ".git/config", look)
	}
}

// gitNotes reports whether .env can reach GitHub. It reads Git's files itself
// and never starts git.
func gitNotes(dir string) []string {
	if _, err := os.Lstat(filepath.Join(dir, ".git")); err != nil {
		return nil
	}
	var notes []string
	index, err := os.ReadFile(filepath.Join(dir, ".git", "index"))
	switch {
	case err == nil && len(index) > 8 && index[7] != 4 && bytes.Contains(index, []byte("\x00\x04.env\x00")):
		notes = append(notes, "Git already tracks .env, so a push sends it. Remove it from Git and change its keys")
	case err == nil && len(index) > 8 && index[7] == 4:
		notes = append(notes, "could not tell whether Git tracks .env")
	}
	if !ignored(dir) {
		notes = append(notes, "no line for .env was found in .gitignore. Add one")
	}
	return notes
}

func ignored(dir string) bool {
	data, _ := os.ReadFile(filepath.Join(dir, ".gitignore"))
	yes := false
	for _, line := range strings.Split(string(data), "\n") {
		rule, not := strings.CutPrefix(strings.TrimSpace(line), "!")
		switch rule {
		case ".env", "/.env", ".env*", "/.env*", "*.env", "**/.env", ".*":
			yes = !not
		}
	}
	return yes
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

// printable keeps a strange file name from sending commands to the terminal.
func printable(name string) string {
	if has(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.QuoteToASCII(name)
	}
	return name
}

// findings is what check and report show. It holds no value of a secret.
type findings struct {
	on      bool
	hasEnv  bool
	mode    os.FileMode
	names   []string // variables in .env that ruvrel hides
	hidden  int
	scan    *scan
	notes   []string // about Git
	missing []string // what was not looked at
}

// inspect finds the secrets of the project and where they are readable. While
// ruvrel is on it asks for the password, because it needs the real values.
func inspect(p *project, say func(string)) (*findings, error) {
	fail := func(err error) (*findings, error) { return nil, err }
	var err error
	var m *Mirage
	var real []byte
	var mode os.FileMode
	on, state := p.isOn(), isReal
	if on {
		// The real values are needed to look for them in other places.
		h, k, err := p.unlockHidden(say)
		if err != nil {
			return fail(err)
		}
		k.wipe()
		real = h.Real
		if state, err = p.current(h); err != nil {
			return fail(err)
		}
	} else if _, err := os.Lstat(p.env()); err == nil {
		if real, mode, err = p.readEnv(); err != nil {
			return fail(err)
		}
	}
	if real != nil {
		if m, err = makeMirage(real); err != nil {
			return fail(err)
		}
	}
	s, err := scanProject(p.dir, m)
	if err != nil {
		return fail(err)
	}

	p.outside(s, m)
	// An address and the password in it are searched for apart, and can be found
	// at the same place.
	seen := map[place]bool{}
	s.places = slices.DeleteFunc(s.places, func(x place) bool {
		again := seen[x]
		seen[x] = true
		return again
	})
	if on && state == isReal {
		s.places = append(s.places, place{envName, 0, "the real file is open. Type: ruvrel on", true})
	}
	if on && state == isEdited {
		s.places = append(s.places, place{envName, 0, "it was edited while ruvrel was on. New values in it are not hidden", true})
	}

	f := &findings{on: on, hasEnv: m != nil, mode: mode, scan: s}
	if m != nil {
		f.hidden = m.Hidden
		for _, x := range m.secrets {
			f.names = append(f.names, x.name)
		}
	}
	notes := gitNotes(p.dir)
	if on {
		if err := spareStaysHome(p.dir); err != nil {
			notes = append(notes, err.Error())
		}
	}
	var not []string
	for _, f := range s.skipped {
		not = append(not, "folder "+printable(f))
	}
	for _, x := range []struct {
		n    int
		word string
	}{{s.links, "link"}, {s.large, "file"}, {s.closed, "unreadable file"}, {s.records, "record"}, {s.simple, "value"}} {
		if x.n == 0 {
			continue
		}
		text := plural(x.n, x.word)
		switch x.word {
		case "file":
			text += " larger than 5 MB"
		case "record":
			text += " of AI tools that could not be read"
		case "value":
			text += " too short or too common to search for"
		}
		not = append(not, text)
	}
	if s.git != "" {
		not = append(not, s.git)
	}
	if notSeen != "" {
		not = append(not, notSeen)
	}
	f.notes, f.missing = notes, not
	return f, nil
}

// check says how many secrets the project has, where they are and whether
// ruvrel hides them. It never shows a value.
func check(args []string, out, errOut io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(errOut, "ruvrel: type it like this: ruvrel check")
		return exitBadUse
	}
	fail := func(err error) int {
		fmt.Fprintf(errOut, "ruvrel: %s.\n", err)
		return exitNotOK
	}
	p, err := openProject()
	if err != nil {
		return fail(err)
	}
	defer p.close()
	f, err := inspect(p, func(text string) { fmt.Fprintln(errOut, text) })
	if err != nil {
		return fail(err)
	}
	s := f.scan

	if f.on {
		fmt.Fprintln(out, "ruvrel is ON. Hidden now")
	} else {
		fmt.Fprintln(out, "ruvrel is OFF. These are open now, and ruvrel on hides them")
	}
	if !f.hasEnv {
		fmt.Fprintln(out, "  there is no .env in this folder")
	} else if f.hidden == 0 {
		fmt.Fprintln(out, "  .env has no value to hide")
	} else {
		fmt.Fprintf(out, "  .env  %s: %s\n", plural(f.hidden, "value"), strings.Join(f.names, ", "))
	}
	if f.hasEnv && !f.on && openToOthers(f.mode) {
		fmt.Fprintf(out, "  other users of this device can open .env (%o). ruvrel on changes that to 600\n", f.mode)
	}

	if len(s.places) > 0 {
		fmt.Fprintln(out, "\nNOT hidden")
		for i, x := range s.places {
			if i == 50 {
				fmt.Fprintf(out, "  and %d more\n", len(s.places)-i)
				break
			}
			fmt.Fprintf(out, "  %s  %s\n", x.where(), x.what)
		}
	}
	if len(f.notes) > 0 {
		fmt.Fprintln(out, "\nGit")
		for _, n := range f.notes {
			fmt.Fprintf(out, "  %s\n", n)
		}
	}
	if len(f.missing) > 0 {
		fmt.Fprintln(out, "\nNot checked")
		for _, n := range f.missing {
			fmt.Fprintf(out, "  %s\n", n)
		}
	}

	fmt.Fprintf(out, "\nRead %s.\n", plural(s.files, "other file"))
	switch {
	case s.sure() > 0:
		fmt.Fprintf(out, "Result: %s not hidden. Fix this first: ruvrel on does not start before.\n", plural(len(s.places), "place"))
		return exitNotOK
	case len(s.places) > 0 || len(f.notes) > 0:
		fmt.Fprintln(out, "Result: look at the points above.")
		return exitNotOK
	}
	if !f.on && f.hidden > 0 {
		fmt.Fprintln(out, "Result: only .env itself is open. Type: ruvrel on")
		return exitOK
	}
	fmt.Fprintln(out, "Result: nothing found outside .env.")
	return exitOK
}

// where is the file and line, safe to print.
func (x place) where() string {
	if x.line > 0 {
		return printable(x.file) + ":" + strconv.Itoa(x.line)
	}
	return printable(x.file)
}

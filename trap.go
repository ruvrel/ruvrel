//go:build linux || darwin || windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// aiRecords are the places where AI tools keep their conversations on this
// device, below the home folder.
var aiRecords = []struct{ tool, path string }{
	{"Claude Code", ".claude/projects"},
	{"Claude Code", ".claude/history.jsonl"},
	{"Claude Code", ".claude/file-history"},
	{"Claude Code", ".claude/shell-snapshots"},
	{"Codex", ".codex/sessions"},
	{"Codex", ".codex/archived_sessions"},
	{"Codex", ".codex/history.jsonl"},
	{"Gemini CLI", ".gemini/tmp"},
	{"OpenCode", ".local/share/opencode"},
	{"Cursor", ".cursor/projects"},
	{"Cursor", ".cursor/chats"},
	{"Cursor", ".config/Cursor/User"},
	{"Cursor", "Library/Application Support/Cursor/User"},
	{"Cursor", "AppData/Roaming/Cursor/User"},
}

const maxRecordSize = 1 << 30 // 1 GB

// catch is a file that holds values of the decoy.
type catch struct {
	where, tool string
	names       []string
}

type hunt struct {
	marks   []needle
	whole   bool // a value inside a longer word does not count
	caught  []catch
	files   int
	missed  int // too large or not readable
	skipped int // folders filled by tools
	tools   []string
}

// marksOf returns the random ends of the invented values in a decoy.
func marksOf(decoy []byte) (marks []needle, old bool) {
	m, err := makeMirage(decoy)
	if err != nil {
		return nil, false
	}
	for _, x := range m.secrets {
		g := madeByUs.FindStringSubmatch(x.value)
		if g == nil {
			continue
		}
		if strings.Trim(g[1], g[1][:1]) == "" {
			old = true // the same in every project, so it proves nothing
			continue
		}
		marks = append(marks, needle{x.name, g[1]})
	}
	return marks, old
}

// search reads the file in pieces: records of AI tools can be very large.
func (h *hunt) search(path, shown, tool string) {
	info, err := os.Lstat(path)
	if err != nil || info.Size() > maxRecordSize {
		h.missed++
		return
	}
	if !info.Mode().IsRegular() {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		h.missed++
		return
	}
	defer f.Close()
	h.files++
	longest := 0
	for _, m := range h.marks {
		longest = max(longest, len(m.value))
	}
	var names []string
	longest += 3 // the signs around a value are needed too
	buf := make([]byte, longest+1<<18)
	kept := 0
	for first := true; ; first = false {
		n, err := io.ReadFull(f, buf[kept:])
		data := buf[:kept+n]
		for _, m := range h.marks {
			if !slices.Contains(names, m.name) && h.has(data, m.value, first, err == nil) {
				names = append(names, m.name)
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				h.missed++
			}
			break
		}
		// A value may lie across two pieces.
		kept = copy(buf, data[len(data)-longest:])
	}
	if len(names) > 0 {
		slices.Sort(names)
		h.caught = append(h.caught, catch{shown, tool, names})
	}
}

// has reports whether the piece holds the value. more means that the file goes
// on: a value at the very end is then seen again in the next piece. One at the
// very start of a later piece was judged in the piece before.
func (h *hunt) has(data []byte, value string, first, more bool) bool {
	if !h.whole {
		return bytes.Contains(data, []byte(value))
	}
	for from := 0; ; {
		i := bytes.Index(data[from:], []byte(value))
		if i < 0 {
			return false
		}
		i += from
		end := i + len(value)
		before := i == 0 && !first || i > 0 && wordByte(data[i-1]) && wordByte(value[0])
		if before && i > 1 && data[i-2] == '\\' && strings.IndexByte("nrt", data[i-1]) >= 0 {
			before = false // the end of a line, as JSON writes it
		}
		after := wordByte(value[len(value)-1]) && (end < len(data) && wordByte(data[end]) || end == len(data) && more)
		if !before && !after {
			return true
		}
		from = i + 1
	}
}

// records looks through what the AI tools keep in these home folders.
func (h *hunt) records(homes map[string]string) {
	for home, name := range homes {
		for _, r := range aiRecords {
			root, err := filepath.EvalSymlinks(filepath.Join(home, filepath.FromSlash(r.path)))
			if err != nil {
				continue
			}
			if !slices.Contains(h.tools, r.tool) {
				h.tools = append(h.tools, r.tool)
			}
			h.walk(root, name+"/"+r.path, r.tool, nil)
		}
	}
	slices.Sort(h.tools)
}

// inJSON adds the ways a value is written inside a record: JSON puts a sign
// before quotes and line ends, and a record can hold JSON inside JSON.
func inJSON(look []needle) (all []needle) {
	for _, n := range look {
		all = append(all, n)
		v := n.value
		for range 2 {
			var b bytes.Buffer
			e := json.NewEncoder(&b)
			e.SetEscapeHTML(false)
			if e.Encode(v) != nil {
				break
			}
			w := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(b.String()), `"`), `"`)
			if w == v {
				break
			}
			v = w
			all = append(all, needle{n.name, v})
		}
	}
	return all
}

// recordLeaks finds the real values in what AI tools stored before.
func recordLeaks(homes map[string]string, look []needle) (found []place, missed int) {
	if len(look) == 0 {
		return nil, 0
	}
	h := &hunt{marks: inJSON(look), whole: true}
	h.records(homes)
	for _, c := range h.caught {
		where := c.where
		for _, n := range look {
			if strings.Contains(where, n.value) {
				where = "(a record whose name holds the value of " + n.name + ")"
				break
			}
		}
		for _, name := range c.names {
			found = append(found, place{where, 0, "the value of " + name + " from .env, " + keptBy + c.tool + ". Put a new key in .env", true})
		}
	}
	return found, h.missed
}

// keptBy is a part of the text about copies that ruvrel cannot take back.
const keptBy = "kept by "

func (h *hunt) walk(root, shown, tool string, skip func(rel string, d fs.DirEntry) bool) {
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			h.missed++
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if skip != nil && skip(rel, d) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			name := filepath.ToSlash(filepath.Join(shown, rel))
			h.search(path, name, tool)
		}
		return nil
	})
}

// trap looks for the invented values of the decoy in the project and in what
// AI tools stored. It needs no password: the decoy is no secret.
func trap(args []string, out, errOut io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(errOut, "ruvrel: type it like this: ruvrel trap")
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
	if !p.isOn() {
		return fail(p.notOn(". Type: ruvrel on"))
	}
	decoy, _, err := p.readEnv()
	if err != nil {
		return fail(err)
	}
	marks, old := marksOf(decoy)
	if len(marks) == 0 {
		if old {
			return fail(errors.New("this decoy was made by an older ruvrel and cannot be traced. Type: ruvrel off, then ruvrel on"))
		}
		return fail(errors.New(".env has no value of a decoy in it"))
	}

	h := &hunt{marks: marks}
	h.walk(p.dir, "", "", func(rel string, d fs.DirEntry) bool {
		if d.IsDir() && (rel == ".git" || slices.Contains(skipFolders, d.Name())) {
			h.skipped++
			return true
		}
		return rel == envName || rel == spareName
	})
	homes := containerHomes(os.Getenv("PREFIX"))
	homes[p.home] = "~"
	h.records(homes)

	looked := "this project"
	if len(h.tools) > 0 {
		looked += " and the records of " + strings.Join(h.tools, ", ")
	}
	fmt.Fprintf(out, "Looked in %s: %s.\n", looked, plural(h.files, "file"))
	if h.missed > 0 {
		fmt.Fprintf(out, "Not read: %s.\n", plural(h.missed, "file"))
	}
	if h.skipped > 0 {
		fmt.Fprintf(out, "Not opened: %s of Git or of installed packages.\n", plural(h.skipped, "folder"))
	}
	if len(h.caught) == 0 {
		fmt.Fprintln(out, "\nResult: no value of the decoy was found there.")
		fmt.Fprintln(out, "This does not prove that nobody read it.")
		return exitOK
	}
	fmt.Fprintln(out, "\nThe decoy was copied to")
	for i, c := range h.caught {
		if i == 50 {
			fmt.Fprintf(out, "  and %s more\n", plural(len(h.caught)-i, "file"))
			break
		}
		tool := c.tool
		if tool == "" {
			tool = "this project"
		}
		fmt.Fprintf(out, "  %s: %s\n    %s\n", tool, strings.Join(c.names, ", "), printable(c.where))
	}
	fmt.Fprintf(out, "\nResult: %s with invented values of this .env.\n", plural(len(h.caught), "file"))
	fmt.Fprintln(out, "Without ruvrel, the real values could be there. ruvrel check looks for the real ones.")
	return exitNotOK
}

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
	"slices"
	"strings"
)

// aiRecords are the places where AI tools keep their conversations on this
// device, below the home folder.
var aiRecords = []struct{ tool, path string }{
	{"Claude Code", ".claude/projects"},
	{"Claude Code", ".claude/history.jsonl"},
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
	buf := make([]byte, longest+1<<18)
	kept := 0
	for {
		n, err := io.ReadFull(f, buf[kept:])
		data := buf[:kept+n]
		for _, m := range h.marks {
			if !slices.Contains(names, m.name) && bytes.Contains(data, []byte(m.value)) {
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
	for home, name := range homes {
		for _, r := range aiRecords {
			root := filepath.Join(home, filepath.FromSlash(r.path))
			root, err := filepath.EvalSymlinks(root)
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

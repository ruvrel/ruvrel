//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReport(t *testing.T) {
	b := newBox(t)
	b.file("node_modules/x", "")
	b.file("a.js", keyValue)
	b.file("b<img src=x>.js", `password = "aB3dE5fG7hJ9kL1"`)
	b.file(".env.local", "OTHER_TOKEN=q8W3e5R7t9Y1u3I5\n")
	out := b.must("report")
	page := b.read(reportName)
	contains(t, out, reportName, "no value of a secret")
	contains(t, page, "can read secrets", "<b>OFF</b>", "<code>API_KEY</code>", "<code>a.js:1</code>", "the value of API_KEY",
		".env.local", "b&lt;img src=x&gt;.js", "looks like", "Not checked", "not signed")
	for _, bad := range []string{mark, keyValue, "aB3dE5fG7hJ9kL1", "q8W3e5R7t9Y1u3I5", "<img", b.dir, b.home} {
		if strings.Contains(out+page, bad) {
			t.Errorf("the report holds %q", bad)
		}
	}
	if i, _ := os.Stat(filepath.Join(b.dir, reportName)); i.Mode() != 0o600 {
		t.Error("other users can read the report")
	}
	b.whole()

	os.Remove(filepath.Join(b.dir, "a.js"))
	os.Remove(filepath.Join(b.dir, "b<img src=x>.js"))
	os.Remove(filepath.Join(b.dir, ".env.local"))
	b.file(".gitignore", ".env*\n")
	b.must("on")
	b.must("report") // an older report is replaced
	page = b.read(reportName)
	contains(t, page, "No readable secret was found", "<b>ON</b>", "invented values", "<code>API_KEY</code>")
	if strings.Contains(page, mark) {
		t.Error("the report holds a real value while ruvrel is on")
	}
	b.must("off")
	b.whole()
}

func TestReportKeepsOtherFiles(t *testing.T) {
	b := newBox(t)
	b.file(reportName, "my own notes")
	if _, _, code := b.ruvrel("report"); code != exitNotOK || b.read(reportName) != "my own notes" {
		t.Error("a file that ruvrel did not make was replaced")
	}
	os.Remove(filepath.Join(b.dir, reportName))
	target := filepath.Join(b.home, "target")
	os.WriteFile(target, []byte(reportStart+"x"), 0o600)
	os.Symlink(target, filepath.Join(b.dir, reportName))
	if _, _, code := b.ruvrel("report"); code != exitNotOK {
		t.Error("a link was followed")
	}
	if _, _, code := b.ruvrel("report", "x"); code != exitBadUse {
		t.Error("an extra word was accepted")
	}
}

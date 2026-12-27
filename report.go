//go:build linux || darwin || windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	reportName  = "ruvrel-report.html"
	reportStart = "<!DOCTYPE html>\n<!-- ruvrel report -->\n"
	reportRows  = 200
)

// report writes what check finds as one page that can be sent to somebody
// else. Like check it never holds a value, only names and places.
func report(args []string, out, errOut io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(errOut, "ruvrel: type it like this: ruvrel report")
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
	path := filepath.Join(p.dir, reportName)
	// Only an older report may be replaced, never somebody's own file.
	if info, err := os.Lstat(path); err == nil {
		old, err := os.ReadFile(path)
		if err != nil || !info.Mode().IsRegular() || !bytes.HasPrefix(old, []byte(reportStart)) {
			return fail(errors.New(reportName + " exists already and ruvrel did not make it. Rename it first"))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail(errors.New("cannot read this folder"))
	}
	f, err := inspect(p, func(text string) { fmt.Fprintln(errOut, text) })
	if err != nil {
		return fail(err)
	}
	if err := writeFile(path, f.page(time.Now(), aiRunning()), 0o600); err != nil {
		return fail(errors.New("cannot write " + reportName))
	}
	fmt.Fprintf(out, "ruvrel: the report is in %s. Open it in a browser.\n", reportName)
	fmt.Fprintln(out, "ruvrel: it has no value of a secret, but it has names of files and variables. Read it before you send it.")
	return exitOK
}

// advice says what to do about one place.
func (x place) advice() string {
	switch {
	case x.file == envName:
		return "Type ruvrel on again, or ruvrel off to see what changed."
	case strings.HasPrefix(x.file, "running program"):
		return "Close that program. If it is an AI tool or a program you do not know, replace the secret with a new one."
	case strings.Contains(x.what, " from .env, "+keptBy):
		return "Deleting it is not enough: it was read or sent before. Make a new key at the service, put it in .env, and switch the old one off."
	case strings.HasPrefix(x.what, "looks like"):
		return "Look at it. If it is a real secret, move it to .env, then replace it with a new one."
	case strings.HasPrefix(x.what, "another env file"):
		return "Move its secrets to the main .env, or out of this folder."
	case x.what == "the name itself":
		return "Rename the file, then replace the secret with a new one."
	}
	return "Remove the value from there, then replace it with a new one."
}

func (f *findings) page(now time.Time, open []string) []byte {
	var b strings.Builder
	esc := html.EscapeString
	put := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	list := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		put("<h2>%s</h2>\n<ul>\n", esc(title))
		for _, x := range items {
			put("<li>%s</li>\n", esc(x))
		}
		put("</ul>\n")
	}

	sure, maybe := f.scan.sure(), len(f.scan.places)-f.scan.sure()
	exposed := sure
	if !f.on {
		exposed += f.hidden
	}
	class, verdict := "good", "No readable secret was found."
	switch {
	case exposed > 0:
		class, verdict = "bad", "An AI tool that runs in this folder can read secrets."
	case maybe > 0 || len(f.notes) > 0:
		class, verdict = "look", "Some points need a look."
	}

	put("%s", reportStart)
	put(`<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Secret exposure report</title><style>
body{font:16px/1.6 system-ui,sans-serif;color:#1d1216;background:#fff;max-width:820px;margin:0 auto;padding:32px 20px}
h1{font-size:1.9rem;line-height:1.2;margin:0}h2{font-size:1.15rem;margin:32px 0 8px}.by{color:#6b565c;margin:4px 0 24px}
.box{border-radius:14px;padding:18px 22px;font-size:1.2rem;font-weight:600}.bad{background:#fbe6e6;color:#8a1020}.look{background:#fdf3dc;color:#6e4a00}.good{background:#e4f5e8;color:#145c2a}
.n{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}.n div{flex:1 1 150px;border:1px solid #e6dadd;border-radius:14px;padding:12px 16px}.n b{display:block;font-size:1.7rem}
.item{border:1px solid #e6dadd;border-radius:12px;padding:12px 16px;margin:8px 0;break-inside:avoid}code{font:600 .95rem ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.item p{margin:2px 0}.do{color:#6b565c}li{overflow-wrap:anywhere}footer{margin-top:36px;padding-top:16px;border-top:1px solid #e6dadd;color:#6b565c;font-size:.9rem}
</style></head><body>
`)
	put("<h1>Secret exposure report</h1>\n<p class=\"by\">%s, Ruvrel %s</p>\n", esc(now.UTC().Format("2 January 2006, 15:04 UTC")), esc(version))
	put("<div class=\"box %s\">%s</div>\n", class, esc(verdict))
	state := "OFF"
	if f.on {
		state = "ON"
	}
	put("<div class=\"n\"><div><b>%s</b>protection</div><div><b>%d</b>values in .env</div><div><b>%d</b>other places with a secret</div><div><b>%d</b>places to look at</div></div>\n",
		state, f.hidden, sure, maybe)

	put("<h2>The .env file</h2>\n")
	switch {
	case !f.hasEnv:
		put("<p>There is no .env in this folder.</p>\n")
	case f.hidden == 0:
		put("<p>It has no value to hide.</p>\n")
	default:
		if f.on {
			put("<p>The real file is encrypted. Programs that read .env find invented values for these names:</p>\n")
		} else {
			put("<p>Every program that you start here can read these values. <code>ruvrel on</code> hides them:</p>\n")
		}
		put("<p>")
		for i, name := range f.names {
			if i > 0 {
				put(", ")
			}
			put("<code>%s</code>", esc(printable(name)))
		}
		put("</p>\n")
	}
	if f.hasEnv && !f.on && openToOthers(f.mode) {
		put("<p>Other users of this device can open the file too.</p>\n")
	}

	for _, part := range []struct {
		title string
		sure  bool
	}{{"Secrets outside .env", true}, {"Places to look at", false}} {
		n := 0
		for _, x := range f.scan.places {
			if x.sure != part.sure {
				continue
			}
			if n++; n == 1 {
				put("<h2>%s</h2>\n", part.title)
			}
			if n <= reportRows {
				put("<div class=\"item\"><p><code>%s</code></p><p>%s</p><p class=\"do\">%s</p></div>\n", esc(x.where()), esc(x.what), esc(x.advice()))
			}
		}
		if n > reportRows {
			put("<p>And %d more.</p>\n", n-reportRows)
		}
	}
	list("Git", f.notes)
	list("AI tools that were open during this check", open)
	list("Not checked", f.missing)
	put("<footer><p>Read %s on this device. Nothing was sent anywhere. No value of a secret is in this report.</p>\n", esc(plural(f.scan.files, "other file")))
	put("<p>This report shows what was readable at that moment. It does not show what an AI tool has read before, and it is not a full security audit. It is not signed: anyone can edit it.</p></footer>\n</body></html>\n")
	return []byte(b.String())
}

//go:build linux || darwin || windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// receipt describes one ruvrel on, run or off. It holds no secret and nothing
// computed from one: a hash of the real .env would let someone test guesses.
type receipt struct {
	Number    int       `json:"number"`
	Version   string    `json:"version"`
	Time      time.Time `json:"time"`
	Action    string    `json:"action"`            // on, run or off
	Program   string    `json:"program,omitempty"` // name only, never its arguments
	Hidden    int       `json:"hidden_values"`
	Maybe     int       `json:"places_that_looked_like_a_secret"`
	Unchecked int       `json:"items_not_checked"`
	Decoy     string    `json:"decoy_sha256"` // of the file every program can read
	Edited    bool      `json:"decoy_edited"`
	Previous  string    `json:"previous_sha256"` // links the receipts together
}

// entry is one stored line. Hash and signature cover the exact bytes of the
// receipt.
type entry struct {
	Hash      string          `json:"sha256"`
	Signature []byte          `json:"signature"`
	Receipt   json.RawMessage `json:"receipt"`
}

var keepReceipts = 1000 // the tests lower it

var plainProgram = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$`)

// programName leaves out a name that is unusual or that is itself a secret.
func programName(command string, m *Mirage) string {
	name := filepath.Base(command)
	if !plainProgram.MatchString(name) {
		return "(not shown)"
	}
	for _, s := range m.secrets {
		if name == s.value {
			return "(not shown)"
		}
	}
	return name
}

func (p *project) receipts() string { return filepath.Join(p.state, "receipts") }

var errReceipts = errors.New("the receipts were changed or damaged after they were written")

// readReceipts returns the stored receipts after checking every hash,
// signature and link.
func (p *project) readReceipts(public []byte) ([][]byte, []receipt, error) {
	data, err := os.ReadFile(p.receipts())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, errors.New("cannot read the receipts")
	}
	var lines [][]byte
	var list []receipt
	previous := ""
	for i, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		var e entry
		var r receipt
		if json.Unmarshal(line, &e) != nil || json.Unmarshal(e.Receipt, &r) != nil || hash(e.Receipt) != e.Hash ||
			!signed(public, e.Receipt, e.Signature) {
			return nil, nil, errReceipts
		}
		// The first line may follow receipts that were dropped for age.
		if i > 0 && (r.Previous != previous || r.Number != list[i-1].Number+1) {
			return nil, nil, errReceipts
		}
		previous = e.Hash
		lines = append(lines, line)
		list = append(list, r)
	}
	return lines, list, nil
}

// addReceipt stores a receipt after the older ones. Damaged receipts are set
// aside, never deleted and never continued.
func (p *project) addReceipt(r receipt, k *keys) error {
	if k.foreign {
		return errors.New("signed by another key")
	}
	if err := os.MkdirAll(p.state, 0o700); err != nil {
		return err
	}
	lines, list, err := p.readReceipts(k.sign.Public().(ed25519.PublicKey))
	if errors.Is(err, errReceipts) {
		aside := freeName(p.state, "receipts-damaged")
		if err := os.Rename(p.receipts(), filepath.Join(p.state, aside)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	r.Version, r.Time = version, time.Now().UTC().Truncate(time.Second)
	r.Number, r.Previous = 1, ""
	if n := len(list); n > 0 {
		r.Number, r.Previous = list[n-1].Number+1, hash(rawReceipt(lines[n-1]))
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	line, err := json.Marshal(entry{hash(raw), k.signature(raw), raw})
	if err != nil {
		return err
	}
	lines = append(lines, line)
	if len(lines) > keepReceipts {
		lines = lines[len(lines)-keepReceipts:]
	}
	return writeFile(p.receipts(), append(bytes.Join(lines, []byte("\n")), '\n'), 0o600)
}

func rawReceipt(line []byte) []byte {
	var e entry
	json.Unmarshal(line, &e)
	return e.Receipt
}

// showReceipt prints the last receipt of this folder.
func showReceipt(args []string, out, errOut io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(errOut, "ruvrel: type it like this: ruvrel receipt")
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
	key, err := p.readKeyFile()
	if err != nil {
		return fail(err)
	}
	if key == nil {
		return fail(errors.New("there is no receipt in this folder yet"))
	}
	lines, list, err := p.readReceipts(key.Public)
	if err != nil {
		return fail(err)
	}
	if len(list) == 0 {
		return fail(errors.New("there is no receipt in this folder yet"))
	}
	r := list[len(list)-1]
	const day = "2006-01-02 15:04:05 -07:00"

	row := func(name, format string, a ...any) {
		fmt.Fprintf(out, "  %-12s %s\n", name, fmt.Sprintf(format, a...))
	}
	fmt.Fprintf(out, "Ruvrel receipt %d\n\n", r.Number)
	row("Time", "%s", r.Time.Local().Format(day))
	switch r.Action {
	case "on":
		row("Action", "ruvrel on: %s hidden in .env", plural(r.Hidden, "value"))
		row("Hidden copy", "encrypted with your password")
	case "run":
		row("Action", "ruvrel run: %s got the real values", r.Program)
	case "off":
		row("Action", "ruvrel off: the real .env is back, the same as before")
	default:
		row("Action", "made by an older ruvrel")
	}
	if r.Maybe > 0 {
		row("Warning", "%s in other files looked like a secret", plural(r.Maybe, "place"))
	}
	if r.Unchecked > 0 {
		row("Not checked", "%s", plural(r.Unchecked, "item"))
	}
	if r.Edited {
		row("", "the decoy was edited while ruvrel was on")
	}
	fmt.Fprintln(out)
	row("Decoy", "%s", r.Decoy)
	row("Receipt", "%s", hash(rawReceipt(lines[len(lines)-1])))
	row("Signed by", "%s", fingerprint(key.Public))
	fmt.Fprint(out, `
This receipt has no secret in it. It shows what ruvrel did. It does
not prove that nothing leaked. "Signed by" must be the same code you
saw when you chose your password.
`)
	return exitOK
}

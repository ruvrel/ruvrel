//go:build linux || darwin || windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

const (
	envName    = ".env"
	changedEnv = ".env.ruvrel-changed"
	tempName   = ".ruvrel-tmp-"
)

// project is the folder the command was typed in.
type project struct {
	dir   string
	info  os.FileInfo // to notice if the folder is swapped for another one
	home  string
	store string // ruvrel's own folder, outside the project
	state string // the part of it that belongs to this project
	lock  *os.File
}

// hidden is everything needed to bring .env back. It is encrypted on disk as
// long as ruvrel is on.
type hidden struct {
	Mode  os.FileMode `json:"mode"`
	Real  []byte      `json:"real"`
	Decoy string      `json:"decoy_sha256"`
}

func hash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// protectMemory is replaced in the tests, which may run in proot.
var protectMemory = closeMemory

// openProject finds the folder and takes its lock, so two ruvrel commands never
// work on the same .env at once.
func openProject() (*project, error) {
	if err := protectMemory(); err != nil {
		return nil, err
	}
	dir, err := os.Getwd()
	if err != nil {
		return nil, errors.New("cannot read this folder")
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return nil, errors.New("cannot read this folder")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, errors.New("cannot read this folder")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, errors.New("cannot find your home folder")
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		return nil, errors.New("cannot find your home folder")
	}
	store := filepath.Join(home, ".ruvrel")
	if rel, err := filepath.Rel(dir, store); err != nil || !strings.HasPrefix(rel, "..") {
		return nil, errors.New("this folder contains ruvrel's own storage. Use a project folder")
	}
	p := &project{dir: dir, info: info, home: home, store: store,
		state: filepath.Join(store, hash([]byte(dir))[:32])}
	if err := os.MkdirAll(p.state, 0o700); err != nil {
		return nil, errors.New("cannot create ruvrel's storage folder")
	}
	p.lock, err = os.OpenFile(filepath.Join(p.state, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, errors.New("cannot create the lock file")
	}
	if err := lockFile(p.lock, false); err != nil {
		p.lock.Close()
		return nil, errors.New("another ruvrel is busy in this folder")
	}
	return p, nil
}

func (p *project) close() { p.lock.Close() }

func (p *project) env() string { return filepath.Join(p.dir, envName) }

func (p *project) hiddenPath() string { return filepath.Join(p.state, "hidden") }

// stored reports whether ruvrel's own folder has a hidden copy.
func (p *project) stored() bool {
	_, err := os.Lstat(p.hiddenPath())
	return !errors.Is(err, os.ErrNotExist)
}

// isOn reports whether the real .env of this folder is hidden.
func (p *project) isOn() bool { return p.stored() || p.readSpare() != nil }

// sweep deletes half-written files left by a ruvrel that was killed. In the
// project they can hold real values. The lock makes this safe: no other ruvrel
// is working here.
func (p *project) sweep() error {
	for _, dir := range []string{p.dir, p.state} {
		files, err := os.ReadDir(dir)
		if err != nil {
			return errors.New("cannot read this folder")
		}
		for _, f := range files {
			if strings.HasPrefix(f.Name(), tempName) && f.Type().IsRegular() {
				if os.Remove(filepath.Join(dir, f.Name())) != nil {
					return errors.New("cannot delete an old temporary file")
				}
			}
		}
	}
	return nil
}

// readEnv accepts only an ordinary file that has no second name elsewhere.
func (p *project) readEnv() ([]byte, os.FileMode, error) {
	info, err := os.Lstat(p.env())
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, errors.New("there is no .env in this folder")
	}
	if err != nil {
		return nil, 0, errors.New("cannot read .env")
	}
	if !info.Mode().IsRegular() {
		return nil, 0, errors.New(".env is a link or a folder, not an ordinary file")
	}
	if !oneName(p.env(), info) {
		return nil, 0, errors.New(".env has a second name elsewhere (hard link)")
	}
	if info.Size() > maxEnvSize {
		return nil, 0, errors.New(".env is larger than 1 MB")
	}
	b, err := os.ReadFile(p.env())
	if err != nil {
		return nil, 0, errors.New("cannot read .env")
	}
	return b, info.Mode().Perm(), nil
}

// privateMode is the most that .env may allow: its owner reads and writes it.
const privateMode = 0o600

// writeFile replaces a file in one step: it is either the old one or the
// complete new one, even if the phone turns off.
func writeFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, tempName+"*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = ownerOnly(tmp.Name()); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err == nil {
		beforeReplace(path)
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return err
	}
	syncDir(dir)
	got, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		return errors.New("the written file is different")
	}
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

func (p *project) label() string { return "ruvrel hidden .env 1\x00" + p.dir }

// keep stores the encrypted copy and opens it again to be sure it works.
func (p *project) keep(h *hidden, k *keys) error {
	const why = "cannot store the hidden copy"
	plain, err := json.Marshal(h)
	if err != nil {
		return errors.New(why)
	}
	defer clear(plain)
	box, err := seal(k.file, plain, p.label())
	if err != nil {
		return errors.New(why)
	}
	if err := os.MkdirAll(p.state, 0o700); err != nil {
		return errors.New(why)
	}
	if err := writeFile(p.hiddenPath(), box, 0o600); err != nil {
		return errors.New(why)
	}
	again, err := p.load(k)
	if err != nil || !bytes.Equal(again.Real, h.Real) {
		return errors.New(why)
	}
	clear(again.Real)
	return nil
}

func (p *project) load(k *keys) (*hidden, error) {
	damaged := errors.New("the hidden copy is damaged. Nothing was changed. Do not delete the folder " + p.state)
	box, err := os.ReadFile(p.hiddenPath())
	if err != nil {
		return nil, damaged
	}
	plain, err := unseal(k.file, box, p.label())
	if err != nil {
		return nil, damaged
	}
	defer clear(plain)
	h := new(hidden)
	if json.Unmarshal(plain, h) != nil {
		return nil, damaged
	}
	return h, nil
}

// bringBack returns the real file. The encrypted copy is deleted last, after
// the returned file was read again and found equal. When it cannot return the
// file, it makes sure the encrypted copy is still good. changed names the file
// that keeps a decoy the command edited.
func (p *project) bringBack(h *hidden, k *keys) (changed string, err error) {
	defer func() {
		if err == nil {
			return
		}
		if k.foreign {
			err = errors.New(err.Error() + ". The real .env is still safe, encrypted, in " + spareName + ". Fix the problem, then type: ruvrel off")
			return
		}
		if again, e := p.load(k); e == nil && bytes.Equal(again.Real, h.Real) {
			clear(again.Real)
		} else if p.keep(h, k) != nil {
			err = errors.New(err.Error() + ". The hidden copy is missing too, and could not be stored again")
			return
		}
		err = errors.New(err.Error() + ". The real .env is still safe, encrypted. Fix the problem, then type: ruvrel off")
	}()

	now, err := os.Stat(p.dir)
	if err != nil || !os.SameFile(now, p.info) {
		return "", errors.New("the project folder was moved or replaced")
	}
	// If the command edited the decoy, keep its version for the user.
	if info, err := os.Lstat(p.env()); err == nil && info.Mode().IsRegular() {
		cur, err := os.ReadFile(p.env())
		if err != nil {
			return "", errors.New("cannot read the current .env")
		}
		if hash(cur) != h.Decoy && !bytes.Equal(cur, h.Real) {
			changed = freeName(p.dir, changedEnv)
			if err := writeFile(filepath.Join(p.dir, changed), cur, 0o600); err != nil {
				return "", errors.New("cannot save the changed .env")
			}
		}
	}
	// Renaming over a link replaces the link and never follows it.
	if err := writeFile(p.env(), h.Real, h.Mode); err != nil {
		return "", errors.New("cannot put the real .env back")
	}
	// A copy that cannot be deleted is only encrypted data.
	os.Remove(p.hiddenPath())
	if p.readSpare() != nil {
		os.Remove(filepath.Join(p.dir, spareName))
	}
	return changed, nil
}

// freeName avoids writing over a file saved by an earlier run.
func freeName(dir, name string) string {
	try := name
	for n := 2; ; n++ {
		if _, err := os.Lstat(filepath.Join(dir, try)); errors.Is(err, os.ErrNotExist) {
			return try
		}
		try = fmt.Sprintf("%s-%d", name, n)
	}
}

// urlPassword returns the password inside scheme://user:password@host.
func urlPassword(s string) string {
	_, rest, ok := strings.Cut(s, "://")
	if !ok {
		return ""
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return ""
	}
	_, pass, _ := strings.Cut(rest[:at], ":")
	return pass
}

// outside adds what can be read without opening the project folder.
func (p *project) outside(s *scan, m *Mirage) {
	look, _ := needles(m)
	homes := containerHomes(os.Getenv("PREFIX"))
	homes[p.home] = "~"
	for home, name := range homes {
		found, large := personalLeaks(home, name, look)
		s.large += large
		s.places = append(s.places, found...)
	}
	kept, missed := recordLeaks(homes, look)
	s.places = append(s.places, kept...)
	s.records = missed
	s.places = append(s.places, runningLeaks(p.env(), look)...)
	git := gitFolder(p.dir)
	if git == "" {
		return
	}
	s.git = gitPartly
	if m == nil {
		return
	}
	g := searchGit(git, look)
	for _, x := range m.secrets {
		if g.found[x.name] {
			s.places = append(s.places, place{".git", 0, "the value of " + x.name + " from .env, " + keptBy + "Git. Put a new key in .env", true})
		}
	}
	if g.oldEnv && s.simple > 0 && len(g.found) == 0 {
		s.places = append(s.places, place{".git", 0, "looks like Git keeps an old .env. " + plural(s.simple, "value") + " of .env could not be searched for in it", false})
	}
	if !g.missed {
		s.git = gitRead
	}
}

// folderPath holds the name of the project folder in clear text, so that a
// project that was moved or renamed can still be told where its .env is.
func (p *project) folderPath() string { return filepath.Join(p.state, "folder") }

// notOn explains why there is no hidden copy for this folder. A renamed
// project still has the decoy, and its real .env waits under the old name.
func (p *project) notOn(hint string) error {
	files, _ := filepath.Glob(filepath.Join(p.store, "*", "folder"))
	for _, f := range files {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(f), "hidden")); err != nil {
			continue
		}
		old, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if _, err := os.Stat(string(old)); errors.Is(err, os.ErrNotExist) {
			return errors.New("ruvrel is not on in this folder. If you renamed or moved it, give it back its old name first: " + printable(string(old)))
		}
	}
	return errors.New("ruvrel is not on in this folder" + hint)
}

// What .env is while ruvrel is on.
const (
	isDecoy   = iota
	isReal    // ruvrel was cut off before the decoy was in place
	isMissing // deleted
	isEdited
)

func (p *project) current(h *hidden) (int, error) {
	info, err := os.Lstat(p.env())
	if errors.Is(err, os.ErrNotExist) {
		return isMissing, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return isEdited, nil
	}
	b, err := os.ReadFile(p.env())
	switch {
	case err != nil:
		return 0, errors.New("cannot read .env")
	case hash(b) == h.Decoy:
		return isDecoy, nil
	case bytes.Equal(b, h.Real):
		return isReal, nil
	}
	return isEdited, nil
}

// unlockHidden asks for the password and opens the hidden copy. When the one in
// ruvrel's folder is gone or damaged, the one in the project takes its place.
func (p *project) unlockHidden(say func(string)) (*hidden, *keys, error) {
	spare := p.readSpare()
	mine, keyErr := p.readKeyFile()
	f, foreign := mine, false
	if mine == nil && spare != nil {
		f = &spare.Key
	} else if mine != nil && spare != nil && !p.stored() && !bytes.Equal(mine.Public, spare.Key.Public) {
		f, foreign = &spare.Key, true
	}
	if f == nil {
		if keyErr == nil {
			keyErr = errors.New("the key file is gone. Nothing was changed. Do not delete the folder " + p.state)
		}
		return nil, nil, keyErr
	}
	files := []*keyFile{f}
	if f == mine && spare != nil && !bytes.Equal(mine.Box, spare.Key.Box) {
		files = append(files, &spare.Key) // the key file here may have been changed
	}
	main, used, err := askMain("ruvrel password: ", say, files...)
	if err != nil {
		return nil, nil, err
	}
	defer clear(main)
	k, err := used.derive(main)
	if err != nil {
		return nil, nil, err
	}
	h, err := p.load(k)
	if used != f {
		foreign = !bytes.Equal(used.Public, f.Public)
		if err == nil && foreign && !p.keyInUse(f) && p.setKeyAside() == nil && p.storeKeyFile(nil, used) == nil {
			say("ruvrel: the key file in ruvrel's own folder was changed by another program. The right one is back.")
			foreign = false
		} else {
			say("ruvrel: this password opens the key in this project (" + spareName + "), not the one in ruvrel's own folder.")
		}
	}
	k.foreign = foreign
	if err == nil && mine != nil {
		return h, k, nil
	}
	if err != nil {
		if spare != nil {
			h = spare.open(k)
		}
		if h == nil {
			k.wipe()
			return nil, nil, err
		}
	}
	if mine == nil && !p.keyKnown(k) {
		// The project may come from somebody else, who then knows this key.
		k.foreign = true
		say("ruvrel: this project was opened with the key it brought along (" + spareName + "). That key is not used for anything else.\n" +
			"ruvrel: if this project is yours: after ruvrel off, ruvrel on gives it a new key of this device.")
		return h, k, nil
	}
	say("ruvrel: the copy in ruvrel's own folder was missing or damaged. The one in this project (" + spareName + ") is good.")
	if foreign {
		return h, k, nil
	}
	if mine == nil {
		if keyErr != nil { // damaged: set aside, not deleted
			p.setKeyAside()
		}
		err = p.storeKeyFile(nil, f)
	} else {
		err = nil
	}
	if err == nil {
		err = writeFile(p.folderPath(), []byte(p.dir), 0o600)
	}
	if err == nil {
		err = p.keep(h, k)
	}
	if err != nil {
		say("ruvrel: the copy in ruvrel's own folder could not be repaired.")
	} else {
		p.forgetOldPlace(h, k)
	}
	return h, k, nil
}

// holdSignals keeps Ctrl-C and a closed terminal from ending ruvrel between two
// steps that belong together.
func holdSignals() (release func()) {
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	return func() { signal.Stop(signals) }
}

// turnOn hides the real .env and leaves the decoy in its place until ruvrel off.
func turnOn(args []string, out, errOut io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(errOut, "ruvrel: type it like this: ruvrel on")
		return exitBadUse
	}
	say := func(text string) { fmt.Fprintln(errOut, text) }
	stop := func(err error) int {
		fmt.Fprintf(errOut, "ruvrel: %s.\nruvrel: your .env is NOT protected.\n", err)
		return exitNotOK
	}
	if err := checkRoot(); err != nil {
		return stop(err)
	}
	p, err := openProject()
	if err != nil {
		return stop(err)
	}
	defer p.close()
	if err := p.sweep(); err != nil {
		return stop(err)
	}
	if p.isOn() {
		return p.onAgain(out, errOut)
	}
	real, mode, err := p.readEnv()
	if err != nil {
		return stop(err)
	}
	m, err := makeMirage(real)
	if err != nil {
		return stop(err)
	}
	if m.onlyDecoys() {
		return stop(errors.New("this .env is already a decoy, and its real one is not here. " + p.notOn("").Error()))
	}
	if m.Hidden == 0 {
		return stop(errors.New(".env has no value to hide"))
	}
	if _, err := os.Lstat(filepath.Join(p.dir, spareName)); !errors.Is(err, os.ErrNotExist) {
		return stop(errors.New("there is already a file named " + spareName + ", and it is not a good copy. Move it away first"))
	}
	if err := spareStaysHome(p.dir); err != nil {
		return stop(err)
	}
	open := openToOthers(mode)
	if mode, err = makePrivate(p.env(), mode); err != nil {
		return stop(err)
	}
	if open {
		say("ruvrel: other users of this device could open .env. Now only you can (600).")
	}

	// Hiding .env is no use while the same secret lies somewhere else.
	s, err := scanProject(p.dir, m)
	if err != nil {
		return stop(err)
	}
	p.outside(s, m)
	if n := s.sure(); n > 0 {
		return stop(errors.New(plural(n, "other place") + " would show a secret. Type: ruvrel check"))
	}
	if n := len(s.places); n > 0 {
		fmt.Fprintf(errOut, "ruvrel: warning: %s may show a secret. Type: ruvrel check\n", plural(n, "other place"))
	}

	if s.git == gitPartly {
		say("ruvrel: warning: not everything that Git keeps could be looked at. If .env was ever in Git, change its keys.")
	}
	if s.records > 0 {
		say("ruvrel: warning: " + plural(s.records, "record") + " of AI tools could not be read.")
	}

	k, err := p.unlock(say)
	if err != nil {
		return stop(err)
	}
	defer k.wipe()
	// The file may have been edited while the password was typed.
	if again, againMode, err := p.readEnv(); err != nil || !bytes.Equal(again, real) || againMode != mode {
		return stop(errors.New(".env changed a moment ago. Try again"))
	}

	defer holdSignals()()
	h := &hidden{Mode: mode, Real: real, Decoy: hash(m.Decoy)}
	if err := writeFile(p.folderPath(), []byte(p.dir), 0o600); err != nil {
		return stop(errors.New("cannot write in ruvrel's storage folder"))
	}
	if err := p.keep(h, k); err != nil {
		os.Remove(p.hiddenPath())
		return stop(err)
	}
	f, err := p.readKeyFile()
	if err == nil && f != nil {
		err = p.keepSpare(h, f, k)
	}
	if err != nil {
		os.Remove(filepath.Join(p.dir, spareName))
		os.Remove(p.hiddenPath())
		return stop(err)
	}
	if err := writeFile(p.env(), m.Decoy, mode); err != nil {
		if _, e := p.bringBack(h, k); e != nil {
			return stop(e)
		}
		return stop(errors.New("cannot put the decoy in place"))
	}
	written := p.addReceipt(receipt{
		Action:    "on",
		Hidden:    m.Hidden,
		Maybe:     len(s.places),
		Unchecked: len(s.skipped) + s.links + s.large + s.closed + s.simple,
		Decoy:     h.Decoy,
	}, k)
	fmt.Fprintf(out, "ruvrel: on. %s hidden in .env. It stays like this until you type: ruvrel off\n", plural(m.Hidden, "value"))
	fmt.Fprintln(out, "ruvrel: to start your project with the real values: ruvrel run -- <command>")
	fmt.Fprintln(out, "ruvrel: do not delete "+spareName+". It is a second encrypted copy.")
	for _, x := range m.secrets {
		if carried(os.Environ(), x.value) {
			say("ruvrel: warning: this terminal itself holds a value of .env. Close it and open a new one.")
			break
		}
	}
	if open := aiRunning(); len(open) > 0 {
		say("ruvrel: " + strings.Join(open, ", ") + " was already open and may have read .env before. If so, change those keys.")
	}
	tellReceipt(errOut, written)
	return exitOK
}

// onlyDecoys is true when every hidden value was itself made by ruvrel. Hiding a
// decoy would look like protection while the real file is somewhere else.
func (m *Mirage) onlyDecoys() bool {
	for _, x := range m.secrets {
		if !madeByUs.MatchString(x.value) {
			return false
		}
	}
	return len(m.secrets) > 0
}

// onAgain is ruvrel on in a folder where it is on already.
func (p *project) onAgain(out, errOut io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(errOut, "ruvrel: %s.\n", err)
		return exitNotOK
	}
	h, k, err := p.unlockHidden(func(text string) { fmt.Fprintln(errOut, text) })
	if err != nil {
		return fail(err)
	}
	defer k.wipe()
	defer clear(h.Real)
	if k.foreign {
		return fail(errors.New("this project was hidden with another key than this device has. Type: ruvrel off, then: ruvrel on"))
	}
	if err := p.refreshSpare(h, k); err != nil {
		fmt.Fprintf(errOut, "ruvrel: warning: there is no good second copy: %s.\n", err)
	}
	state, err := p.current(h)
	if err != nil {
		return fail(err)
	}
	switch state {
	case isDecoy:
		fmt.Fprintln(out, "ruvrel: it is on already.")
		return exitOK
	case isEdited:
		return fail(errors.New("it is on already, but .env was edited since then, and new values in it are NOT hidden.\n" +
			"ruvrel: to hide them too: type ruvrel off, copy the new lines from " + changedEnv + " to .env, then type ruvrel on"))
	}
	m, err := makeMirage(h.Real)
	if err != nil {
		return fail(err)
	}
	defer holdSignals()()
	h.Decoy = hash(m.Decoy) // another version of ruvrel may make another decoy
	if err := p.keep(h, k); err != nil {
		return fail(err)
	}
	if err := p.refreshSpare(h, k); err != nil {
		fmt.Fprintf(errOut, "ruvrel: warning: there is no good second copy: %s.\n", err)
	}
	if err := writeFile(p.env(), m.Decoy, h.Mode); err != nil {
		return fail(errors.New("cannot put the decoy in place"))
	}
	fmt.Fprintln(out, "ruvrel: the decoy is in place again.")
	return exitOK
}

// turnOff puts the real .env back.
func turnOff(args []string, out, errOut io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(errOut, "ruvrel: type it like this: ruvrel off")
		return exitBadUse
	}
	say := func(text string) { fmt.Fprintln(errOut, text) }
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
		return fail(p.notOn(""))
	}
	if open := aiRunning(); len(open) > 0 {
		say("ruvrel: warning: " + strings.Join(open, ", ") + " is open now. After this it can read the real .env. To stop here, press Ctrl-C.")
	}
	h, k, err := p.unlockHidden(say)
	if err != nil {
		return fail(err)
	}
	defer k.wipe()
	defer clear(h.Real)
	defer holdSignals()()
	if err := p.sweep(); err != nil {
		return fail(err)
	}
	changed, err := p.bringBack(h, k)
	if err != nil {
		return fail(err)
	}
	written := p.addReceipt(receipt{Action: "off", Decoy: h.Decoy, Edited: changed != ""}, k)
	fmt.Fprintln(out, "ruvrel: off. Your real .env is back, and every program can read it.")
	if changed != "" {
		fmt.Fprintln(out, "ruvrel: the decoy was edited while ruvrel was on. That version is in "+changed)
	}
	if _, err := os.Lstat(filepath.Join(p.dir, spareName)); err == nil {
		fmt.Fprintln(out, "ruvrel: "+spareName+" was damaged by another program, so it was left as it is. You can delete it.")
	}
	tellReceipt(errOut, written)
	return exitOK
}

// run starts a command with the real values in its environment. .env itself
// stays the decoy, and nothing real is written to the disk.
func run(args []string, out, errOut io.Writer) int {
	if len(args) < 2 || args[0] != "--" {
		fmt.Fprintln(errOut, "ruvrel: type it like this: ruvrel run -- npm start")
		return exitBadUse
	}
	say := func(text string) { fmt.Fprintln(errOut, text) }
	stop := func(err error) int {
		fmt.Fprintf(errOut, "ruvrel: %s.\nruvrel: your command was not started.\n", err)
		return exitNotOK
	}
	if name := aiTool(args[1:]); name != "" {
		return stop(errors.New("ruvrel run gives the REAL values to a program, so it does not start " + name +
			". While ruvrel is on, start " + name + " without ruvrel: it sees only the decoy"))
	}
	path, err := exec.LookPath(args[1])
	if err == nil {
		path, err = filepath.Abs(path)
	}
	if err != nil {
		return stop(errors.New("that command was not found"))
	}
	if err := checkRoot(); err != nil {
		return stop(err)
	}
	p, err := openProject()
	if err != nil {
		return stop(err)
	}
	defer p.close()
	if !p.isOn() {
		return stop(p.notOn(". Type: ruvrel on"))
	}
	if err := p.sweep(); err != nil {
		return stop(err)
	}
	// The user sees who gets the values before typing the password.
	shown := "(name not shown)"
	if plainProgram.MatchString(filepath.Base(path)) {
		shown = filepath.Base(path)
	}
	say("ruvrel: this gives the real values to: " + shown)
	if open := aiRunning(); len(open) > 0 {
		say("ruvrel: warning: " + strings.Join(open, ", ") + " is open now and could try to read them from the running program.")
	}
	h, k, err := p.unlockHidden(say)
	if err != nil {
		return stop(err)
	}
	defer k.wipe()
	if !k.foreign {
		if err := p.refreshSpare(h, k); err != nil {
			say("ruvrel: warning: there is no good second copy: " + err.Error() + ".")
		}
	}
	m, err := makeMirage(h.Real)
	if err != nil {
		return stop(err)
	}
	state, err := p.current(h)
	if err != nil {
		return stop(err)
	}
	if state == isReal {
		return stop(errors.New("the real .env is open in this folder. Type: ruvrel on"))
	}
	if state == isEdited {
		say("ruvrel: warning: .env was edited after ruvrel on. New values in it are not hidden, and your project may read them.")
	}
	for _, x := range m.vars {
		if strings.Contains(x.value, "${") {
			say("ruvrel: note: " + x.name + " has ${...} inside. ruvrel passes it on as it is.")
		}
	}
	if err := p.addReceipt(receipt{Action: "run", Program: programName(path, m), Hidden: m.Hidden, Decoy: h.Decoy}, k); err != nil {
		tellReceipt(errOut, err)
	}
	k.wipe()
	clear(h.Real)
	p.close() // several programs of one project may run at once

	path, argv := command(path, args[1:])
	code, err := become(path, argv, realEnviron(os.Environ(), m))
	if err != nil {
		return stop(errors.New("that command could not start"))
	}
	return code
}

// realEnviron puts the values of .env in the environment. The usual .env
// readers never replace a variable that is already there, so these win over
// the decoy. For harmless ones, such as PORT, what the user typed wins.
func realEnviron(environ []string, m *Mirage) []string {
	// Windows does not tell Path from PATH.
	fold := func(name string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(name)
		}
		return name
	}
	values := map[string]string{}
	for _, x := range m.vars { // the last one counts, as in the usual readers
		values[fold(x.name)] = x.value
	}
	kept := map[string]bool{}
	for _, x := range m.vars {
		kept[fold(x.name)] = x.kept
	}
	var all []string
	for _, pair := range environ {
		name, _, _ := strings.Cut(pair, "=")
		name = fold(name)
		if _, ours := values[name]; ours {
			if !kept[name] {
				continue
			}
			delete(values, name)
		}
		all = append(all, pair)
	}
	for name, value := range values {
		all = append(all, name+"="+value)
	}
	return all
}

// command prepares the program. In Termux many programs begin with
// "#!/usr/bin/env", a path Android does not have. Termux corrects it only for
// programs started by its own tools, so its shell does the start.
func command(path string, args []string) (string, []string) {
	shell := filepath.Join(os.Getenv("PREFIX"), "bin", "sh")
	if os.Getenv("TERMUX_VERSION") != "" && filepath.IsAbs(shell) {
		if _, err := os.Stat(shell); err == nil {
			return shell, append([]string{"sh", "-c", `exec "$0" "$@"`, path}, args[1:]...)
		}
	}
	return path, args
}

// carried reports whether the environment holds a value of .env.
func carried(environ []string, value string) bool {
	if !searchable(value) {
		return false
	}
	for _, pair := range environ {
		if _, v, _ := strings.Cut(pair, "="); strings.Contains(v, value) {
			return true
		}
	}
	return false
}

func tellReceipt(w io.Writer, err error) {
	if err != nil {
		fmt.Fprintln(w, "ruvrel: the receipt could not be written, so this time there is none.")
		return
	}
	fmt.Fprintln(w, "ruvrel: to see the receipt, type: ruvrel receipt")
}

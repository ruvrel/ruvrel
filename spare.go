//go:build linux || darwin || windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// spareName is a second encrypted copy, inside the project. It carries its own
// key file, so it opens with the password or the backup code alone: also when
// ruvrel's folder was deleted, or the project was moved to another place.
const spareName = ".env.ruvrel"

const spareLabel = "ruvrel project copy 1"

type spareFile struct {
	About  string  `json:"about"`
	Format int     `json:"format"`
	Key    keyFile `json:"key"`
	Box    []byte  `json:"locked_env"`
}

const spareAbout = "The real .env, encrypted by ruvrel. Do not delete this file and do not send it to anyone. To get .env back, type: ruvrel off"

func parseSpare(data []byte) *spareFile {
	var s spareFile
	if json.Unmarshal(data, &s) != nil || s.Format != 1 || !s.Key.valid() || len(s.Box) == 0 {
		return nil
	}
	return &s
}

// readSpare returns nil when there is no usable copy in the project.
func (p *project) readSpare() *spareFile {
	file := filepath.Join(p.dir, spareName)
	if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	return parseSpare(data)
}

func (s *spareFile) open(k *keys) *hidden {
	plain, err := unseal(k.file, s.Box, spareLabel)
	if err != nil {
		return nil
	}
	defer clear(plain)
	h := new(hidden)
	if json.Unmarshal(plain, h) != nil {
		return nil
	}
	return h
}

func (p *project) keepSpare(h *hidden, f *keyFile, k *keys) error {
	why := errors.New("cannot store the second copy (" + spareName + ")")
	plain, err := json.Marshal(h)
	if err != nil {
		return why
	}
	defer clear(plain)
	box, err := seal(k.file, plain, spareLabel)
	if err != nil {
		return why
	}
	data, err := json.MarshalIndent(spareFile{spareAbout, 1, *f, box}, "", "  ")
	if err != nil {
		return why
	}
	if err := writeFile(filepath.Join(p.dir, spareName), append(data, '\n'), 0o600); err != nil {
		return why
	}
	s := p.readSpare()
	if s == nil {
		return why
	}
	again := s.open(k)
	if again == nil || !bytes.Equal(again.Real, h.Real) {
		return why
	}
	clear(again.Real)
	return nil
}

// refreshSpare repairs a copy that is missing or still has an old password.
func (p *project) refreshSpare(h *hidden, k *keys) error {
	f, err := p.readKeyFile()
	if err != nil || f == nil {
		return errors.New("cannot read the key file")
	}
	if s := p.readSpare(); s != nil && bytes.Equal(s.Key.Box, f.Box) && bytes.Equal(s.Key.Spare, f.Spare) {
		if again := s.open(k); again != nil && bytes.Equal(again.Real, h.Real) && again.Decoy == h.Decoy {
			clear(again.Real)
			return nil
		}
	}
	if err := spareStaysHome(p.dir); err != nil {
		return err
	}
	return p.keepSpare(h, f, k)
}

// newKeyInSpares puts a new password on the copies in all known projects. The
// count is of those that could not be reached.
func (p *project) newKeyInSpares(f *keyFile) (missed int) {
	files, _ := filepath.Glob(filepath.Join(p.store, "*", "folder"))
	for _, file := range files {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(file), "hidden")); err != nil {
			continue
		}
		dir, err := os.ReadFile(file)
		if err != nil {
			missed++
			continue
		}
		other := &project{dir: string(dir)}
		s := other.readSpare()
		if s == nil || !bytes.Equal(s.Key.Public, f.Public) {
			missed++
			continue
		}
		s.Key = *f
		data, err := json.MarshalIndent(s, "", "  ")
		if err != nil || writeFile(filepath.Join(other.dir, spareName), append(data, '\n'), 0o600) != nil {
			missed++
		}
	}
	return missed
}

// keyInUse reports whether a project that ruvrel knows was hidden with this key.
func (p *project) keyInUse(f *keyFile) bool {
	files, _ := filepath.Glob(filepath.Join(p.store, "*", "folder"))
	for _, file := range files {
		dir, err := os.ReadFile(file)
		if err != nil || string(dir) == p.dir {
			continue
		}
		other := &project{dir: string(dir), state: filepath.Dir(file)}
		if !other.stored() {
			continue
		}
		// Without a copy to compare, the key could still be needed there.
		if s := other.readSpare(); s == nil || bytes.Equal(s.Key.Public, f.Public) {
			return true
		}
	}
	return false
}

// keyKnown reports whether this device hid something with the key before. Only
// then may the key that a project carries become the key of this device.
func (p *project) keyKnown(k *keys) bool {
	if h, err := p.load(k); err == nil {
		clear(h.Real)
		return true
	}
	files, _ := filepath.Glob(filepath.Join(p.store, "*", "folder"))
	for _, file := range files {
		dir, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		other := &project{dir: string(dir), state: filepath.Dir(file)}
		if h, err := other.load(k); err == nil {
			clear(h.Real)
			return true
		}
	}
	return false
}

// setKeyAside keeps a damaged or foreign key file under another name.
func (p *project) setKeyAside() error {
	return os.Rename(p.keyPath(), filepath.Join(p.store, freeName(p.store, "key-damaged")))
}

// forgetOldPlace removes the hidden copy that a moved project left under its
// old name, but only when it is the same .env and the old folder is gone.
func (p *project) forgetOldPlace(h *hidden, k *keys) {
	files, _ := filepath.Glob(filepath.Join(p.store, "*", "folder"))
	for _, file := range files {
		dir, err := os.ReadFile(file)
		if err != nil || string(dir) == p.dir {
			continue
		}
		if _, err := os.Stat(string(dir)); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		old := &project{dir: string(dir), state: filepath.Dir(file)}
		if again, err := old.load(k); err == nil && bytes.Equal(again.Real, h.Real) {
			clear(again.Real)
			os.Remove(old.hiddenPath())
		}
	}
}

// spareStaysHome refuses when Git could send the copy away. It is encrypted,
// but on the internet anyone could try passwords on it for ever.
func spareStaysHome(dir string) error {
	yes, decided := false, false // the rules nearest to the project win, as in Git
	for at, first := dir, true; ; at, first = filepath.Dir(at), false {
		if !decided {
			yes, decided = ignoresSpare(at, first)
		}
		if _, err := os.Lstat(filepath.Join(at, ".git")); err == nil {
			if index, _ := os.ReadFile(filepath.Join(at, ".git", "index")); bytes.Contains(index, []byte(spareName+"\x00")) {
				return errors.New("Git already tracks " + spareName + ". Remove it from Git first")
			}
			if !yes {
				return errors.New("Git could send " + spareName + " away. Type this first: echo " + spareName + " >> .gitignore")
			}
			return nil
		}
		if at == filepath.Dir(at) {
			return nil // not in Git
		}
	}
}

// ignoresSpare reads one .gitignore. decided is false when no line in it is
// about the copy.
func ignoresSpare(dir string, here bool) (yes, decided bool) {
	data, _ := os.ReadFile(filepath.Join(dir, ".gitignore"))
	for _, line := range strings.Split(string(data), "\n") {
		rule, not := strings.CutPrefix(strings.TrimSpace(line), "!")
		rule = strings.TrimPrefix(rule, "**/")
		if here {
			rule = strings.TrimPrefix(rule, "/")
		}
		switch rule {
		case spareName, ".env*", ".env.*", "*.ruvrel", ".*":
			yes, decided = !not, true
		default:
			// Any other line that takes the copy back in counts too.
			if match, _ := path.Match(rule, spareName); match && not {
				yes, decided = false, true
			}
		}
	}
	return yes, decided
}

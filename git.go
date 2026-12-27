//go:build linux || darwin || windows

package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Git keeps every version of every file it was ever given, also after the file
// was deleted or ignored. ruvrel reads that store itself and never starts git:
// a project can carry settings that make git start other programs.

const (
	gitChain  = 64 << 20 // the most that one object may need while it is put together
	gitIndex  = 64 << 20
	gitCommit = 1
	gitTree   = 2
	gitBlob   = 3
	gitTag    = 4
	gitNear   = 6 // a difference from an object earlier in the same pack
	gitNamed  = 7 // a difference from an object that is named by its hash
)

// gitBudget is how much is unpacked before ruvrel gives up and says so.
var gitBudget int64 = 1 << 30

var errGit = errors.New("not a readable Git object")

type gitObject struct {
	kind int
	data []byte
}

type gitStore struct {
	look   []needle
	found  map[string]bool // names of variables whose value Git keeps
	oldEnv bool            // some version had a file named .env
	missed bool            // something could not be looked at
	left   int64
	zip    io.ReadCloser
}

// gitFolder finds the store that the project belongs to, or "".
func gitFolder(dir string) string {
	for at := dir; ; at = filepath.Dir(at) {
		git := filepath.Join(at, ".git")
		if info, err := os.Stat(git); err == nil {
			if info.IsDir() {
				return git
			}
			// A worktree or submodule: a small file that names the folder.
			text, _ := os.ReadFile(git)
			to, ok := strings.CutPrefix(strings.TrimSpace(string(text)), "gitdir: ")
			if !ok {
				return git
			}
			if !filepath.IsAbs(to) {
				to = filepath.Join(at, to)
			}
			if common, err := os.ReadFile(filepath.Join(to, "commondir")); err == nil {
				up := strings.TrimSpace(string(common))
				if !filepath.IsAbs(up) {
					up = filepath.Join(to, up)
				}
				return up
			}
			return to
		}
		if at == filepath.Dir(at) {
			return ""
		}
	}
}

// searchGit looks for the values in everything that Git keeps.
func searchGit(git string, look []needle) *gitStore {
	g := &gitStore{look: look, found: map[string]bool{}, left: gitBudget}
	size := 20
	if config, _ := os.ReadFile(filepath.Join(git, "config")); bytes.Contains(bytes.ToLower(config), []byte("sha256")) {
		size = 32
	}
	stores := []string{filepath.Join(git, "objects")}
	for i := 0; i < len(stores); i++ {
		g.store(stores[i], size)
		// A store can borrow from other ones.
		more, _ := os.ReadFile(filepath.Join(stores[i], "info", "alternates"))
		for _, line := range strings.Split(string(more), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' {
				continue
			}
			if !filepath.IsAbs(line) {
				line = filepath.Join(stores[i], line)
			}
			known := false
			for _, s := range stores {
				known = known || s == line
			}
			if !known && len(stores) < 10 {
				stores = append(stores, line)
			}
		}
	}
	return g
}

func (g *gitStore) store(dir string, size int) {
	folders, err := os.ReadDir(dir)
	if err != nil {
		g.missed = true
		return
	}
	for _, f := range folders {
		if len(f.Name()) != 2 {
			continue // pack and info
		}
		files, err := os.ReadDir(filepath.Join(dir, f.Name()))
		if err != nil {
			g.missed = true
		}
		for _, x := range files {
			if strings.HasPrefix(x.Name(), "tmp_") || !x.Type().IsRegular() {
				continue
			}
			if g.left <= 0 {
				g.missed = true
				return
			}
			g.loose(filepath.Join(dir, f.Name(), x.Name()))
		}
	}
	packs, _ := filepath.Glob(filepath.Join(dir, "pack", "*.pack"))
	for _, p := range packs {
		if g.pack(p, size) != nil {
			g.missed = true
		}
	}
}

// unzip unpacks what r holds, up to limit bytes.
func (g *gitStore) unzip(r io.Reader, limit int64) ([]byte, error) {
	var err error
	if g.zip == nil {
		g.zip, err = zlib.NewReader(r)
	} else {
		err = g.zip.(zlib.Resetter).Reset(r, nil)
	}
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(g.zip, limit))
	g.left -= int64(len(data)) + 100
	return data, err
}

var gitKinds = map[string]int{"commit": gitCommit, "tree": gitTree, "blob": gitBlob, "tag": gitTag}

// loose reads an object that has a file of its own.
func (g *gitStore) loose(path string) {
	f, err := os.Open(path)
	if err != nil {
		g.missed = true
		return
	}
	defer f.Close()
	data, err := g.unzip(bufio.NewReader(f), maxFileSize+64)
	head, body, ok := bytes.Cut(data, []byte{0})
	name, _, _ := strings.Cut(string(head), " ")
	if err != nil || !ok || gitKinds[name] == 0 || len(data) == maxFileSize+64 {
		g.missed = true
	}
	// What was read is searched, also when the rest is damaged or too long.
	g.object(gitObject{gitKinds[name], body})
}

func (g *gitStore) object(o gitObject) {
	if o.kind == gitTree {
		g.oldEnv = g.oldEnv || bytes.Contains(o.data, []byte(" "+envName+"\x00"))
		return
	}
	for _, n := range g.look {
		if !g.found[n.name] && findWhole(o.data, n.value) >= 0 {
			g.found[n.name] = true
		}
	}
}

type gitPack struct {
	g     *gitStore
	file  *os.File
	size  int64
	index []byte
	hash  int // bytes of a name
	count int
	buf   *bufio.Reader
	cache map[int64]gitObject
	held  int
}

// newPack returns nil when the list is not one that ruvrel can read.
func newPack(g *gitStore, f *os.File, size int64, index []byte, hash int) *gitPack {
	if len(index) < 8+1024 || string(index[:8]) != "\xfftOc\x00\x00\x00\x02" {
		return nil
	}
	count := int64(binary.BigEndian.Uint32(index[8+1020:]))
	if 8+1024+count*int64(hash+8) > int64(len(index)) {
		return nil
	}
	return &gitPack{g: g, file: f, size: size, index: index, hash: hash, count: int(count),
		buf: bufio.NewReader(nil), cache: map[int64]gitObject{}}
}

// pack reads all objects of one pack. The list beside it says where they are.
func (g *gitStore) pack(path string, hash int) error {
	list := strings.TrimSuffix(path, ".pack") + ".idx"
	info, err := os.Stat(list)
	if err != nil || info.Size() > gitIndex {
		return errGit
	}
	index, err := os.ReadFile(list)
	if err != nil {
		return errGit
	}
	f, err := os.Open(path)
	if err != nil {
		return errGit
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil {
		return errGit
	}
	p := newPack(g, f, info.Size(), index, hash)
	if p == nil {
		return errGit
	}
	at := make([]int64, p.count)
	for i := range at {
		if at[i], err = p.offset(i); err != nil {
			return err
		}
	}
	sort.Slice(at, func(i, j int) bool { return at[i] < at[j] })
	var bad error
	for _, x := range at {
		if g.left <= 0 {
			return errGit
		}
		o, err := p.read(x)
		if err != nil {
			bad = err
			continue
		}
		g.object(o)
	}
	return bad
}

// offset says where object number i begins.
func (p *gitPack) offset(i int) (int64, error) {
	small := 8 + 1024 + p.count*(p.hash+4)
	x := binary.BigEndian.Uint32(p.index[small+4*i:])
	if x>>31 == 0 {
		return int64(x), nil
	}
	at := small + 4*p.count + 8*int(x&^(1<<31))
	if at < 0 || at+8 > len(p.index) {
		return 0, errGit
	}
	return int64(binary.BigEndian.Uint64(p.index[at:])), nil
}

func (p *gitPack) named(name []byte) (int64, error) {
	at := func(i int) []byte { return p.index[8+1024+i*p.hash:][:p.hash] }
	i := sort.Search(p.count, func(i int) bool { return bytes.Compare(at(i), name) >= 0 })
	if i == p.count || !bytes.Equal(at(i), name) {
		return 0, errGit
	}
	return p.offset(i)
}

// raw unpacks what is stored at one place. For a difference, base is the place
// of the object it starts from.
func (p *gitPack) raw(at int64) (o gitObject, base int64, err error) {
	if at < 0 || at >= p.size {
		return o, 0, errGit
	}
	p.buf.Reset(io.NewSectionReader(p.file, at, p.size-at))
	c, err := p.buf.ReadByte()
	if err != nil {
		return o, 0, errGit
	}
	o.kind = int(c >> 4 & 7)
	size := int64(c & 15)
	for shift := 4; c&128 != 0; shift += 7 {
		if c, err = p.buf.ReadByte(); err != nil || shift > 50 {
			return o, 0, errGit
		}
		size |= int64(c&127) << shift
	}
	if size > maxFileSize {
		return o, 0, errGit
	}
	switch o.kind {
	case gitCommit, gitTree, gitBlob, gitTag:
	case gitNear:
		back := int64(-1)
		for more := true; more; more = c&128 != 0 {
			if c, err = p.buf.ReadByte(); err != nil || back > 1<<50 {
				return o, 0, errGit
			}
			back = (back+1)<<7 | int64(c&127)
		}
		if back <= 0 {
			return o, 0, errGit
		}
		base = at - back
	case gitNamed:
		name := make([]byte, p.hash)
		if _, err = io.ReadFull(p.buf, name); err != nil {
			return o, 0, errGit
		}
		if base, err = p.named(name); err != nil {
			return o, 0, err
		}
	default:
		return o, 0, errGit
	}
	o.data, err = p.g.unzip(p.buf, size+1)
	if err != nil || int64(len(o.data)) != size {
		return o, 0, errGit
	}
	return o, base, nil
}

// read returns a whole object: it follows the differences back to the object
// they start from, then applies them.
func (p *gitPack) read(at int64) (gitObject, error) {
	var steps [][]byte
	var o gitObject
	held := 0
	for x := at; ; {
		known, ok := p.cache[x]
		if ok {
			o = known
			break
		}
		part, base, err := p.raw(x)
		if err != nil {
			return o, err
		}
		if part.kind != gitNear && part.kind != gitNamed {
			o = part
			break
		}
		steps = append(steps, part.data)
		// The size also ends a chain that goes round in a circle.
		if held += len(part.data) + 1000; held > gitChain {
			return o, errGit
		}
		x = base
	}
	for i := len(steps) - 1; i >= 0; i-- {
		data, err := applyDelta(o.data, steps[i])
		if err != nil {
			return o, err
		}
		p.g.left -= int64(len(data))
		o.data = data
	}
	if p.held += len(o.data); p.held > gitChain {
		p.held = len(o.data)
		clear(p.cache)
	}
	p.cache[at] = o
	return o, nil
}

// applyDelta follows a list of "copy from the base" and "add this".
func applyDelta(base, delta []byte) ([]byte, error) {
	from, n := binary.Uvarint(delta)
	if n <= 0 || from != uint64(len(base)) {
		return nil, errGit
	}
	delta = delta[n:]
	size, n := binary.Uvarint(delta)
	if n <= 0 || size > maxFileSize {
		return nil, errGit
	}
	delta = delta[n:]
	out := make([]byte, 0, size)
	for len(delta) > 0 {
		c := delta[0]
		delta = delta[1:]
		var part []byte
		if c&128 == 0 {
			if c == 0 || int(c) > len(delta) {
				return nil, errGit
			}
			part, delta = delta[:c], delta[c:]
		} else {
			var v [7]int
			for i := range v {
				if c>>i&1 == 0 {
					continue
				}
				if len(delta) == 0 {
					return nil, errGit
				}
				v[i], delta = int(delta[0]), delta[1:]
			}
			start := v[0] | v[1]<<8 | v[2]<<16 | v[3]<<24
			length := v[4] | v[5]<<8 | v[6]<<16
			if length == 0 {
				length = 1 << 16
			}
			if start < 0 || start > len(base) || length > len(base)-start {
				return nil, errGit
			}
			part = base[start : start+length]
		}
		if len(out)+len(part) > int(size) {
			return nil, errGit
		}
		out = append(out, part...)
	}
	if len(out) != int(size) {
		return nil, errGit
	}
	return out, nil
}

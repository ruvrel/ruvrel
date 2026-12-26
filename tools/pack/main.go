// Pack writes the .deb, .rpm and Arch packages of ruvrel, with the standard
// library only. It is used by tools/release.sh.
//
//	go run ./tools/pack <version> <program> <amd64|arm64> <output without ending>
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

const (
	summary  = "Hides your real .env from AI coding tools"
	homepage = "https://github.com/ruvrel/ruvrel"
	packager = "Ruvrel <ruvrel@users.noreply.github.com>"
)

// The same input always gives the same package.
var when = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type file struct {
	name string // without the first slash
	mode int64
	data []byte
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "pack:", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "pack: <version> <program> <amd64|arm64> <output>")
		os.Exit(2)
	}
	version, arch, out := os.Args[1], os.Args[3], os.Args[4]
	other := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arch]
	if other == "" || version == "" {
		check(fmt.Errorf("unknown system or no version"))
	}
	program, err := os.ReadFile(os.Args[2])
	check(err)
	license, err := os.ReadFile("LICENSE")
	check(err)
	bin := file{"usr/bin/ruvrel", 0o755, program}
	check(os.WriteFile(out+".deb", deb(version, arch, []file{bin, {"usr/share/doc/ruvrel/copyright", 0o644, license}}), 0o644))
	files := []file{bin, {"usr/share/licenses/ruvrel/LICENSE", 0o644, license}}
	check(os.WriteFile(out+".rpm", rpm(version, other, files), 0o644))
	check(os.WriteFile(out+".pkg.tar.gz", arch64(version, other, files), 0o644))
}

func size(files []file) (n int) {
	for _, f := range files {
		n += len(f.data)
	}
	return n
}

// tarball packs files, with their folders when dirs is set.
func tarball(prefix string, dirs bool, files []file) []byte {
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	t := tar.NewWriter(z)
	seen := map[string]bool{}
	for _, f := range files {
		if dirs {
			parts := strings.Split(path.Dir(f.name), "/")
			for i := range parts {
				d := strings.Join(parts[:i+1], "/")
				if d == "." || seen[d] {
					continue
				}
				seen[d] = true
				check(t.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: prefix + d + "/", Mode: 0o755, ModTime: when, Uname: "root", Gname: "root"}))
			}
		}
		check(t.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: prefix + f.name, Mode: f.mode, Size: int64(len(f.data)), ModTime: when, Uname: "root", Gname: "root"}))
		_, err := t.Write(f.data)
		check(err)
	}
	check(t.Close())
	check(z.Close())
	return b.Bytes()
}

func deb(version, arch string, files []file) []byte {
	control := fmt.Sprintf("Package: ruvrel\nVersion: %s\nArchitecture: %s\nMaintainer: %s\nInstalled-Size: %d\nSection: utils\nPriority: optional\nHomepage: %s\nDescription: %s\n",
		version, arch, packager, size(files)/1024+1, homepage, summary)
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, m := range []file{
		{"debian-binary", 0, []byte("2.0\n")},
		{"control.tar.gz", 0, tarball("./", false, []file{{"control", 0o644, []byte(control)}})},
		{"data.tar.gz", 0, tarball("./", true, files)},
	} {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name, when.Unix(), 0, 0, "100644", len(m.data))
		b.Write(m.data)
		if len(m.data)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

func arch64(version, arch string, files []file) []byte {
	info := fmt.Sprintf("pkgname = ruvrel\npkgbase = ruvrel\npkgver = %s-1\npkgdesc = %s\nurl = %s\nbuilddate = %d\npackager = %s\nsize = %d\narch = %s\nlicense = MIT\n",
		version, summary, homepage, when.Unix(), packager, size(files), arch)
	return tarball("", true, append([]file{{".PKGINFO", 0o644, []byte(info)}}, files...))
}

// The rpm file: a lead, a header with digests, the main header, the payload.

type entry struct {
	tag, kind, count uint32
	data             []byte
}

const (
	int16s  = 3
	int32s  = 4
	text    = 6
	binData = 7
	texts   = 8
	i18n    = 9
)

func words(tag uint32, v ...uint32) entry {
	var d []byte
	for _, x := range v {
		d = binary.BigEndian.AppendUint32(d, x)
	}
	return entry{tag, int32s, uint32(len(v)), d}
}

func shorts(tag uint32, v ...uint16) entry {
	var d []byte
	for _, x := range v {
		d = binary.BigEndian.AppendUint16(d, x)
	}
	return entry{tag, int16s, uint32(len(v)), d}
}

func str(tag, kind uint32, v ...string) entry {
	return entry{tag, kind, uint32(len(v)), []byte(strings.Join(v, "\x00") + "\x00")}
}

// header writes the entries inside one region, as rpm itself does.
func header(region uint32, entries []entry) []byte {
	sort.Slice(entries, func(i, j int) bool { return entries[i].tag < entries[j].tag })
	be := binary.BigEndian
	var index, store []byte
	for _, e := range entries {
		align := map[uint32]int{int16s: 2, int32s: 4}[e.kind]
		for align > 0 && len(store)%align != 0 {
			store = append(store, 0)
		}
		for _, x := range []uint32{e.tag, e.kind, uint32(len(store)), e.count} {
			index = be.AppendUint32(index, x)
		}
		store = append(store, e.data...)
	}
	n := uint32(len(entries) + 1)
	var first []byte
	for _, x := range []uint32{region, binData, uint32(len(store)), 16} {
		first = be.AppendUint32(first, x)
	}
	for _, x := range []uint32{region, binData, -(n * 16), 16} {
		store = be.AppendUint32(store, x)
	}
	h := []byte{0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0}
	h = be.AppendUint32(h, n)
	h = be.AppendUint32(h, uint32(len(store)))
	return append(append(append(h, first...), index...), store...)
}

func cpio(files []file) []byte {
	var b bytes.Buffer
	pad := func() {
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	one := func(ino int, name string, mode int64, links int, mtime int64, data []byte) {
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			ino, mode, 0, 0, links, mtime, len(data), 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(name + "\x00")
		pad()
		b.Write(data)
		pad()
	}
	for i, f := range files {
		one(i+1, "./"+f.name, 0o100000|f.mode, 1, when.Unix(), f.data)
	}
	one(0, "TRAILER!!!", 0, 1, 0, nil)
	return b.Bytes()
}

func rpm(version, arch string, files []file) []byte {
	raw := cpio(files)
	var z bytes.Buffer
	w, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
	_, err := w.Write(raw)
	check(err)
	check(w.Close())
	payload := z.Bytes()

	var sizes, times, zero, inodes, devices, verify, dirIndex []uint32
	var modes, rdevs []uint16
	var digests, links, users, langs, bases, dirs []string
	for i, f := range files {
		d := sha256.Sum256(f.data)
		sizes, times = append(sizes, uint32(len(f.data))), append(times, uint32(when.Unix()))
		zero, inodes, devices = append(zero, 0), append(inodes, uint32(i+1)), append(devices, 1)
		verify, dirIndex = append(verify, 0xffffffff), append(dirIndex, uint32(i))
		modes, rdevs = append(modes, uint16(0o100000|f.mode)), append(rdevs, 0)
		digests, links = append(digests, hex.EncodeToString(d[:])), append(links, "")
		users, langs = append(users, "root"), append(langs, "")
		bases, dirs = append(bases, path.Base(f.name)), append(dirs, "/"+path.Dir(f.name)+"/")
	}
	sum := sha256.Sum256(payload)
	const needs = 1<<24 | 8 | 2 // a feature of rpm itself, this version or older
	main := header(63, []entry{
		str(100, texts, "C"),
		str(1000, text, "ruvrel"), str(1001, text, version), str(1002, text, "1"),
		str(1004, i18n, summary), str(1005, i18n, summary+"."),
		words(1006, uint32(when.Unix())), words(1009, uint32(size(files))),
		str(1014, text, "MIT"), str(1016, i18n, "Unspecified"), str(1020, text, homepage),
		str(1021, text, "linux"), str(1022, text, arch),
		words(1028, sizes...), shorts(1030, modes...), shorts(1033, rdevs...), words(1034, times...),
		str(1035, texts, digests...), str(1036, texts, links...), words(1037, zero...),
		str(1039, texts, users...), str(1040, texts, users...),
		str(1044, text, "ruvrel-"+version+"-1.src.rpm"), words(1045, verify...),
		str(1047, texts, "ruvrel"), words(1048, needs, needs, needs),
		str(1049, texts, "rpmlib(CompressedFileNames)", "rpmlib(FileDigests)", "rpmlib(PayloadFilesHavePrefix)"),
		str(1050, texts, "3.0.4-1", "4.6.0-1", "4.0-1"),
		words(1095, devices...), words(1096, inodes...), str(1097, texts, langs...),
		words(1112, 8), str(1113, texts, version+"-1"),
		words(1116, dirIndex...), str(1117, texts, bases...), str(1118, texts, dirs...),
		str(1124, text, "cpio"), str(1125, text, "gzip"), str(1126, text, "9"),
		words(5011, 8), str(5092, texts, hex.EncodeToString(sum[:])), words(5093, 8),
	})
	s1, s256 := sha1.Sum(main), sha256.Sum256(main)
	all := append(append([]byte{}, main...), payload...)
	m5 := md5.Sum(all)
	sig := header(62, []entry{
		str(269, text, hex.EncodeToString(s1[:])), str(273, text, hex.EncodeToString(s256[:])),
		words(1000, uint32(len(all))), {1004, binData, 16, m5[:]}, words(1007, uint32(len(raw))),
	})
	for len(sig)%8 != 0 {
		sig = append(sig, 0)
	}
	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0, 0, 1})
	copy(lead[10:75], "ruvrel-"+version+"-1")
	lead[77], lead[79] = 1, 5
	return append(append(lead, sig...), all...)
}

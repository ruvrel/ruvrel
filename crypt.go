//go:build linux || darwin || windows

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// Only Go's own crypto packages are used.
//
// password    --PBKDF2--> lock --+
//
//	+--> main key --HKDF--> file key, signing key
//
// backup code --PBKDF2--> lock --+
//
// The main key is random. It is stored twice: locked with the password and
// locked with the backup code. Neither of those is stored, nor any hash of
// them. A new password locks the same main key again, so no hidden .env has to
// be encrypted again.
const (
	maxRounds   = 20_000_000
	keySize     = 32 // AES-256
	saltSize    = 16
	minPassword = 12
)

// keyRounds makes every guess at the password slow. The tests lower it.
var keyRounds = 600_000 // PBKDF2-HMAC-SHA512

// keyFile is stored in ruvrel's folder. All of it may be read by anyone.
type keyFile struct {
	Format   int    `json:"format"`
	Rounds   int    `json:"pbkdf2_sha512_rounds"`
	Salt     []byte `json:"salt"`
	Public   []byte `json:"public_key"` // checks signatures on receipts
	Box      []byte `json:"locked_main_key"`
	CodeSalt []byte `json:"backup_salt,omitempty"`
	Spare    []byte `json:"backup_locked_main_key,omitempty"`
}

// keys live in memory only.
type keys struct {
	foreign bool // from a project copy made with another key than this device has
	file    []byte
	sign    ed25519.PrivateKey
}

func (k *keys) wipe() {
	clear(k.file)
	clear(k.sign)
}

var errPassword = errors.New("wrong password")

// seal encrypts data. label is not secret, but opening needs the same one, so
// a box made for one purpose or folder is useless for another.
func seal(key, data []byte, label string) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, data, []byte(label)), nil
}

func unseal(key, box []byte, label string) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	n := aead.NonceSize()
	if len(box) < n {
		return nil, errors.New("the box is too short")
	}
	return aead.Open(nil, box[:n], box[n:], []byte(label))
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// label ties the box to the numbers beside it.
func (f *keyFile) label() string {
	return fmt.Sprintf("ruvrel main key %d %d %x %x", f.Format, f.Rounds, f.Salt, f.Public)
}

// codeLabel ties the second box to the same key file.
func (f *keyFile) codeLabel() string {
	return fmt.Sprintf("ruvrel backup code %d %d %x %x", f.Format, f.Rounds, f.CodeSalt, f.Public)
}

func slow(typed, salt []byte, rounds int) ([]byte, error) {
	return pbkdf2.Key(sha512.New, string(typed), salt, rounds, keySize)
}

// setPassword locks the main key with a password.
func (f *keyFile) setPassword(main, password []byte) error {
	f.Salt = make([]byte, saltSize)
	if _, err := rand.Read(f.Salt); err != nil {
		return err
	}
	lock, err := slow(password, f.Salt, f.Rounds)
	if err != nil {
		return err
	}
	defer clear(lock)
	f.Box, err = seal(lock, main, f.label())
	return err
}

// setCode locks the main key a second time, with a new backup code.
func (f *keyFile) setCode(main []byte) (code string, err error) {
	if code, err = newCode(); err != nil {
		return "", err
	}
	f.CodeSalt = make([]byte, saltSize)
	if _, err := rand.Read(f.CodeSalt); err != nil {
		return "", err
	}
	lock, err := slow(plainCode([]byte(code)), f.CodeSalt, f.Rounds)
	if err != nil {
		return "", err
	}
	defer clear(lock)
	f.Spare, err = seal(lock, main, f.codeLabel())
	return code, err
}

// The backup code is random: 25 signs of 5 bits. Letters that look like a
// number are not used.
const (
	codeSigns = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	codeSize  = 25
)

func newCode() (string, error) {
	b := make([]byte, codeSize)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	var code strings.Builder
	for i, x := range b {
		if i > 0 && i%5 == 0 {
			code.WriteByte('-')
		}
		code.WriteByte(codeSigns[x&31])
	}
	return code.String(), nil
}

// plainCode forgives small letters, spaces, dashes and the usual mix-ups. It
// returns nil when the text cannot be a backup code.
func plainCode(typed []byte) []byte {
	plain := make([]byte, 0, codeSize)
	for _, c := range bytes.ToUpper(typed) {
		switch c {
		case ' ', '-':
			continue
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if len(plain) == codeSize || strings.IndexByte(codeSigns, c) < 0 {
			return nil
		}
		plain = append(plain, c)
	}
	if len(plain) != codeSize {
		return nil
	}
	return plain
}

func deriveKeys(main []byte) (*keys, error) {
	file, err := hkdf.Key(sha256.New, main, nil, "ruvrel file key 1", keySize)
	if err != nil {
		return nil, err
	}
	seed, err := hkdf.Key(sha256.New, main, nil, "ruvrel signing key 1", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return &keys{file: file, sign: ed25519.NewKeyFromSeed(seed)}, nil
}

// newKeyFile also returns the backup code, which must be shown once.
func newKeyFile(password []byte, rounds int) (*keyFile, *keys, string, error) {
	main := make([]byte, keySize)
	defer clear(main)
	if _, err := rand.Read(main); err != nil {
		return nil, nil, "", err
	}
	k, err := deriveKeys(main)
	if err != nil {
		return nil, nil, "", err
	}
	f := &keyFile{Format: 1, Rounds: rounds, Public: k.sign.Public().(ed25519.PublicKey)}
	if err := f.setPassword(main, password); err != nil {
		return nil, nil, "", err
	}
	code, err := f.setCode(main)
	return f, k, code, err
}

// mainKey accepts the password or the backup code.
func (f *keyFile) mainKey(typed []byte) ([]byte, error) {
	lock, err := slow(typed, f.Salt, f.Rounds)
	if err != nil {
		return nil, err
	}
	defer clear(lock)
	if main, err := unseal(lock, f.Box, f.label()); err == nil {
		return main, nil
	}
	if code := plainCode(typed); code != nil && len(f.CodeSalt) == saltSize {
		defer clear(code)
		spare, err := slow(code, f.CodeSalt, f.Rounds)
		if err != nil {
			return nil, err
		}
		defer clear(spare)
		if main, err := unseal(spare, f.Spare, f.codeLabel()); err == nil {
			return main, nil
		}
	}
	return nil, errPassword
}

func (f *keyFile) derive(main []byte) (*keys, error) {
	k, err := deriveKeys(main)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(k.sign.Public().(ed25519.PublicKey), f.Public) {
		return nil, errors.New("the key file does not fit together")
	}
	return k, nil
}

func (p *project) keyPath() string { return filepath.Join(p.store, "key") }

// readKeyFile returns nil when no password was chosen yet.
func (p *project) readKeyFile() (*keyFile, error) {
	data, err := os.ReadFile(p.keyPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("cannot read the key file")
	}
	var f keyFile
	if json.Unmarshal(data, &f) != nil || !f.valid() {
		return nil, errors.New("the key file is damaged: " + p.keyPath())
	}
	return &f, nil
}

func (f *keyFile) valid() bool {
	return f.Format == 1 && f.Rounds >= 1 && f.Rounds <= maxRounds &&
		len(f.Salt) == saltSize && len(f.Public) == ed25519.PublicKeySize
}

func weakPassword(b []byte) string {
	if n := utf8.RuneCount(b); !utf8.Valid(b) || n < minPassword {
		return fmt.Sprintf("that was %d characters. Use at least %d. A few words together are easy to remember", n, minPassword)
	}
	kinds := map[rune]bool{}
	for _, r := range string(b) {
		kinds[r] = true
	}
	if len(kinds) < 6 {
		return "that repeats the same few characters"
	}
	if easyToGuess(string(b)) {
		return "that is easy to guess: common words, numbers in order or keys side by side. A few words together that have nothing to do with each other are better"
	}
	return ""
}

// commonWords are what people, and programs that guess, try first.
var commonWords = []string{
	"password", "passwort", "passwd", "pass", "motdepasse", "contrasena", "secret", "admin", "administrator", "root", "user",
	"login", "welcome", "letmein", "changeme", "default", "master", "test", "guest", "access", "hello", "qwerty", "azerty",
	"iloveyou", "love", "monkey", "dragon", "football", "baseball", "superman", "batman", "sunshine", "princess", "shadow",
	"google", "android", "termux", "ruvrel", "claude", "github", "env", "abc", "123",
}

var keyRows = []string{
	"abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "azertyuiop", "qsdfghjklm", "wxcvbn",
	"1qaz2wsx3edc4rfv5tgb6yhn7ujm", "1q2w3e4r5t6y7u8i9o0p", "!@#$%^&*()",
}

var plainSigns = strings.NewReplacer("@", "a", "4", "a", "3", "e", "1", "i", "!", "i", "0", "o", "$", "s", "5", "s", "7", "t")

// easyToGuess counts how many pieces a password is made of. A common word, a
// row of keys or a year is worth two signs, however long it is, and a repeat one.
// This catches the usual bad ones. It does not prove that a password is good.
func easyToGuess(password string) bool {
	text := []rune(strings.ToLower(password))
	numbers := true
	for _, r := range text {
		numbers = numbers && r >= '0' && r <= '9'
	}
	if numbers {
		return true
	}
	worth := 0
	for i := 0; i < len(text); {
		size := 1
		for n := len(text) - i; n >= 3; n-- {
			if knownPiece(string(text[:i]), string(text[i:i+n])) {
				size = n
				break
			}
		}
		if size > 1 && strings.Contains(string(text[:i]), string(text[i:i+size])) {
			worth++
		} else {
			worth += min(size, 2)
		}
		i += size
	}
	return worth < 8
}

func knownPiece(before, piece string) bool {
	if strings.Contains(before, piece) || strings.Trim(piece, piece[:1]) == "" ||
		len(piece) == 4 && (piece[:2] == "19" || piece[:2] == "20") && strings.Trim(piece, "0123456789") == "" {
		return true
	}
	plain := plainSigns.Replace(piece)
	for _, w := range commonWords {
		if piece == w || plain == w {
			return true
		}
	}
	back := []rune(piece)
	slices.Reverse(back)
	for _, row := range keyRows {
		if strings.Contains(row, piece) || strings.Contains(row, string(back)) {
			return true
		}
	}
	return false
}

// ask and showCode are replaced in the tests.
var (
	ask      = askPassword
	showCode = showCodeOnce
)

// unlock asks for the password. The first time, it lets the user choose one.
func (p *project) unlock(say func(string)) (*keys, error) {
	f, err := p.readKeyFile()
	if err != nil {
		return nil, err
	}
	if f == nil {
		return p.choosePassword(say)
	}
	main, _, err := askMain("ruvrel password: ", say, f)
	if err != nil {
		return nil, err
	}
	defer clear(main)
	return f.derive(main)
}

// askMain returns the main key, and the key file that the password opened.
func askMain(prompt string, say func(string), files ...*keyFile) ([]byte, *keyFile, error) {
	for try := 1; ; try++ {
		typed, err := ask(prompt)
		if err != nil {
			return nil, nil, err
		}
		for _, f := range files {
			main, err := f.mainKey(typed)
			if err == nil || !errors.Is(err, errPassword) {
				clear(typed)
				return main, f, err
			}
		}
		clear(typed)
		if try == 3 {
			return nil, nil, errors.New("wrong password, three times")
		}
		if files[0].Spare != nil {
			say("ruvrel: wrong password. Try again. Your backup code works here too.")
		} else {
			say("ruvrel: wrong password. Try again.")
		}
	}
}

// pickPassword lets the user type a new password twice.
func pickPassword(say func(string)) ([]byte, error) {
	for try := 1; try <= 3; try++ {
		first, err := ask("New password: ")
		if err != nil {
			return nil, err
		}
		if why := weakPassword(first); why != "" {
			clear(first)
			say("ruvrel: " + why + ".")
			continue
		}
		second, err := ask("The same again: ")
		if err != nil {
			clear(first)
			return nil, err
		}
		same := bytes.Equal(first, second)
		clear(second)
		if same {
			return first, nil
		}
		clear(first)
		say("ruvrel: the two are different.")
	}
	return nil, errors.New("no password was chosen")
}

func (p *project) choosePassword(say func(string)) (*keys, error) {
	say("ruvrel: choose a password. It protects the hidden .env, and only you know it.\n" +
		"ruvrel: after that you see a backup code, one time only. Have paper and a pen ready.")
	password, err := pickPassword(say)
	if err != nil {
		return nil, err
	}
	defer clear(password)
	f, k, code, err := newKeyFile(password, keyRounds)
	if err != nil {
		return nil, errors.New("cannot create the key")
	}
	// Nothing is stored before the user has the code on paper.
	if err := showCode(code); err != nil {
		return nil, err
	}
	if err := p.storeKeyFile(nil, f); err != nil {
		return nil, err
	}
	say("ruvrel: your receipts are signed by: " + fingerprint(f.Public) + ". Write this down too.")
	return k, nil
}

// newPassword replaces the password. The backup code stays the same.
func newPassword(args []string, out, errOut io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(errOut, "ruvrel: type it like this: ruvrel password")
		return exitBadUse
	}
	say := func(text string) { fmt.Fprintln(errOut, text) }
	if err := changePassword(say); err != nil {
		fmt.Fprintf(errOut, "ruvrel: %s.\nruvrel: the password was not changed.\n", err)
		return exitNotOK
	}
	fmt.Fprintln(out, "ruvrel: the password is changed. Your backup code stays the same.")
	return exitOK
}

func changePassword(say func(string)) error {
	if err := checkRoot(); err != nil {
		return err
	}
	p, err := openProject()
	if err != nil {
		return err
	}
	defer p.close()
	old, err := p.readKeyFile()
	if err != nil {
		return err
	}
	if old == nil {
		return errors.New("there is no password yet. Type: ruvrel on")
	}
	main, _, err := askMain("Old password, or backup code: ", say, old)
	if err != nil {
		return err
	}
	defer clear(main)
	password, err := pickPassword(say)
	if err != nil {
		return err
	}
	defer clear(password)
	f := *old
	if f.setPassword(main, password) != nil {
		return errors.New("cannot create the key")
	}
	if f.Spare == nil { // made by an older ruvrel
		code, err := f.setCode(main)
		if err != nil {
			return errors.New("cannot create the key")
		}
		if err := showCode(code); err != nil {
			return err
		}
	}
	if err := p.storeKeyFile(old, &f); err != nil {
		return err
	}
	if n := p.newKeyInSpares(&f); n > 0 {
		say("ruvrel: " + plural(n, "project") + " could not be reached. The copy there keeps the old password until you type ruvrel on in it.")
	}
	return nil
}

// storeKeyFile writes a key file only over the one it was made from: with
// another main key, everything locked by the first would be lost. Android
// forbids hard links, so a lock does the work.
func (p *project) storeKeyFile(old, f *keyFile) error {
	why := errors.New("cannot store the key file")
	lock, err := os.OpenFile(filepath.Join(p.store, "key.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return why
	}
	defer lock.Close()
	if err := lockFile(lock, true); err != nil {
		return why
	}
	now, err := p.readKeyFile()
	if err != nil {
		return err
	}
	if (now == nil) != (old == nil) || old != nil && !bytes.Equal(now.Box, old.Box) {
		return errors.New("another ruvrel chose a password a moment ago. Try again with that one")
	}
	data, err := json.Marshal(f)
	if err != nil || writeFile(p.keyPath(), data, 0o600) != nil {
		return why
	}
	return nil
}

// fingerprint is a short name for a signing key.
func fingerprint(public []byte) string {
	h := hash(public)
	return h[:4] + " " + h[4:8] + " " + h[8:12] + " " + h[12:16]
}

const signLabel = "ruvrel receipt 1\x00"

func (k *keys) signature(raw []byte) []byte {
	return ed25519.Sign(k.sign, append([]byte(signLabel), raw...))
}

func signed(public, raw, sig []byte) bool {
	return len(public) == ed25519.PublicKeySize &&
		ed25519.Verify(public, append([]byte(signLabel), raw...), sig)
}

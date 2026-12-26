package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Mirage is a decoy .env: same names, same order, false values.
type Mirage struct {
	Decoy  []byte   // the text of the decoy file
	Names  []string // every variable name, in order
	Hidden int      // how many values were replaced
	Kept   []string // names whose harmless value was left as it is

	secrets []secret   // the hidden values: memory only, never written or shown
	vars    []variable // every line of the real file, for ruvrel run
}

const maxEnvSize = 1 << 20 // 1 MB

const hiddenComment = "# comment hidden by ruvrel"

var nameRule = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// lineError never holds the text of the line: it could be a secret.
func lineError(line int, why string) error {
	return fmt.Errorf(".env line %d: %s", line, why)
}

// makeMirage builds the decoy. It changes no file. When any part of the input
// is unclear it returns an error and no decoy (Fail Closed).
func makeMirage(real []byte) (*Mirage, error) {
	if len(real) > maxEnvSize {
		return nil, errors.New(".env is larger than 1 MB")
	}
	real = bytes.TrimPrefix(real, []byte("\xef\xbb\xbf")) // UTF-8 mark some editors add
	if !utf8.Valid(real) || bytes.IndexByte(real, 0) >= 0 {
		return nil, errors.New(".env is not plain UTF-8 text")
	}

	text := string(real)
	newline := "\n"
	if strings.Contains(text, "\r\n") {
		newline = "\r\n"
		text = strings.ReplaceAll(text, "\r\n", "\n")
	}
	if strings.Contains(text, "\r") {
		return nil, errors.New(".env has broken line endings")
	}

	m := &Mirage{}
	lines := strings.Split(text, "\n")
	var out []string

	for i := 0; i < len(lines); i++ {
		number := i + 1
		line := strings.TrimSpace(lines[i])

		if line == "" {
			out = append(out, "")
			continue
		}
		if line[0] == '#' {
			// Old keys are often left in comments, so none is copied.
			out = append(out, hiddenComment)
			continue
		}

		prefix := ""
		if rest, ok := strings.CutPrefix(line, "export "); ok {
			prefix, line = "export ", strings.TrimSpace(rest)
		}
		name, raw, ok := strings.Cut(line, "=")
		name, raw = strings.TrimSpace(name), strings.TrimSpace(raw)
		if !ok || !nameRule.MatchString(name) {
			return nil, lineError(number, "expected NAME=value")
		}
		if looksLikeKeyPiece(name, raw) {
			return nil, lineError(number, "looks like a piece of a key, not a name. Put values of several lines inside quotes")
		}

		quote, value, whole := "", raw, raw
		if raw != "" && strings.ContainsRune("\"'`", rune(raw[0])) {
			quote = raw[:1]
			body := raw[1:]
			end := closingQuote(body, quote[0])
			for end < 0 && i+1 < len(lines) {
				i++
				body += "\n" + lines[i]
				end = closingQuote(body, quote[0])
			}
			if end < 0 {
				return nil, lineError(number, "the closing quote is missing")
			}
			if after := strings.TrimSpace(body[end+1:]); after != "" && after[0] != '#' {
				return nil, lineError(number, "there is text after the closing quote")
			}
			value = body[:end]
			whole = value
		} else {
			value = cutInlineComment(raw)
		}

		m.Names = append(m.Names, name)
		m.vars = append(m.vars, variable{name, plainValue(value, quote), harmless(name, value)})
		if harmless(name, value) {
			m.Kept = append(m.Kept, name)
			out = append(out, prefix+name+"="+quote+value+quote)
			continue
		}
		decoy, err := decoyFor(value, whole)
		if err != nil {
			return nil, lineError(number, err.Error())
		}
		m.Hidden++
		m.secrets = append(m.secrets, secret{name, value})
		out = append(out, prefix+name+"="+quote+decoy+quote)
	}

	m.Decoy = []byte(strings.Join(out, newline))
	return m, nil
}

// variable is one line of the real .env. It stays in memory.
type variable struct {
	name, value string // the value as a program expects it
	kept        bool   // harmless, so it is also in the decoy
}

var (
	doubleQuoted = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\r`, "\r", `\t`, "\t", `\"`, `"`, `\$`, `$`)
	singleQuoted = strings.NewReplacer(`\'`, `'`)
)

// plainValue is what the usual .env readers make of the text between quotes.
func plainValue(value, quote string) string {
	switch quote {
	case `"`:
		return doubleQuoted.Replace(value)
	case "'":
		return singleQuoted.Replace(value)
	}
	return value
}

// closingQuote finds the first quote that has no backslash before it.
func closingQuote(s string, quote byte) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case quote:
			return i
		}
	}
	return -1
}

func cutInlineComment(raw string) string {
	if raw != "" && raw[0] == '#' {
		return ""
	}
	for i := 1; i < len(raw); i++ {
		if raw[i] == '#' && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i])
		}
	}
	return raw
}

// looksLikeKeyPiece spots the last line of a key pasted without quotes, such
// as "Ab3d...==". Read as a variable, the key itself would become a name, and
// names are copied to the decoy.
func looksLikeKeyPiece(name, raw string) bool {
	if raw == "=" {
		return true
	}
	return raw == "" && len(name) >= 16 &&
		strings.ContainsAny(name, "abcdefghijklmnopqrstuvwxyz") &&
		strings.ContainsAny(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") &&
		strings.ContainsAny(name, "0123456789")
}

// harmless is a short list on purpose. Anything not on it is hidden.
func harmless(name, value string) bool {
	if value == "" {
		return true
	}
	upper := strings.ToUpper(name)
	for _, word := range []string{"PASS", "PWD", "SECRET", "TOKEN", "KEY", "PIN", "CODE", "AUTH", "CRED"} {
		if strings.Contains(upper, word) {
			return false
		}
	}
	switch strings.ToLower(value) {
	case "true", "false", "yes", "no", "on", "off":
		return true
	case "development", "production", "test", "staging", "local":
		return upper == "ENV" || strings.HasSuffix(upper, "_ENV")
	}
	if upper == "PORT" || strings.HasSuffix(upper, "_PORT") {
		n, err := strconv.Atoi(value)
		return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == value
	}
	return false
}

// Public beginnings of well-known keys. They say which service a key is for
// and are the same for everyone, so they are not secret. Longer ones first.
var knownStarts = []string{
	"github_pat_", "sk-proj-", "sk_live_", "sk_test_", "pk_live_", "pk_test_",
	"sk-ant-", "glpat-", "whsec_", "xoxb-", "xoxp-", "ghp_", "gho_", "npm_",
	"AKIA", "AIza", "hf_", "SG.", "sk-",
}

var knownSchemes = []string{
	"postgresql://", "postgres://", "mongodb+srv://", "mongodb://", "mysql://",
	"rediss://", "redis://", "amqps://", "amqp://", "https://", "http://",
	"wss://", "ws://",
}

// decoyFor makes a false value. Nothing in it is computed from the secret
// except its known public start and its rounded length. The end is random, so
// ruvrel trap can tell this decoy from every other one.
func decoyFor(value, whole string) (string, error) {
	start, middle := "", ""
	for _, s := range knownSchemes {
		if strings.HasPrefix(value, s) {
			// .invalid is reserved: such an address never exists.
			start, middle = s, "WORD:WORD@WORD.invalid/"
			break
		}
	}
	if start == "" {
		for _, s := range knownStarts {
			if strings.HasPrefix(value, s) && len(value) >= len(s)+8 {
				start = s
				break
			}
		}
		middle = "WORD-"
	}

	// The exact length would help someone guess a short password.
	length := (len(value) + 7) / 8 * 8
	if length < 16 {
		length = 16
	}

	for _, word := range decoyWords {
		d := start + strings.ReplaceAll(middle, "WORD", word)
		tail, err := randomTail(max(length-len(d), minTail))
		if err != nil {
			return "", err
		}
		d += tail
		if d == value || d == whole {
			continue
		}
		// Very short values sit inside ordinary words, so only longer ones
		// are searched for.
		if len(value) >= 4 && strings.Contains(d, value) {
			continue
		}
		return d, nil
	}
	return "", errors.New("no safe decoy for this value")
}

var decoyWords = []string{"fake", "decoy", "mirage"}

const (
	minTail  = 10
	tailRune = "abcdefghijkmnpqrstuvwxyz23456789" // 32 signs, so every byte is fair
)

func randomTail(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", errors.New("this system gives no random numbers")
	}
	for i := range b {
		b[i] = tailRune[int(b[i])%len(tailRune)]
	}
	return string(b), nil
}

// madeByUs matches a value that ruvrel invented. The last group is its random
// end. Older versions wrote only X, 0 or Z there.
var madeByUs = regexp.MustCompile(`^[A-Za-z0-9_.+:/@-]*?(?:(?:fake|decoy|mirage)-|(?:fake|decoy|mirage)\.invalid/)([a-z2-9]{10,}|X{4,}|0{4,}|Z{4,})$`)

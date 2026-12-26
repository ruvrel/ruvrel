//go:build linux || darwin

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Opens .env.ruvrel only by what FORMAT.md says, without ruvrel's own code.
func TestFormatPage(t *testing.T) {
	b := newBox(t)
	b.must("on")
	var f struct {
		Format int
		Key    struct {
			Rounds int    `json:"pbkdf2_sha512_rounds"`
			Salt   []byte `json:"salt"`
			Public []byte `json:"public_key"`
			Box    []byte `json:"locked_main_key"`
			Salt2  []byte `json:"backup_salt"`
			Box2   []byte `json:"backup_locked_main_key"`
		}
		Env []byte `json:"locked_env"`
	}
	if err := json.Unmarshal([]byte(b.read(".env.ruvrel")), &f); err != nil || f.Format != 1 {
		t.Fatal(err)
	}
	open := func(key, box []byte, label string) []byte {
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		data, err := gcm.Open(nil, box[:12], box[12:], []byte(label))
		if err != nil {
			t.Fatalf("%.12s: %v", label, err)
		}
		return data
	}
	code := strings.ReplaceAll(b.read("../../code"), "-", "")
	for _, way := range []struct {
		typed, name string
		salt, box   []byte
	}{{password, "main key", f.Key.Salt, f.Key.Box}, {code, "backup code", f.Key.Salt2, f.Key.Box2}} {
		lock, _ := pbkdf2.Key(sha512.New, way.typed, way.salt, f.Key.Rounds, 32)
		main := open(lock, way.box, fmt.Sprintf("ruvrel %s 1 %d %x %x", way.name, f.Key.Rounds, way.salt, f.Key.Public))
		file, _ := hkdf.Key(sha256.New, main, nil, "ruvrel file key 1", 32)
		var env struct {
			Real []byte
			Mode int
		}
		json.Unmarshal(open(file, f.Env, "ruvrel project copy 1"), &env)
		if string(env.Real) != b.real || env.Mode != 0o600 {
			t.Error("not the original")
		}
	}
}

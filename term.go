//go:build linux || darwin || windows

package main

import (
	"errors"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unicode/utf8"
)

var errCancelled = errors.New("cancelled")

// askPassword reads from the terminal itself, never from a pipe, and shows
// nothing of what is typed.
func askPassword(prompt string) ([]byte, error) {
	in, out, err := openTerminal()
	if err != nil {
		return nil, errors.New("a terminal is needed to type the password")
	}
	defer in.Close()
	defer out.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(stop)
	restore, err := hideTyping(in)
	if err != nil {
		return nil, errors.New("cannot hide the typing in this terminal")
	}
	defer restore()
	out.WriteString(prompt)
	defer out.WriteString("\n")

	type result struct {
		password []byte
		err      error
	}
	done := make(chan result, 1)
	go func() {
		password, err := readHidden(in.Read)
		done <- result{password, err}
	}()
	select {
	case r := <-done:
		return r.password, r.err
	case <-stop:
		return nil, errCancelled
	}
}

func readHidden(read func([]byte) (int, error)) ([]byte, error) {
	// Room for the longest password, so no copy is left behind by growing.
	typed := make([]byte, 0, 1024)
	one := make([]byte, 1)
	for {
		if n, err := read(one); err != nil || n == 0 {
			clear(typed)
			return nil, errCancelled
		}
		switch c := one[0]; c {
		case '\r', '\n':
			return typed, nil
		case 3, 4, 28: // Ctrl-C, Ctrl-D, Ctrl-\
			clear(typed)
			return nil, errCancelled
		case 8, 127:
			_, size := utf8.DecodeLastRune(typed)
			typed = typed[:len(typed)-size]
		case 21: // Ctrl-U
			typed = typed[:0]
		default:
			if len(typed) == cap(typed) {
				clear(typed)
				return nil, errors.New("the password is too long")
			}
			typed = append(typed, c)
		}
	}
}

// showCodeOnce shows the backup code on the terminal's second screen, which
// keeps no history, and goes on only when its end was typed back.
func showCodeOnce(code string) error {
	in, tty, err := openTerminal()
	if err != nil {
		return errors.New("a terminal is needed to show the backup code")
	}
	defer in.Close()
	defer tty.Close()
	restore, err := secondScreen(tty)
	if err != nil {
		return errors.New("this terminal cannot show the backup code safely. Use another one, such as Windows Terminal")
	}
	defer restore()
	defer tty.WriteString("\x1b[2J\x1b[H\x1b[?1049l")
	for try := 1; try <= 5; try++ {
		tty.WriteString("\x1b[?1049h\x1b[2J\x1b[H" +
			"Ruvrel backup code\n\n  " + code + "\n\n" +
			"Write it on paper now. No photo, no chat, and\n" +
			"do not copy it: the keyboard would keep it.\n" +
			"You see it only this one time.\n\n" +
			"If you forget your password, this code opens\n" +
			"your files. If you lose both, nobody can.\n\n")
		if try > 1 {
			tty.WriteString("That was not the same. Look again.\n\n")
		}
		typed, err := askPassword("Type the last 5 signs of the code: ")
		if err != nil {
			return err
		}
		if strings.EqualFold(strings.TrimSpace(string(typed)), code[len(code)-5:]) {
			return nil
		}
	}
	return errors.New("the backup code was not written down")
}

// Ruvrel: keeps your real .env hidden from AI tools in the terminal.
package main

import (
	"fmt"
	"io"
	"os"
)

const version = "0.1.1"

// Exit codes.
const (
	exitOK     = 0
	exitNotOK  = 1 // the command could not do its job
	exitBadUse = 2 // the command was typed wrong
)

const help = `Ruvrel
Hides your real .env from AI tools.

Usage:
  ruvrel on                 Hide the real .env. A decoy stays in its place
  ruvrel run -- <command>   Start your project with the real values
  ruvrel off                Put the real .env back
  ruvrel check              Find secrets in this project
  ruvrel trap               See if an AI tool kept values of the decoy
  ruvrel report             Write what check finds as a page you can send
  ruvrel receipt            Show the last receipt
  ruvrel password           Change the password
  ruvrel version            Show the version
  ruvrel help               Show this help

In development. Keep a copy of your keys in another safe place.
`

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

// dispatch picks the command and returns the exit code.
func dispatch(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(out, help)
		return exitOK
	}

	name, rest := args[0], args[1:]

	switch name {
	case "help", "-h", "--help":
		fmt.Fprint(out, help)
		return exitOK
	case "version", "-v", "--version":
		fmt.Fprintln(out, "ruvrel", version)
		return exitOK
	case "run":
		return run(rest, out, errOut)
	case "on":
		return turnOn(rest, out, errOut)
	case "off":
		return turnOff(rest, out, errOut)
	case "password":
		return newPassword(rest, out, errOut)
	case "check":
		return check(rest, out, errOut)
	case "trap":
		return trap(rest, out, errOut)
	case "report":
		return report(rest, out, errOut)
	case "receipt":
		return showReceipt(rest, out, errOut)
	default:
		// The typed text is not printed back: it could hold a pasted secret.
		fmt.Fprintln(errOut, "ruvrel: unknown command. Type: ruvrel help")
		return exitBadUse
	}
}

//go:build linux || darwin || windows

package main

import (
	"strings"
	"testing"
)

func TestAdviceForRunningProgram(t *testing.T) {
	x := place{"running program x (1)", 0, "it was started with the value of KEY", true}
	if !strings.HasPrefix(x.advice(), "Close that program") {
		t.Error(x.advice())
	}
}

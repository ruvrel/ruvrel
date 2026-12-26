//go:build linux || darwin || windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// suPlaces are where the usual rooting tools put "su", the program that gives
// root to whoever starts it.
var suPlaces = []string{
	"/debug_ramdisk/su", "/sbin/su", "/system/sbin/su", "/system/bin/su", "/system/xbin/su",
	"/system_ext/bin/su", "/product/bin/su", "/vendor/bin/su", "/odm/bin/su",
	"/su/bin/su", "/magisk/.core/bin/su", "/data/adb/ksu/bin/su", "/data/adb/ap/bin/su",
	"/data/local/su", "/data/local/bin/su", "/data/local/xbin/su", "/data/local/tmp/su",
}

// noRoot refuses to work as root: root reads everything, ruvrel's memory
// included, so nothing can be hidden from it. On a computer, a user who has
// sudo or su is normal and is not refused. On Android, an open su is refused.
// ruvrel never starts su, because that alone could open root.
func noRoot(uid int, android bool, places []string, path, prefix string) error {
	if uid == 0 {
		return errors.New("ruvrel was started as root or administrator, and nothing can be hidden from those. Start it as an ordinary user")
	}
	if !android {
		return nil
	}
	for _, dir := range filepath.SplitList(path) {
		if filepath.IsAbs(dir) {
			places = append(places[:len(places):len(places)], filepath.Join(dir, "su"))
		}
	}
	for _, su := range places {
		info, err := os.Stat(su)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 || termuxHelper(su, prefix) {
			continue
		}
		return errors.New("root is open on this phone (" + printable(su) + "), and nothing can be hidden from root. Turn root off, then try again")
	}
	return nil
}

// termuxHelper is true for Termux's own su: a small script that is there on
// every phone and only looks for a real su in the places above.
func termuxHelper(su, prefix string) bool {
	if prefix == "" || su != filepath.Join(prefix, "bin", "su") {
		return false
	}
	b, err := os.ReadFile(su)
	return err == nil && strings.HasPrefix(string(b), "#!") && strings.Contains(string(b), "No su program found on this device")
}

// checkRoot is replaced in the tests, which may run as root.
var checkRoot = func() error {
	return noRoot(systemUser(), onAndroid, suPlaces, os.Getenv("PATH"), os.Getenv("PREFIX"))
}

// onAndroid is replaced in the tests.
var onAndroid = runtime.GOOS == "android"

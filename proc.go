//go:build linux || darwin || windows

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// aiTools are programs that read a project for an AI. The list can never be
// complete: it catches a mistake, it is not a wall.
var aiTools = []string{
	"claude", "claude-code", "codex", "gemini", "gemini-cli", "aider", "aider-chat", "cursor", "cursor-agent",
	"opencode", "opencode-ai", "goose", "amp", "copilot", "qwen", "qwen-code", "crush", "droid", "auggie", "kiro-cli",
}

// launchers start the program that is named after them.
var launchers = []string{
	"npx", "bunx", "uvx", "pipx", "npm", "pnpm", "yarn", "bun", "node", "python", "python3", "env", "nohup", "setsid", "time",
	"proot-distro", "exec",
}

// plainName turns /bin/claude, Claude.exe and @x/claude-code@latest into the
// bare name.
func plainName(word string) string {
	name, _, _ := strings.Cut(filepath.Base(word), "@")
	name = strings.ToLower(name)
	for _, end := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		name = strings.TrimSuffix(name, end)
	}
	return name
}

// aiTool returns the AI tool that a command would start, or "".
func aiTool(command []string) string {
	for i, word := range command {
		name := plainName(word)
		if slices.Contains(aiTools, name) {
			return name
		}
		if i == 0 && !slices.Contains(launchers, name) {
			break
		}
	}
	return ""
}

// aiRunning names the AI tools that are open now, each one once.
func aiRunning() []string {
	var found []string
	for _, name := range programs() {
		if name = plainName(name); slices.Contains(aiTools, name) && !slices.Contains(found, name) {
			found = append(found, name)
		}
	}
	slices.Sort(found)
	return found
}

// personalFiles are read by shells and tools at every start, or keep what was
// typed. AI tools often load them.
var personalFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_history", ".bash_aliases",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zsh_history", ".config/fish/config.fish",
	".local/share/fish/fish_history", ".netrc", ".npmrc", ".pypirc", ".python_history",
	".node_repl_history", ".local/share/powershell/PSReadLine/ConsoleHost_history.txt",
	"AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", ".git-credentials", ".gitconfig",
}

// containerHomes finds the home folders inside the Linux systems installed with
// proot-distro. On Android, claude runs in one of those.
func containerHomes(prefix string) map[string]string {
	homes := map[string]string{}
	if prefix == "" {
		return homes
	}
	all := filepath.Join(prefix, "var", "lib", "proot-distro", "containers")
	for _, kind := range []string{"root", "home/*"} {
		found, _ := filepath.Glob(filepath.Join(all, "*", "rootfs", kind))
		for _, dir := range found {
			rel, err := filepath.Rel(all, dir)
			if err != nil {
				continue
			}
			container, inside, _ := strings.Cut(rel, "/rootfs/")
			homes[dir] = printable(container + ":/" + inside)
		}
	}
	return homes
}

// personalLeaks looks only for the exact values of .env. Other secrets in
// these files are not ruvrel's business.
func personalLeaks(home, name string, look []needle) (found []place, large int) {
	for _, f := range personalFiles {
		path := filepath.Join(home, f)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxFileSize {
			large++
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, n := range look {
			if at := findWhole(data, n.value); at >= 0 {
				found = append(found, place{name + "/" + f, lineOf(data, at), "the value of " + n.name + " from .env", true})
			}
		}
	}
	return found, large
}

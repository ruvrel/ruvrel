> I used AI to help me build this. I tested everything myself.

<p align="center"><img src="assets/banner.svg" alt="Ruvrel. AI sees a decoy. Your app gets the real keys." width="100%"></p>

<p align="center">
<a href="../../actions/workflows/test.yml"><img src="../../actions/workflows/test.yml/badge.svg" alt="Tests"></a>
</p>

<p align="center">
<a href="https://ruvrel.com"><b>Site</b></a> ·
<a href="#install"><b>Install</b></a> ·
<a href="#start-in-one-minute"><b>Start</b></a> ·
<a href="#how-it-works"><b>How it works</b></a> ·
<a href="#what-it-does-not-do"><b>Limits</b></a>
· <a href="https://ko-fi.com/ruvrel"><b>☕ Buy me a coffee</b></a>
</p>

AI coding tools can read every file in your project, including `.env`.

**Ruvrel** encrypts the real file and leaves a decoy in its place: the same
names, invented values. The AI keeps working. Your program still gets the real
values.

<p align="center"><img src="assets/decoy.svg" alt="Your .env with real values, and the decoy an AI tool finds in its place" width="720"></p>

- **One small file.** No account, no server, no interface, no dependencies.
- **No network code.** Ruvrel itself cannot send your keys anywhere.
- **For every system.** Linux, macOS, Windows, and Android in Termux.
- **It stops when in doubt.** If it cannot protect the file, it says so and does nothing.
- **It can show what AI kept.** Every decoy is unique, so `ruvrel trap` can find copies of it.

## Start in one minute

```sh
cd my-project

# Hide the real .env, leave a decoy
ruvrel on

# Start your project with the real values
ruvrel run -- npm start

# Put the real .env back
ruvrel off
```

Start Claude Code, Cursor or any other AI tool as always, without `ruvrel`. It
finds the decoy.

## See what AI kept

AI tools keep records of what they read on your own disk. `ruvrel trap` looks in
them for the invented values of your decoy.

<p align="center"><img src="assets/trap.svg" alt="Example: ruvrel trap finds the decoy value of STRIPE_KEY in a record of Claude Code" width="720"></p>

## Install

**Linux, macOS and Android (Termux)**

```sh
curl -fsSL https://raw.githubusercontent.com/ruvrel/ruvrel/main/install.sh | sh
```

**Windows, in PowerShell**

```powershell
irm https://raw.githubusercontent.com/ruvrel/ruvrel/main/install.ps1 | iex
```

The script finds your system, downloads one file, compares its SHA-256 sum and
installs it. Read it first if you like: [install.sh](install.sh),
[install.ps1](install.ps1).

### Packages

<details>
<summary><b>Arch Linux, Manjaro</b></summary>

```sh
curl -fLO https://github.com/ruvrel/ruvrel/releases/latest/download/ruvrel-linux-x64.pkg.tar.gz
sudo pacman -U ruvrel-linux-x64.pkg.tar.gz
```

</details>
<details>
<summary><b>Debian, Ubuntu, Mint</b></summary>

```sh
curl -fLO https://github.com/ruvrel/ruvrel/releases/latest/download/ruvrel-linux-x64.deb
sudo apt install ./ruvrel-linux-x64.deb
```

</details>
<details>
<summary><b>Fedora</b></summary>

```sh
curl -fLO https://github.com/ruvrel/ruvrel/releases/latest/download/ruvrel-linux-x64.rpm
sudo dnf install ./ruvrel-linux-x64.rpm
```

</details>
<details>
<summary><b>openSUSE</b></summary>

```sh
curl -fLO https://github.com/ruvrel/ruvrel/releases/latest/download/ruvrel-linux-x64.rpm
sudo zypper install --allow-unsigned-rpm ./ruvrel-linux-x64.rpm
```

</details>
<details>
<summary><b>Alpine</b></summary>

```sh
wget -qO- https://raw.githubusercontent.com/ruvrel/ruvrel/main/install.sh | sh
```

</details>
<details>
<summary><b>From source</b></summary>

It needs Go and nothing else.

```sh
git clone https://github.com/ruvrel/ruvrel
cd ruvrel
go build -o ruvrel .
```

</details>

On an ARM computer, write `arm64` in place of `x64`.

### Files

| System | File |
|---|---|
| Windows | [Intel / AMD](../../releases/latest/download/ruvrel-windows-x64.exe) · [ARM](../../releases/latest/download/ruvrel-windows-arm64.exe) |
| macOS | [Apple M](../../releases/latest/download/ruvrel-macos-arm64) · [Intel](../../releases/latest/download/ruvrel-macos-x64) |
| Linux | [Intel / AMD](../../releases/latest/download/ruvrel-linux-x64) · [ARM](../../releases/latest/download/ruvrel-linux-arm64) |
| Android, Termux | [ARM 64](../../releases/latest/download/ruvrel-android-arm64) |

[SHA256 sums](../../releases/latest/download/SHA256SUMS.txt). The files are not
signed yet, so Windows and macOS may show a warning when you download them in a
browser.

## All commands

| Command | What it does |
|---|---|
| `ruvrel on` | Hide the real `.env`. A decoy stays in its place |
| `ruvrel run -- <command>` | Start your project with the real values |
| `ruvrel off` | Put the real `.env` back |
| `ruvrel check` | Find secrets in this project |
| `ruvrel trap` | See if an AI tool kept values of the decoy |
| `ruvrel report` | Write what check finds as a page you can send |
| `ruvrel receipt` | Show the last receipt |
| `ruvrel password` | Change the password |

## How it works

- The real `.env` is encrypted with AES-256-GCM. One copy is in your home
  folder, a second one in the project, in `.env.ruvrel`.
  [FORMAT.md](FORMAT.md) describes the file, so you never depend on ruvrel to
  open it.
- The password is asked only in your terminal. A backup code, shown once, opens
  the file if you forget the password. If you lose both, nobody can help you.
- `ruvrel run` gives the real values only to the command that you start, and
  refuses to start the AI tools that it knows.

## What it does not do

- It does not hide what an AI tool has read before. Change those keys.
  `ruvrel on` does not start while a value of `.env` is still in the records of
  the AI tools it knows, or in what Git keeps. It cannot see every copy.
- An AI tool that can edit your project can change its code, so that the code
  gives the values away the next time you use `ruvrel run`. Look at the changes first.
- A program that you start with `ruvrel run` has the real values. It can print
  them, and a tool that watches it can see that.
- It does not protect against root, an administrator, or malware that records
  your keyboard.
- `ruvrel trap` can miss a copy: finding nothing proves nothing. It looks in the
  records of Claude Code, Codex, Cursor, Gemini CLI and OpenCode, but only
  Claude Code was tried with the real tool so far.
- On Windows it cannot see the environment and the command line of other
  programs. On macOS it cannot see who has `.env` open.

## Tested

The automatic tests pass on Linux, macOS and Windows. The install commands are
tried there too, and on Arch, Debian, Ubuntu, Fedora, openSUSE and Alpine. It was
also used by hand on Android, in Termux. It is still in development, and nobody outside the
project has reviewed the security yet. Keep a copy of your keys in another safe
place.

Found a weak point? See [SECURITY.md](SECURITY.md). A good report is the best
help this project can get.

## Similar tools

Other tools have a similar aim, for example Cloak, Tene and enject. Look at
them too, and take the one that fits you.

## Support

Ruvrel is free. If it saved you a key:

<a href="https://ko-fi.com/ruvrel"><img src="assets/coffee.svg" alt="Buy me a coffee" height="56"></a>


## License

[MIT](LICENSE). The fonts inside the site page are under the SIL Open Font
License 1.1.

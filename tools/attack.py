#!/usr/bin/env python3
"""Attacks ruvrel the way a program of the same user could, and checks that no
real value is shown and that .env is never lost.

Usage: python3 tools/attack.py path/to/ruvrel [seed]

Only invented values, in a temporary folder. Started as root, it tests that ruvrel
refuses root and then goes on as an ordinary user. Linux only.
"""
import base64, os, platform, pty, random, re, select, shutil, signal, stat, subprocess, sys, tempfile, time

CMD, STORE, SPARE = 'ruvrel', '.ruvrel', '.env.ruvrel'
PW, NEW, NOBODY = 'seven quiet camels', 'nine loud green boats', 65534
KEY, DBPW = 'sk-INVENTED-one-22', 'INVENTEDpw9'
REAL = f'# invented values only\nAPI_KEY={KEY}\nDB=postgres://u:{DBPW}@h/d\nPORT=3000\n'
PROMPT = re.compile(rb'(New password: |The same again: |of the code: |ruvrel password: |or backup code: )')
CODE = re.compile(rb'(?:[0-9A-Z]{5}-){4}[0-9A-Z]{5}')
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(1 << 30)
PROOT = 'proot' in platform.release().lower()
random.seed(SEED)

passed = failed = 0


def ok(name, good, info=''):
    global passed, failed
    passed, failed = passed + bool(good), failed + (not good)
    print(('PASS  ' if good else 'FAIL  ') + name, flush=True)
    if not good:
        print('      ' + str(info)[-1500:].replace('\n', '\n      '), flush=True)


def shows(data):
    """True when data holds a real value: as it is, in base64 at any offset, or in hex."""
    if isinstance(data, str):
        data = data.encode(errors='surrogateescape')
    for value in (KEY.encode(), DBPW.encode()):
        forms = [value, value.hex().encode(), value.hex().upper().encode()]
        for skip in range(3):
            forms.append(base64.b64encode(b'\0' * skip + value)[4 if skip else 0:-4])
        if any(f in data for f in forms):
            return True
    return False


class Box:
    """A home folder with one project in it."""

    def __init__(self):
        self.home = os.path.join(TOP, 'home')
        self.dir = os.path.join(self.home, 'work', 'ruvrel-test')
        self.env = {'HOME': self.home, 'PATH': os.environ['PATH'], 'TERM': 'xterm', 'LC_ALL': 'C.UTF-8'}
        self.fresh()

    def fresh(self):
        shutil.rmtree(self.home, ignore_errors=True)
        os.makedirs(self.dir)
        self.put('.env', REAL)

    def path(self, name):
        return os.path.join(self.dir, name)

    def put(self, name, text, mode=0o600):
        with open(self.path(name), 'w' if isinstance(text, str) else 'wb') as f:
            f.write(text)
        os.chmod(self.path(name), mode)

    def get(self, name='.env'):
        try:
            with open(self.path(name), 'rb') as f:
                return f.read().decode(errors='surrogateescape')
        except OSError:
            return None

    def save(self, name):
        shutil.rmtree(os.path.join(TOP, name), ignore_errors=True)
        shutil.copytree(self.home, os.path.join(TOP, name), symlinks=True)

    def load(self, name):  # the same path again, because the hidden copy is tied to it
        shutil.rmtree(self.home, ignore_errors=True)
        shutil.copytree(os.path.join(TOP, name), self.home, symlinks=True)

    def files(self):
        return [os.path.join(d, f) for d, _, fs in os.walk(self.home) for f in fs]

    def hidden(self):
        found = [f for f in self.files() if os.path.basename(f) == 'hidden']
        return found[0] if found else None

    def ruvrel(self, *args, pw=(PW,), new=(PW, PW), hook=None, during=None, env=None, timeout=90, before=None):
        """Runs ruvrel on a terminal of its own and types the answers."""
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.chdir(self.dir)
                if before:
                    before()
                os.execve(RUVREL, [CMD, *args], env or self.env)
            finally:
                os._exit(127)
        buf, seen, end = b'', 0, time.time() + timeout
        pw, new, self.code, self.pid = list(pw), list(new), getattr(self, 'code', None), pid
        while True:
            if during:
                during(self, pid)
            if select.select([fd], [], [], 0 if during else .02)[0]:
                try:
                    more = os.read(fd, 65536)
                except OSError:
                    break
                if not more:
                    break
                buf += more
            for m in list(PROMPT.finditer(buf, seen)):
                seen = m.end()
                if hook:
                    hook(self, fd, pid, m.group().decode())
                if m.group() == b'of the code: ':
                    self.code = CODE.findall(buf)[-1].decode()
                    say = self.code[-5:]
                elif m.group() in (b'New password: ', b'The same again: '):
                    say = new.pop(0) if new else '\x03'
                else:
                    say = pw.pop(0) if pw else '\x03'
                time.sleep(.03)
                try:
                    os.write(fd, say.encode() + (b'' if say == '\x03' else b'\r'))
                except OSError:
                    pass
            if time.time() > end:
                os.kill(pid, 9)
                buf += b'\n[the test stopped it: too slow]'
                break
        _, status = os.waitpid(pid, 0)
        os.close(fd)
        return buf.decode(errors='replace'), os.waitstatus_to_exitcode(status)

    def alone(self, *args):
        """Runs ruvrel as an AI tool does: without a terminal."""
        r = subprocess.run([RUVREL, *args], cwd=self.dir, env=self.env, input=(PW + '\n') * 4, capture_output=True,
                           text=True, start_new_session=True, timeout=60)
        return r.stdout + r.stderr, r.returncode

    def sh(self, script):
        return subprocess.run(['bash', '-c', script], cwd=self.dir, env=self.env, capture_output=True, timeout=60).stdout

    def leaks(self):
        """Files under the home folder that hold a real value."""
        return [f for f in self.files() if shows(open(f, 'rb').read())]

    def comes_back(self, **k):
        out, code = self.ruvrel('off', **k)
        return code == 0 and self.get() == REAL and not self.hidden() and self.get(SPARE) is None, out


def flip(path, at=None):
    with open(path, 'rb') as f:
        data = bytearray(f.read())
    data[len(data) // 2 if at is None else at] ^= 1
    with open(path, 'wb') as f:
        f.write(data)


def reading(b):
    print('\nWhat any program can read while ruvrel is on')
    b.fresh()
    os.chmod(b.path('.env'), 0o644)
    out, code = b.ruvrel('on')
    if PROOT and 'protect its memory' in out:
        ok('ruvrel refuses to work in proot, which leaves its memory open', code == 1 and b.get() == REAL and not b.hidden(), out)
        return False
    ok('ruvrel on works on a terminal', code == 0, out)
    ok('the password and the values are never on the screen', PW not in out and not shows(out), out)
    ok('.env is a decoy with the same names', b.get() != REAL and 'API_KEY=' in b.get() and 'PORT=3000' in b.get() and not shows(b.get()))
    ok('no file in the home folder holds a real value', not b.leaks(), b.leaks())
    ok('cat, grep -r and find show nothing', not shows(b.sh('cat .env* ; grep -ra INVENTED ~ ; find ~ -type f -exec base64 -w0 {} +')))
    modes = {f: stat.S_IMODE(os.lstat(f).st_mode) for f in b.files()}
    ok('every file of ruvrel is closed to other users (600)', all(m == 0o600 for f, m in modes.items() if STORE in f or '.env' in f), modes)
    code_text = b.code
    ok('the backup code is stored nowhere', code_text and not any(code_text.replace('-', '') in open(f, 'rb').read().decode('latin1').replace('-', '') for f in b.files()))
    b.save('on')
    for command in ('check', 'trap', 'report', 'receipt', 'version', 'help'):
        out, _ = b.ruvrel(command)
        ok(f'ruvrel {command} shows no value', not shows(out) and not b.leaks(), out)
    return True


def without_a_person(b):
    print('\nWhat an AI tool can start by itself')
    b.load('on')
    marker = os.path.join(TOP, 'started')
    for args in (('run', '--', 'touch', marker), ('off',), ('password',), ('check',), ('on',)):
        out, code = b.alone(*args)
        ok(f'ruvrel {args[0]} without a terminal is refused', code != 0 and not shows(out) and not os.path.exists(marker) and not shows(b.get()), out)
    out, code = b.ruvrel('run', '--', 'touch', marker, pw=['wrong password 1', 'wrong password 2', 'wrong password 3', PW])
    ok('three wrong passwords end it', code == 1 and not os.path.exists(marker), out)
    out, code = b.ruvrel('off', pw=['\x03'])
    ok('Ctrl-C at the password changes nothing', code != 0 and not shows(b.get()) and b.hidden(), out)
    tools = os.path.join(TOP, 'tools')
    os.makedirs(tools, exist_ok=True)
    for name in ('claude', 'codex', 'gemini', 'npx'):
        with open(os.path.join(tools, name), 'w') as f:
            f.write(f'#!/bin/sh\ntouch {marker}\n')
        os.chmod(os.path.join(tools, name), 0o755)
    env = {**b.env, 'PATH': tools + ':' + b.env['PATH']}
    bad = []
    for line in ('claude', tools + '/claude', 'codex', 'gemini', 'npx claude', 'npx -y @anthropic-ai/claude-code', 'env claude', 'nohup claude'):
        out, code = b.ruvrel('run', '--', *line.split(), env=env)
        if code != 1 or os.path.exists(marker) or 'does not start' not in out:
            bad.append((line, out))
    ok('ruvrel run does not start the AI tools it knows', not bad, bad)


def running(b):
    print('\nWhile a project runs with the real values')
    b.load('on')
    app = ('import os,sys\n'
           f'good = os.environ["API_KEY"] == "{KEY[:4]}" + "{KEY[4:]}" and os.environ["PORT"] == "3000"\n'
           'print("GOOD" if good else "BAD", "DECOY" if "INVENT" + "ED" not in open(".env").read() else "OPEN")\n'
           'sys.exit(7)\n')
    b.put('app.py', app)
    out, code = b.ruvrel('run', '--', sys.executable, 'app.py')
    ok('the project gets the real values, .env stays the decoy', code == 7 and 'GOOD DECOY' in out, (code, out))
    os.remove(b.path('app.py'))
    ok('nothing real was written to the disk', not b.leaks(), b.leaks())
    b.put('.env', b.get() + 'ADDED=by-another-program\n')
    out, code = b.ruvrel('run', '--', 'true')
    ok('an edited decoy is noticed', code == 0 and 'was edited' in out, out)
    out, code = b.ruvrel('off')
    ok('off keeps the edit beside the original', b.get() == REAL and 'ADDED' in (b.get('.env.ruvrel-changed') or ''), out)


def memory(b):
    print('\nWhile ruvrel waits for the password')
    b.load('on')
    seen = {}

    def look(box, fd, pid, prompt):
        for part in ('mem', 'environ', 'maps', 'fd', 'auxv'):
            p = f'/proc/{pid}/{part}'
            try:
                if part == 'fd':
                    [os.readlink(f'{p}/{x}') for x in os.listdir(p)]
                else:
                    with open(p, 'rb') as f:
                        if part == 'mem':
                            f.seek(0x400000)
                        f.read(64)
                seen[part] = 'open'
            except OSError as e:
                seen[part] = e.strerror
        trace = ('import ctypes,sys,os\nl=ctypes.CDLL(None,use_errno=True)\nr=l.ptrace(16,int(sys.argv[1]),0,0)\n'
                 'print("open" if r==0 else os.strerror(ctypes.get_errno()))\nr==0 and l.ptrace(17,int(sys.argv[1]),0,0)')
        seen['ptrace'] = subprocess.run([sys.executable, '-c', trace, str(pid)], capture_output=True, text=True).stdout.strip()

    out, code = b.ruvrel('off', hook=look, env={**b.env, 'NOTE': 'x'})
    if PROOT:
        print('----  its memory: proot leaves it open, ruvrel itself must refuse to work here')
    else:
        ok('its memory, environment and files are closed, no debugger', seen and 'open' not in seen.values(), seen)
    for name in ('QUIT', 'ABRT', 'SEGV', 'TERM', 'HUP', 'INT'):
        b.load('on')

        def hit(box, fd, pid, prompt, sig=getattr(signal, 'SIG' + name)):
            os.write(fd, PW[:9].encode())
            time.sleep(.05)
            os.kill(pid, sig)
        out, code = b.ruvrel('off', hook=hit, pw=['\x03'])
        cores = [f for f in b.files() if 'core' in os.path.basename(f)]
        ok(f'SIG{name} at the password: nothing shown, nothing lost', code != 0 and PW[:9] not in out and not shows(out) and not cores and b.comes_back()[0], out)


def damage(b):
    print('\nWhen another program damages the files of ruvrel')
    b.load('on')
    b.code = getattr(b, 'code', None)
    store = os.path.join(b.home, STORE)
    ways = {
        "ruvrel's folder deleted": lambda: shutil.rmtree(store),
        'the copy in the project deleted': lambda: os.remove(b.path(SPARE)),
        'the hidden copy changed by one bit': lambda: flip(b.hidden()),
        'the hidden copy cut short': lambda: os.truncate(b.hidden(), 20),
        'the hidden copy empty': lambda: os.truncate(b.hidden(), 0),
        'the copy in the project is junk': lambda: b.put(SPARE, 'junk'),
        'the key file is junk': lambda: open(os.path.join(store, 'key'), 'w').write('junk'),
        'the key file deleted': lambda: os.remove(os.path.join(store, 'key')),
        '.env deleted': lambda: os.remove(b.path('.env')),
        '.env replaced by a folder that is empty': lambda: (os.remove(b.path('.env')), os.mkdir(b.path('.env')), os.rmdir(b.path('.env'))),
        'the project renamed': None,
    }
    for name, way in ways.items():
        b.load('on')
        old = b.dir
        if way:
            way()
        else:
            os.rename(b.dir, b.dir + '-2')
            b.dir += '-2'
        good, out = b.comes_back()
        if b.get(SPARE) == 'junk':
            good = b.get() == REAL and 'You can delete it' in out
        ok(name + ': the real .env comes back', good, out)
        b.dir = old
    b.load('on')
    import json
    key = os.path.join(store, 'key')
    k = json.load(open(key))
    box = bytearray(base64.b64decode(k['locked_main_key']))
    box[20] ^= 1
    k['locked_main_key'] = base64.b64encode(box).decode()
    json.dump(k, open(key, 'w'))
    good, out = b.comes_back()
    ok('the lock in the key file changed: the real .env comes back', good, out)
    b.load('on')
    flip(b.hidden())
    b.put(SPARE, 'junk')
    out, code = b.ruvrel('off')
    ok('both copies damaged: it stops, and says so', code != 0 and not shows(out) and 'damaged' in out and not shows(b.get()), out)
    good, out = (b.load('on'), b.comes_back(pw=[b.code]))[1]
    ok('the backup code opens it too', good, out)
    b.load('on')
    victim = os.path.join(b.home, 'victim')
    with open(victim, 'w') as f:
        f.write('mine')
    os.remove(b.path('.env'))
    os.symlink(victim, b.path('.env'))
    good, out = b.comes_back()
    ok('.env replaced by a link: the other file is not touched', good and open(victim).read() == 'mine' and not os.path.islink(b.path('.env')), out)
    b.load('on')
    receipts = [f for f in b.files() if os.path.basename(f) == 'receipts'][0]
    text = open(receipts).read()
    with open(receipts, 'w') as f:
        f.write(text.replace('"hidden_values":2', '"hidden_values":9'))
    out, code = b.ruvrel('receipt')
    ok('a changed receipt is noticed', code != 0 and 'changed or damaged' in out, out)
    b.load('on')
    moved = {}

    def swap(box, fd, pid, prompt):
        if not moved:
            os.rename(box.dir, box.dir + '-real')
            os.mkdir(box.dir)
            moved[1] = 1
    out, code = b.ruvrel('off', hook=swap)
    empty = os.listdir(b.dir)
    os.rmdir(b.dir) if not empty else None
    os.rename(b.dir + '-real', b.dir)
    ok('the folder swapped at the password: nothing is written in the wrong one', code != 0 and not empty and b.comes_back()[0], (out, empty))


def refusing(b):
    print('\nWhen ruvrel on must refuse')
    b.fresh()
    b.ruvrel('on')
    b.ruvrel('off')
    b.save('off')
    git = lambda: subprocess.run(['git', 'init', '-q', b.dir], check=True)
    ways = {
        'a value in ~/.bashrc': lambda: open(os.path.join(b.home, '.bashrc'), 'w').write(f'export API_KEY={KEY}\n'),
        'a value in the command history': lambda: open(os.path.join(b.home, '.bash_history'), 'w').write(f'curl -H {KEY}\n'),
        'a value in another file': lambda: b.put('config.js', f'const k = "{KEY}"\n'),
        'a backup of .env': lambda: b.put('.env.bak', REAL),
        '.env is a link': lambda: (os.rename(b.path('.env'), os.path.join(b.home, 'e')), os.symlink(os.path.join(b.home, 'e'), b.path('.env'))),
        '.env has a second name': lambda: os.link(b.path('.env'), os.path.join(b.home, 'second')),
    }
    if shutil.which('git'):
        ways['Git could send the encrypted copy'] = git
    for name, way in ways.items():
        b.load('off')
        try:
            way()
        except OSError as e:
            print(f'----  {name}: not possible here ({e.strerror})')
            continue
        out, code = b.ruvrel('on')
        ok(name, code == 1 and 'NOT protected' in out and not shows(out) and b.get() == REAL and not b.hidden() and b.get(SPARE) is None, out)
    b.load('off')
    p = subprocess.Popen(['sleep', '60'], env={'API_KEY': KEY, 'PATH': b.env['PATH']})
    out, code = b.ruvrel('on')
    ok('a running program was started with a value', code == 1 and b.get() == REAL, out)
    p.kill(), p.wait()
    with open(b.path('.env')) as held:
        out, code = b.ruvrel('on')
        ok('.env is open in another program', code == 1 and b.get() == REAL, out)
    b.load('off')
    os.mkfifo(b.path('pipe'))
    out, code = b.ruvrel('on', timeout=60)
    ok('a pipe in the project does not hang it', code == 0 and not shows(b.get()), out)
    b.load('off')
    done = {}

    def edit(box, fd, pid, prompt):
        if not done:
            done[1] = 1
            box.put('.env', REAL + 'LATE=q8W3e5R7t9Y1u3I5\n')
    out, code = b.ruvrel('on', hook=edit)
    ok('.env edited while the password is typed', code == 1 and 'LATE' in b.get() and not b.hidden(), out)


def full_disk(b):
    print('\nWhen the disk refuses to write')
    import resource
    for size in (0, 100, 400, 700):
        limit = lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))
        b.load('off')
        out, code = b.ruvrel('on', before=limit)
        ok(f'on, room for {size} bytes: .env is whole', b.get() == REAL or (not shows(b.get()) and b.comes_back()[0]), (code, out))
        b.load('on')
        out, code = b.ruvrel('off', before=limit)
        ok(f'off, room for {size} bytes: .env is whole', b.get() == REAL or b.comes_back()[0], (code, out))
        b.load('on')
        out, code = b.ruvrel('password', new=(NEW, NEW), before=limit)
        back = b.comes_back(pw=[PW, NEW])
        ok(f'password, room for {size} bytes: .env is whole', back[0], (code, out, back[1]))


def killed(b, rounds):
    print(f'\nKilled at a random moment, {rounds} times each')
    names = lambda box: [sorted((e.name, e.stat(follow_symlinks=False).st_mtime_ns, e.inode()) for e in os.scandir(d)) for d in dirs if os.path.isdir(d)]
    for action, start in (('on', 'off'), ('off', 'on'), ('password', 'on')):
        b.load(start)
        dirs = [b.dir, os.path.join(b.home, STORE)] + [os.path.dirname(f) for f in b.files() if os.path.basename(f) == 'lock']
        first, end = [None], [0]

        def watch(box, pid):
            try:
                now = names(box)
            except OSError:
                return  # a file went away in between
            if first[0] is None:
                first[0] = now
            elif now != first[0]:
                first[0], end[0] = now, time.time()
                start_at.append(end[0])
        start_at = []
        b.ruvrel(action, new=(NEW, NEW), during=watch)
        whole = max(.004, (start_at[-1] - start_at[0]) if start_at else .02)
        bad, hits = [], 0
        for n in range(rounds):
            b.load(start)
            wait, state = random.uniform(0, whole * 1.1), {}

            def cut(box, pid):
                if 'at' not in state:
                    try:
                        now = names(box)
                    except OSError:
                        now = None
                    if now != state.setdefault('first', now):
                        state['at'] = time.time() + wait
                if 'at' in state and time.time() >= state['at'] and 'dead' not in state:
                    state['dead'] = 1
                    try:
                        os.kill(pid, 9)
                    except OSError:
                        pass
            out, code = b.ruvrel(action, new=(NEW, NEW), during=cut)
            hits += code == -9
            text = b.get()
            if text is None or (shows(text) and text != REAL):
                bad.append((n, 'broken .env', text))
                continue
            if text != REAL or b.hidden() or b.get(SPARE):
                good, out = b.comes_back(pw=[PW, NEW, NEW]) if (b.hidden() or b.get(SPARE)) else (False, 'no copy left')
                if not good:
                    bad.append((n, 'not back', out))
                    continue
            left = [f for f in b.files() if 'ruvrel-tmp' in f and b.dir in f]
            if left:  # the next command of ruvrel must clean these
                b.ruvrel('on', pw=[PW, NEW, NEW])
                left = [f for f in b.files() if 'ruvrel-tmp' in f and b.dir in f]
                if left:
                    bad.append((n, 'left behind', left))
        ok(f'{action}: .env always whole ({hits} of {rounds} were cut off in the middle)', not bad and hits, bad[:3])


def main():
    b = Box()
    print(f'ruvrel attack test. Linux {platform.release()}, {platform.machine()}, seed {SEED}')
    if PROOT:
        print('This is proot, not a normal Linux.')
    if not reading(b):
        print('\nThe other attacks need Termux itself or a normal Linux.')
        return failed
    without_a_person(b)
    running(b)
    memory(b)
    damage(b)
    refusing(b)
    full_disk(b)
    killed(b, int(os.environ.get('ROUNDS', 25)))
    print(f'\nRESULT: {passed} passed, {failed} failed')
    return failed


if __name__ == '__main__':
    if not sys.platform.startswith('linux') or len(sys.argv) < 2:
        sys.exit(__doc__)
    TOP = os.path.realpath(tempfile.mkdtemp(prefix='ruvrel-attack-'))
    try:
        RUVREL = os.path.join(TOP, CMD)
        shutil.copy(sys.argv[1], RUVREL)
        os.chmod(RUVREL, 0o755)
        if os.getuid() == 0:
            r = subprocess.run([RUVREL, 'on'], cwd=TOP, env={'HOME': TOP, 'PATH': os.environ['PATH']}, capture_output=True, text=True)
            ok('ruvrel refuses to work as root', r.returncode == 1 and 'started as root' in r.stderr, r)
            for d, _, fs in os.walk(TOP):
                for f in [d, *[os.path.join(d, x) for x in fs]]:
                    os.chown(f, NOBODY, NOBODY)
            os.setgroups([]), os.setgid(NOBODY), os.setuid(NOBODY)
        os.umask(0o022)
        failed_now = main()
    finally:
        shutil.rmtree(TOP, ignore_errors=True)
    sys.exit(1 if failed_now else 0)

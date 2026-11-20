#!/usr/bin/env python3
"""
opsh - a mini-shell written in Python   (Systèmes d'Exploitation - UIR/ESIN)
============================================================================
    python3 opsh.py               interactive mode   (prompt: opsh>)
    python3 opsh.py script.opsh   script mode        (if / for / while)

How one command line travels through opsh:

  read line -> save in history -> expand $VAR ${VAR} $? $! $((..)) $(..) `..`
            -> split on '->' (our pipe) -> for each piece: split words,
               find > >> < and & -> builtin? run it : fork() + execvp()
            -> wait for the children (or not, if '&') -> store $?
"""

import os
import re
import shlex
import signal
import sys

try:
    import readline          # arrow keys, history, TAB completion
except ImportError:          # (not available on every platform)
    readline = None

# ---------------------------------------------------------------- tables
# opsh name -> real Linux program (these are NOT builtins: we fork+exec them)
# ---- box B1 (Person B): the tables ALIASES and BUILTINS
ALIASES = {
    "list": "ls",
    "show": "cat",
    "newfile": "touch",
    "newdir": "mkdir",
    "remove": "rm",
    "copy": "cp",
    "move": "mv",
}
# builtins run INSIDE the shell (go must change the shell's own folder, quit
# must stop the shell itself, export must change the shell's environment...)
BUILTINS = ["go", "quit", "path", "say", "osinfo", "export", "past", "info", "jobs", "fg"]
HISTORY_FILE = os.path.expanduser("~/.opsh_history")
RC_FILE = os.path.expanduser("~/.opshrc")


class Op(str):
    """An operator token (< > >> &) that was NOT inside quotes."""


class Opsh:
    def __init__(self):
        self.vars = {}            # shell variables (not exported)
        self.last_status = 0      # $?
        self.last_bg_pid = ""     # $!
        self.history = []
        self.jobs = {}            # job number -> (pid, command text)
        self.next_job = 1
        # SIGCHLD: a child changed state -> reap finished BACKGROUND jobs
        signal.signal(signal.SIGCHLD, self.on_sigchld)

    # ================================================================
    # SIGNALS
    # ================================================================
    # ---- box B6 (Person B): on_sigchld
    def on_sigchld(self, signum, frame):
        """A child changed state. Collect the finished BACKGROUND jobs only
        (waitpid with WNOHANG on their own PID), so they do not stay zombies.
        Foreground children are NOT touched here: wait_for() collects them."""
        for num, (pid, text) in list(self.jobs.items()):
            try:
                done, _ = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:          # already collected (by fg...)
                done = pid
            if done == pid:
                self.jobs.pop(num, None)
                print(f"[{num}]+ Done    {text}", flush=True)
        if not self.jobs:
            self.next_job = 1

    # ================================================================
    # EXPANSION  ($VAR, ${VAR}, $?, $!, $$, $((...)), $(...), `...`)
    # ================================================================
    # ---- box C2 (Person C): get_var
    def get_var(self, name):
        if name == "?":
            return str(self.last_status)
        if name == "!":
            return str(self.last_bg_pid)
        if name == "$":
            return str(os.getpid())
        if name in self.vars:
            return self.vars[name]
        return os.environ.get(name, "")

    # ---- box C3 (Person C): expand
    @staticmethod
    def _protect(value, in_double):
        """Paste a value so that the parser (shlex) sees it as plain words:
        a '>' or a quote coming from a variable must not become an operator."""
        if in_double:
            return re.sub(r'(["\\$`])', r"\\\1", value)
        return " ".join(shlex.quote(w) for w in value.split())

    def expand(self, line):
        out = []
        i, n = 0, len(line)
        quote = None                           # None, "'" or '"'
        while i < n:
            c = line[i]
            if quote == "'":                   # '...' : nothing is expanded
                out.append(c)
                if c == "'":
                    quote = None
                i += 1
            elif c == "\\" and i + 1 < n:      # \$ stays a real dollar
                out.append(line[i:i + 2])
                i += 2
            elif c in "'\"" and quote is None:
                quote = c
                out.append(c)
                i += 1
            elif c == '"' and quote == '"':
                quote = None
                out.append(c)
                i += 1
            elif c == "`":                     # `cmd`
                j = line.find("`", i + 1)
                if j < 0:
                    raise SyntaxError("missing `")
                out.append(self._protect(self.capture(line[i + 1:j]), quote))
                i = j + 1
            elif c == "$" and i + 1 < n:
                nxt = line[i + 1]
                if line.startswith("$((", i):  # $((arithmetic))
                    j = self.matching_paren(line, i + 1)
                    if line[j - 1] != ")":
                        raise SyntaxError("missing ))")
                    expr = self.expand(line[i + 3:j - 1])
                    expr = re.sub(r"[A-Za-z_][A-Za-z0-9_]*",
                                  lambda m: self.get_var(m.group()) or "0", expr)
                    out.append(str(self.arith(expr)))
                    i = j + 1
                elif nxt == "(":               # $(command)
                    j = self.matching_paren(line, i + 1)
                    out.append(self._protect(self.capture(line[i + 2:j]), quote))
                    i = j + 1
                elif nxt == "{":               # ${NAME}
                    j = line.find("}", i + 2)
                    if j < 0:
                        raise SyntaxError("missing }")
                    out.append(self._protect(self.get_var(line[i + 2:j]), quote))
                    i = j + 1
                elif nxt in "?!$":             # $? $! $$
                    out.append(self.get_var(nxt))
                    i += 2
                else:
                    m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", line[i + 1:])
                    if m:                      # $NAME
                        out.append(self._protect(self.get_var(m.group()), quote))
                        i += 1 + m.end()
                    else:                      # a $ alone stays a $
                        out.append(c)
                        i += 1
            else:
                out.append(c)
                i += 1
        return "".join(out)

    # ---- box C4 (Person C): matching_paren
    @staticmethod
    def matching_paren(s, start):
        """s[start] is '(' : return the index of the ')' that closes it."""
        depth = 0
        for k in range(start, len(s)):
            if s[k] == "(":
                depth += 1
            elif s[k] == ")":
                depth -= 1
                if depth == 0:
                    return k
        raise SyntaxError("missing )")

    # ---- box C5 (Person C): arith
    @staticmethod
    def arith(expr):
        """Whole-number arithmetic: + - * / % and ( ). We read the expression
        with Python's parser (ast) and accept ONLY numbers and these operators,
        so nothing dangerous (like __import__) can ever be run."""
        import ast

        def tdiv(a, b):                       # 1//0 raises ZeroDivisionError
            q = abs(a) // abs(b)
            return q if (a < 0) == (b < 0) else -q

        ops = {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b,
               ast.Mult: lambda a, b: a * b,
               ast.Div: lambda a, b: tdiv(a, b),                    # cut toward 0 like bash
               ast.FloorDiv: lambda a, b: a // b,
               ast.Mod: lambda a, b: a - b * tdiv(a, b)}

        def ev(node):
            if isinstance(node, ast.Constant) and type(node.value) is int:
                return node.value
            if isinstance(node, ast.BinOp) and type(node.op) in ops:
                return ops[type(node.op)](ev(node.left), ev(node.right))
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
                v = ev(node.operand)
                return -v if isinstance(node.op, ast.USub) else v
            raise SyntaxError(f"bad arithmetic: {expr.strip()}")

        if not re.fullmatch(r"[0-9+\-*/%() \t]*", expr):
            raise SyntaxError(f"bad arithmetic: {expr.strip()}")
        try:
            tree = ast.parse(expr.strip() or "0", mode="eval")
        except SyntaxError:
            raise SyntaxError(f"bad arithmetic: {expr.strip()}") from None
        return ev(tree.body)

    # ---- box C6 (Person C): capture
    def capture(self, cmdline):
        """Run cmdline in a child whose fd 1 is a pipe; return what it printed
        (without the last newlines), like $(...) in bash."""
        sys.stdout.flush()                     # don't copy our buffer into the child
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:                           # CHILD: a copy of the shell
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            self.jobs = {}
            os.close(r)
            os.dup2(w, 1)
            os.close(w)
            try:
                self.run_line(cmdline)
            finally:
                sys.stdout.flush()
                os._exit(self.last_status)
        os.close(w)                            # PARENT: read until EOF
        chunks = []
        while True:
            data = os.read(r, 4096)
            if not data:
                break
            chunks.append(data)
        os.close(r)
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
        return b"".join(chunks).decode(errors="replace").rstrip("\n")

    # ================================================================
    # PARSING
    # ================================================================
    # ---- box C1 (Person C): split_pipes
    @staticmethod
    def split_pipes(line):
        """Cut the line on '->' (our pipe), but never inside quotes."""
        parts, cur, quote, i = [], [], None, 0
        while i < len(line):
            c = line[i]
            if quote:
                if c == quote:
                    quote = None
            elif c in "'\"":
                quote = c
            elif c == "\\" and i + 1 < len(line):
                cur.append(line[i:i + 2])
                i += 2
                continue
            elif line.startswith("->", i):
                parts.append("".join(cur).strip())
                cur = []
                i += 2
                continue
            cur.append(c)
            i += 1
        parts.append("".join(cur).strip())
        return parts

    @staticmethod
    def tokenize(text):
        """Split into words like the shell: quotes are removed, and an
        UNQUOTED < > >> & becomes an Op (a quoted '>' stays a normal word)."""
        words, cur, has_word, i, n = [], [], False, 0, len(text)

        def flush():
            if has_word:
                words.append("".join(cur))
            cur.clear()

        while i < n:
            c = text[i]
            if c in " \t\n":
                flush()
                has_word = False
            elif c == "\\":
                if i + 1 < n:
                    cur.append(text[i + 1])
                    i += 1
                has_word = True
            elif c == "'":
                j = text.find("'", i + 1)
                if j < 0:
                    raise ValueError("No closing quotation")
                cur.append(text[i + 1:j])
                has_word, i = True, j
            elif c == '"':
                i += 1
                while i < n and text[i] != '"':
                    if text[i] == "\\" and i + 1 < n and text[i + 1] in '"\\$`':
                        i += 1
                    cur.append(text[i])
                    i += 1
                if i >= n:
                    raise ValueError("No closing quotation")
                has_word = True
            elif c in "<>&":
                flush()
                has_word = False
                op = ">>" if text.startswith(">>", i) else c
                words.append(Op(op))
                i += len(op) - 1
            else:
                cur.append(c)
                has_word = True
            i += 1
        flush()
        return words

    # ---- box B2 (Person B): parse_command
    @staticmethod
    def parse_command(text):
        """'wc -l < in.txt >> out.txt &'  ->
           (argv, infile, outfile, append, background)"""
        words = Opsh.tokenize(text)
        argv, infile, outfile, append, background = [], None, None, False, False
        i = 0
        while i < len(words):
            w = words[i]
            if isinstance(w, Op) and w in ("<", ">", ">>"):
                if i + 1 >= len(words) or isinstance(words[i + 1], Op):
                    raise SyntaxError(f"missing file name after {w}")
                if w == "<":
                    infile = str(words[i + 1])
                else:
                    outfile, append = str(words[i + 1]), w == ">>"
                i += 2
                continue
            if isinstance(w, Op) and w == "&":
                if i != len(words) - 1:
                    raise SyntaxError("'&' must be at the end of the line")
                background = True
            elif isinstance(w, Op):
                raise SyntaxError(f"unexpected '{w}'")
            else:
                argv.append(str(w))
            i += 1
        if argv and argv[0] in ALIASES:        # list -> ls, show -> cat ...
            argv[0] = ALIASES[argv[0]]
        return argv, infile, outfile, append, background

    # ================================================================
    # BUILTINS (run INSIDE the shell process)
    # ================================================================
    # ---- box B3 (Person B): builtin
    def builtin(self, argv):
        name, args = argv[0], argv[1:]
        if name == "say":
            print(" ".join(args))
        elif name == "path":
            print(os.getcwd())
        elif name == "osinfo":
            print("Systèmes d'Exploitation -- UIR/ESIN")
        elif name == "go":
            target = args[0] if args else os.environ.get("HOME", "/")
            try:
                os.chdir(os.path.expanduser(target))
            except OSError as e:
                print(f"opsh: go: {target}: {e.strerror}", file=sys.stderr)
                return 1
            os.environ["PWD"] = os.getcwd()
        elif name == "quit":
            try:
                code = int(args[0]) if args else self.last_status
            except ValueError:
                print(f"opsh: quit: {args[0]}: a number is needed", file=sys.stderr)
                code = 2
            self.save_history()
            sys.exit(code)
        elif name == "export":
            if not args:
                for k in sorted(os.environ):
                    print(f"export {k}={os.environ[k]}")
            for a in args:
                key, eq, value = a.partition("=")
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                    print(f"opsh: export: '{a}': not a valid name", file=sys.stderr)
                    return 1
                if eq:
                    self.vars[key] = value
                os.environ[key] = self.vars.get(key, os.environ.get(key, ""))
        elif name == "past":
            for num, text in enumerate(self.history, 1):
                print(f"{num:4d}  {text}")
        elif name == "info":
            print("builtins : " + ", ".join(BUILTINS))
            print("aliases  : " + ", ".join(f"{a}={p}" for a, p in ALIASES.items()))
            print("pipe     : cmd1 -> cmd2      redirections: < > >>      background: &")
        elif name == "jobs":
            for num, (pid, text) in sorted(self.jobs.items()):
                print(f"[{num}]  {pid}  Running   {text}")
        elif name == "fg":
            return self.fg(args)
        else:
            print(f"opsh: {name}: not a builtin", file=sys.stderr)
            return 1
        return 0

    def fg(self, args):
        """Bring a background job back to the foreground and wait for it."""
        if not self.jobs:
            print("opsh: fg: no current job", file=sys.stderr)
            return 1
        try:
            num = int(args[0].lstrip("%")) if args else max(self.jobs)
        except ValueError:
            num = -1
        if num not in self.jobs:
            print(f"opsh: fg: {args[0]}: no such job", file=sys.stderr)
            return 1
        pid, text = self.jobs.pop(num)         # removed first: on_sigchld leaves it alone
        if not self.jobs:
            self.next_job = 1
        print(text, flush=True)
        tty = os.isatty(0)
        if tty:                                # give the terminal to the job (Ctrl-C goes to it)
            old = signal.signal(signal.SIGTTOU, signal.SIG_IGN)
            try:
                os.tcsetpgrp(0, os.getpgid(pid))
            except OSError:
                tty = False
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            return self.wait_for([pid])
        finally:
            signal.signal(signal.SIGINT, signal.default_int_handler)
            if tty:
                os.tcsetpgrp(0, os.getpgrp())  # take the terminal back
                signal.signal(signal.SIGTTOU, old)

    # ================================================================
    # EXECUTION
    # ================================================================
    def run_line(self, line):
        line = line.strip()
        if not line or line.startswith("#"):
            return
        try:
            line = self.expand(line)
            # VAR=value  (assignment, no spaces around '=')
            m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", line)
            if m:
                self.vars[m.group(1)] = shlex.split(m.group(2))[0] if m.group(2) else ""
                if m.group(1) in os.environ:
                    os.environ[m.group(1)] = self.vars[m.group(1)]
                self.last_status = 0
                return
            commands = [self.parse_command(p) for p in self.split_pipes(line)]
        except (SyntaxError, ValueError, IndexError, ZeroDivisionError) as e:
            print(f"opsh: syntax error: {e}", file=sys.stderr)
            self.last_status = 2
            return
        if any(not c[0] for c in commands):
            print("opsh: syntax error near '->'", file=sys.stderr)
            self.last_status = 2
            return
        self.last_status = self.run_pipeline(commands, line)

    def run_pipeline(self, commands, text):
        background = commands[-1][4]
        # A single builtin runs in the shell itself (needed for go / quit / export)
        if len(commands) == 1 and commands[0][0][0] in BUILTINS and not background:
            return self.run_builtin_redirected(commands[0])

        # The shell IGNORES Ctrl-C while children run (like bash).
        # Children put SIGINT back to default, so Ctrl-C kills THEM only.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            return self.fork_pipeline(commands, text, background)
        finally:
            signal.signal(signal.SIGINT, signal.default_int_handler)

    def fork_pipeline(self, commands, text, background):
        pids, prev_read = [], None
        for idx, (argv, infile, outfile, append, _) in enumerate(commands):
            last = idx == len(commands) - 1
            if not last:
                r, w = os.pipe()               # pipe: w = write end, r = read end
            sys.stdout.flush()                 # else the child would re-print our buffer
            pid = os.fork()
            if pid == 0:                       # ---------------- CHILD
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                signal.signal(signal.SIGCHLD, signal.SIG_DFL)
                if background:
                    os.setpgid(0, 0)           # own group: Ctrl-C won't kill it
                if prev_read is not None:      # read from previous command
                    os.dup2(prev_read, 0)
                    os.close(prev_read)
                if not last:                   # write into the pipe
                    os.close(r)
                    os.dup2(w, 1)
                    os.close(w)
                try:
                    self.apply_redirections(infile, outfile, append)
                    if argv[0] in BUILTINS:    # builtin inside a pipeline
                        status = self.builtin(argv)
                        sys.stdout.flush()
                        os._exit(status)
                    os.execvp(argv[0], argv)   # replaces the child's program
                except FileNotFoundError as e:     # the program, or a file after < >
                    print(f"opsh: {e.filename + ': no such file' if e.filename else 'command not found: ' + argv[0]}", file=sys.stderr)
                    os._exit(127)
                except OSError as e:               # no permission, is a directory...
                    print(f"opsh: {e.filename or argv[0]}: {e.strerror}", file=sys.stderr)
                    os._exit(126)
            # ------------------------------------------------- PARENT
            pids.append(pid)
            if prev_read is not None:
                os.close(prev_read)            # parent must close pipe ends!
            if not last:
                os.close(w)
                prev_read = r

        if background:
            num = self.next_job
            self.next_job += 1
            self.jobs[num] = (pids[-1], text.rstrip("& "))
            self.last_bg_pid = pids[-1]
            print(f"[{num}] {pids[-1]}")
            return 0
        return self.wait_for(pids)

    def wait_for(self, pids):
        """Wait for every foreground child; return the status of the LAST one."""
        status = 0
        for pid in pids:
            try:
                _, st = os.waitpid(pid, 0)     # sleeps until this child ends
            except ChildProcessError:
                continue
            status = os.waitstatus_to_exitcode(st)
            if status < 0:                     # killed by signal N -> 128+N like bash
                print()
                status = 128 - status
        return status

    # ---- box B4 (Person B): apply_redirections
    @staticmethod
    def apply_redirections(infile, outfile, append):
        """open() the file, then dup2() it onto fd 0 (for <) or fd 1 (for > >>)."""
        if infile is not None:
            fd = os.open(infile, os.O_RDONLY)
            os.dup2(fd, 0)
            os.close(fd)
        if outfile is not None:
            flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
            fd = os.open(outfile, flags, 0o644)
            os.dup2(fd, 1)
            os.close(fd)

    # ---- box B5 (Person B): run_builtin_redirected
    def run_builtin_redirected(self, cmd):
        """A builtin runs in the shell itself, so 'say hi > f' must move the
        SHELL's fd 1 into f... and put the screen back afterwards."""
        argv, infile, outfile, append, _ = cmd
        if infile is None and outfile is None:
            return self.builtin(argv)
        sys.stdout.flush()
        saved_in, saved_out = os.dup(0), os.dup(1)   # keep the keyboard and the screen
        try:
            try:
                self.apply_redirections(infile, outfile, append)
            except OSError as e:
                print(f"opsh: {e.filename}: {e.strerror}", file=sys.stderr)
                return 1
            status = self.builtin(argv)
            sys.stdout.flush()
            return status
        finally:
            os.dup2(saved_in, 0)
            os.dup2(saved_out, 1)
            os.close(saved_in)
            os.close(saved_out)

    # ================================================================
    # SCRIPT MODE: if / for / while
    # ================================================================
    # ---- box D4 (Person D): parse_block
    @staticmethod
    def split_script(text):
        """Script text -> list of lines. 'while X; do' is cut into 'while X'
        and 'do' (on ';' outside quotes and outside $(...)), so parse_block
        only ever sees one keyword per line."""
        lines = []
        for raw in text.splitlines():
            cur, quote, depth = [], None, 0
            for c in raw:
                if quote:
                    quote = None if c == quote else quote
                elif c in "'\"":
                    quote = c
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                elif c == ";" and depth <= 0:
                    lines.append("".join(cur))
                    cur = []
                    continue
                cur.append(c)
            lines.append("".join(cur))
        return lines

    def parse_block(self, lines, i, ends):
        """Read lines[i:] into a list of nodes, until a line whose first word
        is in `ends` (that line is NOT eaten). Return (nodes, index).
           ('cmd', text)    ('if', cond, then_nodes, else_nodes)
           ('for', var, words, body)    ('while', cond, body)"""
        nodes = []
        while i < len(lines):
            line = lines[i].strip()
            first = line.split()[0] if line else ""
            if not line or line.startswith("#"):
                i += 1
            elif first in ends:
                return nodes, i
            elif first == "if":
                node, i = self.parse_if(lines, i)
                nodes.append(node)
            elif first == "while":
                body, i = self.parse_loop_body(lines, i + 1, "while")
                nodes.append(("while", line[5:].strip(), body))
            elif first == "for":
                m = re.fullmatch(r"for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in(?:\s+(.*))?", line)
                if not m:
                    raise SyntaxError(f"bad for line: {line}")
                body, i = self.parse_loop_body(lines, i + 1, "for")
                nodes.append(("for", m.group(1), (m.group(2) or "").strip(), body))
            elif first in ("then", "else", "elif", "fi", "do", "done"):
                raise SyntaxError(f"unexpected '{first}'")
            else:
                nodes.append(("cmd", line))
                i += 1
        if ends:
            raise SyntaxError(f"missing {ends[-1]}")
        return nodes, i

    def expect(self, lines, i, word):
        """Skip blank lines/comments, the next line must be `word`."""
        while i < len(lines) and (not lines[i].strip() or lines[i].strip().startswith("#")):
            i += 1
        if i >= len(lines) or lines[i].strip() != word:
            raise SyntaxError(f"missing {word}")
        return i + 1

    def parse_loop_body(self, lines, i, kind):
        i = self.expect(lines, i, "do")
        body, i = self.parse_block(lines, i, ("done",))
        if lines[i].strip() != "done":
            raise SyntaxError(f"bad end of {kind}: {lines[i].strip()}")
        return body, i + 1

    def parse_if(self, lines, i):
        """lines[i] is 'if COND' or 'elif COND'. An elif becomes an if inside
        the else part; they share the same final 'fi'."""
        cond = lines[i].strip().split(None, 1)[1] if len(lines[i].split()) > 1 else ""
        if not cond:
            raise SyntaxError("if without a condition")
        i = self.expect(lines, i + 1, "then")
        then, i = self.parse_block(lines, i, ("elif", "else", "fi"))
        word = lines[i].strip().split()[0]
        other = []
        if word == "elif":
            node, i = self.parse_if(lines, i)
            return ("if", cond, then, [node]), i
        if word == "else":
            if lines[i].strip() != "else":
                raise SyntaxError("'else' must be alone on its line")
            other, i = self.parse_block(lines, i + 1, ("fi",))
        if lines[i].strip() != "fi":
            raise SyntaxError(f"bad end of if: {lines[i].strip()}")
        return ("if", cond, then, other), i + 1

    # ---- box D5 (Person D): run_nodes
    def run_nodes(self, nodes):
        for node in nodes:
            kind = node[0]
            if kind == "cmd":
                self.run_line(node[1])
            elif kind == "if":                 # status 0 = true, like bash
                self.run_line(node[1])
                self.run_nodes(node[2] if self.last_status == 0 else node[3])
            elif kind == "for":
                text = self.expand(node[2])
                try:
                    words = shlex.split(text)
                except ValueError:
                    words = text.split()
                for w in words:
                    self.vars[node[1]] = w
                    self.run_nodes(node[3])
            elif kind == "while":
                while True:
                    self.run_line(node[1])
                    if self.last_status != 0:
                        break
                    self.run_nodes(node[2])
                self.last_status = 0

    # ---- box D6 (Person D): run_script
    def run_script(self, path):
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
        except OSError as e:
            print(f"opsh: {path}: {e.strerror}", file=sys.stderr)
            return 127
        try:
            nodes, _ = self.parse_block(self.split_script(text), 0, ())
        except SyntaxError as e:
            print(f"opsh: {path}: syntax error: {e}", file=sys.stderr)
            return 2
        self.run_nodes(nodes)
        sys.stdout.flush()
        return self.last_status

    # ================================================================
    # HISTORY, COMPLETION, .opshrc, REPL
    # ================================================================
    # ---- box D2 (Person D): setup_readline
    def setup_readline(self):
        """Old history (arrow up) + TAB completion of commands and files."""
        if readline is None:
            return
        try:
            readline.read_history_file(HISTORY_FILE)
        except OSError:                        # first time: no file yet
            pass
        readline.set_history_length(1000)
        self.history = [readline.get_history_item(k)
                        for k in range(1, readline.get_current_history_length() + 1)]
        names = sorted(set(BUILTINS) | set(ALIASES))

        def complete(text, state):
            before = readline.get_line_buffer()[:readline.get_begidx()]
            if not before.strip() or before.rstrip().endswith("->"):
                matches = [n for n in names if n.startswith(text)]   # a command
            else:                                                    # a file
                import glob
                matches = sorted(p + ("/" if os.path.isdir(p) else "")
                                 for p in glob.glob(os.path.expanduser(text) + "*"))
            return matches[state] if state < len(matches) else None

        readline.set_completer(complete)
        readline.set_completer_delims(" \t\n<>&")
        if "libedit" in (readline.__doc__ or ""):          # macOS
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")

    # ---- box D3 (Person D): save_history
    def save_history(self):
        try:
            if readline is not None:
                readline.write_history_file(HISTORY_FILE)
            else:
                with open(HISTORY_FILE, "w") as f:
                    f.write("".join(h + "\n" for h in self.history[-1000:]))
        except OSError:
            pass

    # ---- box D1 (Person D): load_rc
    def load_rc(self):
        """Run ~/.opshrc at start-up (variables, exports, if/for...)."""
        try:
            with open(RC_FILE, encoding="utf-8") as f:
                text = f.read()
        except OSError:                        # no file = nothing to do
            return
        try:
            nodes, _ = self.parse_block(self.split_script(text), 0, ())
        except SyntaxError as e:
            print(f"opsh: {RC_FILE}: syntax error: {e}", file=sys.stderr)
            return
        self.run_nodes(nodes)

    def repl(self):
        self.setup_readline()
        self.load_rc()
        while True:
            try:
                line = input("opsh> ")
            except KeyboardInterrupt:          # Ctrl-C at the prompt: new line
                print()
                continue
            except EOFError:                   # Ctrl-D: leave like 'quit'
                print()
                break
            if line.strip():
                self.history.append(line)
            self.run_line(line)
        self.save_history()


def main():
    shell = Opsh()
    if len(sys.argv) > 1:                       # script mode
        sys.exit(shell.run_script(sys.argv[1]))
    shell.repl()


if __name__ == "__main__":
    main()

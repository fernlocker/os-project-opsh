#!/usr/bin/env python3
# opsh : notre mini-shell en Python (projet Systèmes d'Exploitation, UIR)
#
# python3 opsh.py             -> mode normal, on tape les commandes
# python3 opsh.py fichier     -> lance un script (if, for, while)

import os
import re
import shlex
import signal
import sys

try:
    import readline  # pour les flèches, l'historique et TAB
except ImportError:
    readline = None

# nos noms -> les vrais programmes
ALIASES = {
    "list": "ls", "show": "cat", "copy": "cp", "move": "mv",
    "del": "rm", "newdir": "mkdir", "newfile": "touch",
}
# les commandes qu'on code nous-mêmes (pas de fork)
BUILTINS = ["go", "quit", "path", "say", "info", "past", "osinfo",
            "export", "jobs", "fg"]
HISTORY_FILE = os.path.expanduser("~/.opsh_history")
RC_FILE = os.path.expanduser("~/.opshrc")


class Opsh:
    def __init__(self):
        self.vars = {}          # les variables (X=5)
        self.last_status = 0    # $?
        self.last_bg_pid = ""   # $!
        self.history = []
        self.jobs = {}          # numéro du job -> (pid, commande)
        self.next_job = 1
        self.bg_extra = []      # pour "a -> b &" : les pids de a
        # quand un fils se termine, on reçoit SIGCHLD
        signal.signal(signal.SIGCHLD, self.on_sigchld)

    # ---- signaux ----

    def on_sigchld(self, signum, frame):
        # ramasse les jobs lancés avec & qui ont fini (sinon ils restent zombies)
        for num, (pid, cmd) in list(self.jobs.items()):
            try:
                done, status = os.waitpid(pid, os.WNOHANG)  # WNOHANG : on ne bloque pas
            except ChildProcessError:
                done = pid
            # pop et pas del, parce que cette fonction peut être appelée 2 fois
            if done == pid and self.jobs.pop(num, None):
                print(f"\n[{num}]+ Done    {cmd}")
        for pid in list(self.bg_extra):
            try:
                done, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                done = pid
            if done == pid and pid in self.bg_extra:
                self.bg_extra.remove(pid)

    # ---- variables, $(( )), $( ) ----

    def get_var(self, name):
        if name == "?":
            return str(self.last_status)
        if name == "!":
            return str(self.last_bg_pid)
        if name == "$":
            return str(os.getpid())
        # d'abord nos variables, sinon l'environnement, sinon rien
        return self.vars.get(name, os.environ.get(name, ""))

    def expand(self, line):
        # on remplace les $ caractère par caractère
        # entre ' ' on ne remplace rien, entre " " oui
        out = ""
        i = 0
        quote = None
        while i < len(line):
            c = line[i]
            if c == "'" and quote != '"':
                if quote == "'":
                    quote = None
                else:
                    quote = "'"
                out += c
                i += 1
            elif c == '"' and quote != "'":
                if quote == '"':
                    quote = None
                else:
                    quote = '"'
                out += c
                i += 1
            elif quote == "'":
                out += c
                i += 1
            elif line.startswith("$((", i):
                # calcul, ex : $((6*7))
                end = line.find("))", i)
                if end < 0:
                    raise SyntaxError("missing ))")
                expr = self.expand(line[i + 3:end])
                # les noms de variables sont remplacés par leur valeur (ou 0)
                expr = re.sub(r"[A-Za-z_][A-Za-z0-9_]*",
                              lambda v: self.get_var(v.group()) or "0", expr)
                out += self.arith(expr)
                i = end + 2
            elif line.startswith("$(", i):
                # $(commande) : on met à la place ce que la commande affiche
                end = self.matching_paren(line, i + 1)
                out += self.capture(line[i + 2:end])
                i = end + 1
            elif c == "`":
                # `commande`, l'ancienne façon d'écrire $(commande)
                end = line.find("`", i + 1)
                if end < 0:
                    raise SyntaxError("missing `")
                out += self.capture(line[i + 1:end])
                i = end + 1
            elif line.startswith("${", i):
                end = line.find("}", i)
                if end < 0:
                    raise SyntaxError("missing }")
                out += self.get_var(line[i + 2:end])
                i = end + 1
            elif c == "$" and i + 1 < len(line):
                m = re.match(r"[A-Za-z_][A-Za-z0-9_]*|[?!$]", line[i + 1:])
                if m:
                    out += self.get_var(m.group())
                    i += 1 + len(m.group())
                else:
                    out += c  # un $ tout seul
                    i += 1
            else:
                out += c
                i += 1
        return out

    @staticmethod
    def matching_paren(s, start):
        # trouve la ) qui ferme la ( en start, même avec des ( ) dedans
        depth = 0
        for j in range(start, len(s)):
            if s[j] == "(":
                depth += 1
            elif s[j] == ")":
                depth -= 1
            if depth == 0:
                return j
        raise SyntaxError("missing )")

    @staticmethod
    def arith(expr):
        # avant le eval on vérifie qu'il y a seulement des chiffres et + - * / % ( )
        # comme ça personne ne peut lancer du code Python avec $(( ))
        if not re.fullmatch(r"[\d\s+\-*/%()]*", expr):
            raise SyntaxError(f"bad arithmetic: {expr}")
        try:
            # que des entiers, donc / devient //
            return str(int(eval(expr.replace("/", "//"))))
        except (SyntaxError, TypeError):
            raise SyntaxError(f"bad arithmetic: {expr}") from None

    def capture(self, cmdline):
        # pour $(...) : le fils lance la commande et écrit dans un pipe,
        # le père lit le pipe
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            # les jobs & appartiennent au père : si le fils les gardait, il
            # écrirait "[1]+ Done" dans le pipe et ça finirait dans le résultat
            self.jobs = {}
            self.bg_extra = []
            os.close(r)
            os.dup2(w, 1)  # ce que le fils affiche part dans le pipe
            os.close(w)
            self.run_line(cmdline)
            sys.stdout.flush()
            os._exit(self.last_status)
        os.close(w)
        with os.fdopen(r) as f:
            data = f.read()
        os.waitpid(pid, 0)
        return data.rstrip("\n")

    # ---- découper la ligne ----

    @staticmethod
    def split_pipes(line):
        # coupe la ligne sur "->" (notre pipe), sauf entre guillemets
        parts = []
        cur = ""
        quote = None
        i = 0
        while i < len(line):
            c = line[i]
            if c == "'" or c == '"':
                if quote is None:
                    quote = c
                elif quote == c:
                    quote = None
            if quote is None and line.startswith("->", i):
                parts.append(cur)
                cur = ""
                i += 2
                continue
            cur += c
            i += 1
        parts.append(cur)
        return [p.strip() for p in parts]

    @staticmethod
    def parse_command(text):
        # "say hi > f.txt" -> (['say', 'hi'], None, 'f.txt', False, False)
        # donc : argv, fichier pour <, fichier pour >, c'est >> ?, il y a & ?
        lex = shlex.shlex(text, posix=True, punctuation_chars="<>&")
        lex.whitespace_split = True
        tokens = list(lex)
        argv = []
        infile = None
        outfile = None
        append = False
        bg = False
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if t in (">", ">>", "<") and i + 1 >= len(tokens):
                raise SyntaxError(f"missing file name after {t}")
            if t == ">" or t == ">>":
                outfile = tokens[i + 1]
                append = (t == ">>")
                i += 2
            elif t == "<":
                infile = tokens[i + 1]
                i += 2
            elif t == "&":
                bg = True
                i += 1
            else:
                argv.append(t)
                i += 1
        if argv and argv[0] in ALIASES:
            argv[0] = ALIASES[argv[0]]
        return argv, infile, outfile, append, bg

    # ---- builtins ----

    def builtin(self, argv):
        # ces commandes tournent dans le shell, sans fork
        # go doit être ici : si un fils fait chdir, le shell ne bouge pas
        cmd = argv[0]
        args = argv[1:]
        if cmd == "go":
            if args:
                target = args[0]
            else:
                target = os.path.expanduser("~")
            try:
                os.chdir(os.path.expanduser(target))
            except OSError as e:
                print(f"go: {target}: {e.strerror}", file=sys.stderr)
                return 1
        elif cmd == "quit":
            self.save_history()
            if args and not args[0].lstrip("-").isdigit():
                print(f"quit: {args[0]}: not a number", file=sys.stderr)
                return 1
            if args:
                sys.exit(int(args[0]))
            sys.exit(0)
        elif cmd == "path":
            print(os.getcwd())
        elif cmd == "say":
            print(" ".join(args))
        elif cmd == "osinfo":
            print("Systèmes d'Exploitation -- UIR/ESIN")
        elif cmd == "info":
            print("builtins : " + ", ".join(BUILTINS))
            print("aliases  : " + ", ".join(f"{k}={v}" for k, v in ALIASES.items()))
            print("pipe     : cmd1 -> cmd2   redirections: > >> <   background: &")
        elif cmd == "past":
            n = 1
            for h in self.history:
                print(f"{n:>4}  {h}")
                n += 1
        elif cmd == "export":
            # export NOM=valeur, ou juste export NOM
            for a in args:
                name, _, value = a.partition("=")
                if "=" in a:
                    os.environ[name] = value
                else:
                    os.environ[name] = self.vars.get(name, "")
        elif cmd == "jobs":
            for num, (pid, c) in self.jobs.items():
                print(f"[{num}]  {pid}  Running   {c}")
        elif cmd == "fg":
            # fg simple : on attend juste que le job finisse
            if args and not args[0].lstrip("%").isdigit():
                print(f"fg: {args[0]}: not a job number", file=sys.stderr)
                return 1
            if args:
                num = int(args[0].lstrip("%"))
            else:
                num = max(self.jobs, default=None)
            if num not in self.jobs:
                print("fg: no such job", file=sys.stderr)
                return 1
            pid, c = self.jobs.pop(num)
            print(c)
            # si on fait Ctrl-C pendant fg, on l'envoie au job
            signal.signal(signal.SIGINT, lambda s, f: os.kill(pid, s))
            try:
                return self.wait_for([pid])
            finally:
                signal.signal(signal.SIGINT, signal.default_int_handler)
        return 0

    # ---- lancer les commandes ----

    def run_line(self, line):
        line = line.strip()
        if not line or line.startswith("#"):
            return
        try:
            line = self.expand(line)
            # X=valeur (sans espaces) : on crée une variable
            m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", line)
            if m:
                name, value = m.group(1), m.group(2)
                if value:
                    self.vars[name] = shlex.split(value)[0]
                else:
                    self.vars[name] = ""
                if name in os.environ:
                    os.environ[name] = self.vars[name]
                self.last_status = 0
                return
            commands = [self.parse_command(p) for p in self.split_pipes(line)]
        except (SyntaxError, ValueError, IndexError, ZeroDivisionError) as e:
            print(f"opsh: syntax error: {e}", file=sys.stderr)
            self.last_status = 2
            return
        for c in commands:
            if not c[0]:
                # par exemple "say a -> -> wc"
                print("opsh: syntax error near '->'", file=sys.stderr)
                self.last_status = 2
                return
        self.last_status = self.run_pipeline(commands, line)

    def run_pipeline(self, commands, text):
        background = commands[-1][4]
        # un builtin seul se lance directement dans le shell
        if len(commands) == 1 and commands[0][0][0] in BUILTINS and not background:
            return self.run_builtin_redirected(commands[0])
        # pendant que la commande tourne, le shell ignore Ctrl-C
        # (les fils remettent le comportement normal, donc c'est eux qui s'arrêtent)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            return self.fork_pipeline(commands, text, background)
        finally:
            signal.signal(signal.SIGINT, signal.default_int_handler)

    def fork_pipeline(self, commands, text, background):
        # un fork par commande, et un pipe entre deux commandes
        pids = []
        prev_read = None
        for idx, (argv, infile, outfile, append, _) in enumerate(commands):
            last = (idx == len(commands) - 1)
            if not last:
                r, w = os.pipe()  # r pour lire, w pour écrire
            pid = os.fork()
            if pid == 0:
                # ici on est dans le fils
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                signal.signal(signal.SIGCHLD, signal.SIG_DFL)
                if background:
                    os.setpgid(0, 0)  # comme ça Ctrl-C ne le touche pas
                if prev_read is not None:
                    os.dup2(prev_read, 0)  # on lit ce que la commande d'avant écrit
                    os.close(prev_read)
                if not last:
                    os.close(r)
                    os.dup2(w, 1)  # on écrit dans le pipe au lieu de l'écran
                    os.close(w)
                try:
                    self.apply_redirections(infile, outfile, append)
                    if argv[0] in BUILTINS:
                        # un builtin dans un pipe, ex : say hi -> wc -c
                        status = self.builtin(argv)
                        sys.stdout.flush()
                        os._exit(status)
                    os.execvp(argv[0], argv)  # le fils devient le programme
                except FileNotFoundError as e:
                    if e.filename:
                        print(f"opsh: {e.filename}: no such file", file=sys.stderr)
                    else:
                        print(f"opsh: command not found: {argv[0]}", file=sys.stderr)
                    os._exit(127)
                except OSError as e:
                    # pas les droits, ou c'est un dossier...
                    print(f"opsh: {e.filename or argv[0]}: {e.strerror}", file=sys.stderr)
                    os._exit(126)
            # ici on est dans le père
            pids.append(pid)
            if prev_read is not None:
                os.close(prev_read)
            if not last:
                # très important : le père ferme w, sinon la commande
                # d'après attend la fin du pipe pour toujours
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
        # on attend tous les fils, $? = le code du dernier
        status = 0
        for pid in pids:
            try:
                _, st = os.waitpid(pid, 0)
            except ChildProcessError:
                continue
            status = os.waitstatus_to_exitcode(st)
            if status < 0:
                # tué par un signal : 128 + numéro (Ctrl-C -> 130)
                print()
                status = 128 - status
        return status

    @staticmethod
    def apply_redirections(infile, outfile, append):
        if infile:
            fd = os.open(infile, os.O_RDONLY)
            os.dup2(fd, 0)  # le fichier remplace le clavier
            os.close(fd)
        if outfile:
            if append:
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND  # >> on ajoute à la fin
            else:
                flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC   # > on vide le fichier
            fd = os.open(outfile, flags, 0o644)
            os.dup2(fd, 1)  # le fichier remplace l'écran
            os.close(fd)

    def run_builtin_redirected(self, cmd):
        # un builtin avec > ou < : il tourne dans le shell, donc on garde une
        # copie du clavier et de l'écran pour les remettre après
        argv, infile, outfile, append, _ = cmd
        saved_in = os.dup(0)
        saved_out = os.dup(1)
        try:
            sys.stdout.flush()
            self.apply_redirections(infile, outfile, append)
            status = self.builtin(argv)
            sys.stdout.flush()
        except (OSError, ValueError) as e:
            if getattr(e, "filename", None):
                print(f"opsh: {e.filename}: {e.strerror}", file=sys.stderr)
            else:
                print(f"opsh: {e}", file=sys.stderr)
            status = 1
        finally:
            os.dup2(saved_in, 0)
            os.dup2(saved_out, 1)
            os.close(saved_in)
            os.close(saved_out)
        return status

    # ---- mode script ----

    def parse_block(self, lines, i, ends):
        # lit les lignes et fait un arbre, jusqu'à un mot de ends (fi, done...)
        # ce qu'on met dans l'arbre :
        #   ("cmd", ligne)
        #   ("if", condition, then, else)
        #   ("for", variable, liste, corps)
        #   ("while", condition, corps)
        # pour ce qu'il y a dans un bloc, la fonction s'appelle elle-même
        nodes = []
        while i < len(lines):
            line = lines[i].strip()
            if line:
                word = line.split()[0]
            else:
                word = ""
            if word in ends:
                return nodes, i
            if word == "if":
                cond = line[2:].strip()
                # i + 2 pour sauter la ligne "then"
                then_part, i = self.parse_block(lines, i + 2, ("else", "fi"))
                else_part = []
                if lines[i].strip() == "else":
                    else_part, i = self.parse_block(lines, i + 1, ("fi",))
                nodes.append(("if", cond, then_part, else_part))
            elif word == "for":
                parts = line.split()
                # i + 2 pour sauter "do"
                body, i = self.parse_block(lines, i + 2, ("done",))
                nodes.append(("for", parts[1], " ".join(parts[3:]), body))
            elif word == "while":
                body, i = self.parse_block(lines, i + 2, ("done",))
                nodes.append(("while", line[5:].strip(), body))
            elif line and not line.startswith("#"):
                nodes.append(("cmd", line))
            i += 1
        return nodes, i

    def run_nodes(self, nodes):
        for node in nodes:
            kind = node[0]
            if kind == "cmd":
                self.run_line(node[1])
            elif kind == "if":
                # la condition est une commande : 0 = vrai
                self.run_line(node[1])
                if self.last_status == 0:
                    self.run_nodes(node[2])
                else:
                    self.run_nodes(node[3])
            elif kind == "for":
                for value in shlex.split(self.expand(node[2])):
                    self.vars[node[1]] = value
                    self.run_nodes(node[3])
            elif kind == "while":
                while True:
                    self.run_line(node[1])
                    if self.last_status != 0:
                        break
                    self.run_nodes(node[2])
            if self.last_status == 130:
                # Ctrl-C : on arrête le script
                raise KeyboardInterrupt

    def run_script(self, path):
        try:
            with open(path) as f:
                text = f.read()
        except OSError as e:
            print(f"opsh: {path}: {e.strerror}", file=sys.stderr)
            return 127
        # pour que "for x in a b; do say $x; done" marche aussi sur une ligne
        text = re.sub(r";\s*(then|do|else|fi|done)\b", r"\n\1\n", text)
        lines = []
        for l in text.splitlines():
            if l.strip() and not l.strip().startswith("#"):
                lines.append(l)
        try:
            nodes, _ = self.parse_block(lines, 0, ())
        except IndexError:
            # on est arrivé à la fin du fichier sans trouver fi ou done
            print(f"opsh: {path}: 'fi' or 'done' is missing", file=sys.stderr)
            return 2
        try:
            self.run_nodes(nodes)
        except KeyboardInterrupt:
            return 130
        return self.last_status

    # ---- historique, TAB, .opshrc, boucle ----

    def setup_readline(self):
        if not readline:
            return
        try:
            readline.read_history_file(HISTORY_FILE)  # l'historique des fois d'avant
            for i in range(1, readline.get_current_history_length() + 1):
                self.history.append(readline.get_history_item(i))
        except OSError:
            pass  # pas encore de fichier d'historique
        words = BUILTINS + list(ALIASES)

        def complete(text, state):
            # readline appelle cette fonction avec state = 0, 1, 2...
            # et s'arrête quand on renvoie None
            first_word = readline.get_line_buffer().split()[:1] in ([], [text])
            options = []
            if first_word:
                # le premier mot : nos commandes
                for w in words:
                    if w.startswith(text):
                        options.append(w)
            else:
                # sinon des noms de fichiers
                folder, start = os.path.split(text)
                try:
                    for f in os.listdir(folder or "."):
                        if f.startswith(start):
                            name = os.path.join(folder, f)
                            if os.path.isdir(os.path.join(folder or ".", f)):
                                name += "/"
                            options.append(name)
                except OSError:
                    pass
            if state < len(options):
                return options[state]
            return None

        readline.set_completer(complete)
        readline.set_completer_delims(" \t")
        # certains Python utilisent libedit au lieu de readline : TAB s'active autrement
        if "libedit" in (readline.__doc__ or ""):
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")

    def save_history(self):
        if readline:
            try:
                readline.write_history_file(HISTORY_FILE)
            except OSError:
                pass

    def load_rc(self):
        # au démarrage on lit ~/.opshrc (comme .bashrc), ligne par ligne
        if os.path.exists(RC_FILE):
            with open(RC_FILE) as f:
                for line in f:
                    self.run_line(line)

    def repl(self):
        self.setup_readline()
        self.load_rc()
        while True:
            try:
                line = input("opsh> ")
            except KeyboardInterrupt:
                print()  # Ctrl-C : nouvelle ligne
                continue
            except EOFError:
                print()  # Ctrl-D : on quitte
                break
            if line.strip():
                self.history.append(line)
            self.run_line(line)
        self.save_history()


def main():
    shell = Opsh()
    if len(sys.argv) > 1:
        sys.exit(shell.run_script(sys.argv[1]))
    shell.repl()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""cmdclass -- classify a command as exploit | destructive | irreversible.

Replaces the single regex over the raw string. The old pattern missed /bin/rm, rm${IFS}-rf,
$(echo rm) -rf, find . -delete and git clean -fdx (the documented bypasses), and over-matched any
URL or note containing the words.

Parses into simple commands, resolves the verb by basename, looks inside wrappers (env, sudo,
timeout, xargs, sh -c, find -exec) and command substitutions. Unparseable input is destructive:
a command the classifier cannot read is not one to wave through.

Usage: python scripts/cmdclass.py "<command>"  -> prints the class on stdout
Exit: 0 classified, 1 usage
"""
import os
import re
import shlex
import sys

IRREVERSIBLE_VERBS = {
    "mkfs", "mke2fs", "wipefs", "sgdisk", "blkdiscard", "shred",
    "format-volume", "clear-disk", "remove-adorganizationalunit",
}
DESTRUCTIVE_VERBS = {
    "rm", "rmdir", "dd", "truncate", "wmiexec", "smbexec", "atexec", "psexec",
    "evil-winrm", "secretsdump", "ntdsutil", "vssadmin", "schtasks",
}
WRAPPERS = {"env", "sudo", "timeout", "nice", "nohup", "stdbuf", "command", "builtin", "exec"}
SHELLS = {"sh", "bash", "dash", "zsh", "ksh"}
ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
RANK = {"exploit": 0, "destructive": 1, "irreversible": 2}


class ParseError(Exception):
    pass


def worst(*classes):
    return max(classes, key=lambda c: RANK.get(c, 1))


def split_segments(s):
    """Split on ; && || | and newlines, respecting quotes."""
    segs, cur, q, esc, i = [], [], None, False, 0
    while i < len(s):
        ch = s[i]
        if esc:
            cur.append(ch); esc = False; i += 1; continue
        if ch == "\\" and q != "'":
            esc = True; cur.append(ch); i += 1; continue
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            i += 1; continue
        if ch in "'\"":
            q = ch; cur.append(ch); i += 1; continue
        if s.startswith("&&", i) or s.startswith("||", i):
            segs.append("".join(cur)); cur = []; i += 2; continue
        if ch in ";|\n":
            segs.append("".join(cur)); cur = []; i += 1; continue
        cur.append(ch); i += 1
    segs.append("".join(cur))
    return [x.strip() for x in segs if x.strip()]


def strip_wrappers(tokens):
    tokens = list(tokens)
    while tokens and tokens[0] in WRAPPERS:
        w = tokens.pop(0)
        if w == "timeout":
            while tokens and tokens[0].startswith("-"):
                tokens.pop(0)
            if tokens:
                tokens.pop(0)  # duration
        elif w == "sudo":
            while tokens and tokens[0].startswith("-"):
                opt = tokens.pop(0)
                if opt in ("-u", "-g", "-h", "-p") and tokens:
                    tokens.pop(0)
        elif w == "env":
            while tokens and (tokens[0].startswith("-") or ASSIGN.match(tokens[0])):
                tokens.pop(0)
        else:
            while tokens and tokens[0].startswith("-"):
                tokens.pop(0)
        while tokens and ASSIGN.match(tokens[0]):
            tokens.pop(0)
    return tokens


def classify_tokens(tokens, depth=0):
    if depth > 6:
        return "destructive"
    tokens = strip_wrappers(tokens)
    while tokens and ASSIGN.match(tokens[0]):
        tokens.pop(0)
    if not tokens:
        return "exploit"
    verb_raw = tokens[0]
    if "$(" in verb_raw or "`" in verb_raw:
        return "destructive"  # dynamic verb: fail closed
    verb = os.path.basename(verb_raw).lower()
    args = tokens[1:]

    # nested shells: sh -c "...", bash -lc '...'
    if verb in SHELLS:
        for i, a in enumerate(args):
            if re.match(r"^-[a-zA-Z]*c[a-zA-Z]*$", a):
                if i + 1 < len(args):
                    return worst(classify(args[i + 1], depth + 1))
                break

    # find -exec <cmd...> ; / +
    if verb == "find" and "-exec" in args:
        idx = args.index("-exec")
        sub = []
        for a in args[idx + 1:]:
            if a in (";", "+", r"\;"):
                break
            sub.append(a)
        return worst(classify_tokens(sub, depth + 1),
                     "destructive" if "-delete" in args else "exploit")

    # xargs <cmd...>
    if verb == "xargs":
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 1
        if i < len(args):
            return classify_tokens(args[i:], depth + 1)
        return "exploit"

    if verb in IRREVERSIBLE_VERBS or verb.startswith("mkfs"):
        return "irreversible"
    if verb == "dd" and any(a.startswith("of=/dev/") for a in args):
        return "irreversible"
    if verb == "vssadmin" and "delete" in [a.lower() for a in args]:
        return "irreversible"
    if verb == "terraform" and args and args[0].lower() == "destroy":
        return "irreversible"
    if verb in ("remove-adorganizationalunit",):
        return "irreversible"

    if verb in DESTRUCTIVE_VERBS:
        return "destructive"
    if verb == "find" and "-delete" in args:
        return "destructive"
    if verb == "git" and args:
        if args[0] == "clean" and any(a.startswith("-") and "f" in a for a in args[1:]):
            return "destructive"
        if args[:2] == ["reset", "--hard"]:
            return "destructive"
        if args[0] == "push" and any(a in ("-f", "--force") for a in args[1:]):
            return "destructive"
    if verb in ("curl", "wget"):
        for i, a in enumerate(args):
            val = None
            if a in ("-X", "--request") and i + 1 < len(args):
                val = args[i + 1]
            elif a.startswith("--request="):
                val = a.split("=", 1)[1]
            if val and val.upper() in ("PUT", "DELETE", "PATCH"):
                return "destructive"
    if verb == "sqlmap":
        for f in ("--dump", "--dump-all", "--file-write", "--os-shell", "--os-cmd", "--sql-shell"):
            if f in args:
                return "destructive"
    if verb == "reg" and args and args[0].lower() == "add":
        return "destructive"
    if verb == "crontab" and any(a.startswith("-") for a in args):
        return "destructive"
    if verb == "systemctl" and args and args[0] in ("enable", "disable", "start", "stop", "restart"):
        return "destructive"

    low = " ".join(tokens).lower()
    if re.search(r"\bdrop\s+database\b", low):
        return "irreversible"
    if re.search(r"\bdrop\s+table\b|\bdelete\s+from\b|\bupdate\s+\S+\s+set\b", low):
        return "destructive"
    return "exploit"


def classify(cmd, depth=0):
    if depth > 6:
        return "destructive"
    s = str(cmd)
    # shell expansion of IFS is whitespace: `rm${IFS}-rf` is `rm -rf`
    s = s.replace("${IFS}", " ").replace("$IFS", " ")
    result = "exploit"
    # substitutions anywhere: classify their contents too
    for m in re.finditer(r"\$\(([^()]*)\)", s):
        result = worst(result, classify(m.group(1), depth + 1))
    for m in re.finditer(r"`([^`]*)`", s):
        result = worst(result, classify(m.group(1), depth + 1))
    try:
        for seg in split_segments(s):
            try:
                toks = shlex.split(seg, posix=True)
            except ValueError:
                return "destructive"
            result = worst(result, classify_tokens(toks, depth))
    except Exception:
        return "destructive"
    return result


def main():
    if len(sys.argv) < 2:
        print("usage: cmdclass.py <command>", file=sys.stderr)
        return 1
    print(classify(" ".join(sys.argv[1:])))
    return 0


if __name__ == "__main__":
    sys.exit(main())

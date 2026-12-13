"""Look up and scan for tainted-kitchen-sink names with one hash map.

    import tks

    tks.lookup("python", "subprocess.Popen")      # ('sinks',)
    tks.match("python", "self.cursor.execute")    # Match(name='cursor.execute', roles=('sinks',), weight=0.67)
    for hit in tks.scan_file("app.py"):
        print(hit.line, hit.text, hit.roles)

    python tks.py app.py             # every lead in one file
    python tks.py src/ --top 20      # files with the most distinct leads first

A hit is an audit lead, not a finding. Matching is textual: names in comments and strings count, and an alias
such as `p.loads` matches only through a listed short name. Standard library only; Python 3.9 or later.
"""
import argparse
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

DATA = Path(__file__).with_name("tainted-kitchen-sink-by-lang.json")
ROLES = ("sources", "sinks")
# File extensions per language. An extension shared by several languages, such as .h or .m, is checked in each.
EXTENSIONS = {
    "python": ".py .pyi", "javascript": ".js .mjs .cjs .jsx", "typescript": ".ts .tsx .mts .cts",
    "java": ".java", "c": ".c .h", "cpp": ".cc .cpp .cxx .h .hh .hpp .hxx", "csharp": ".cs", "sql": ".sql",
    "go": ".go", "rust": ".rs", "php": ".php", "bash": ".sh .bash", "r": ".r", "swift": ".swift",
    "kotlin": ".kt .kts", "powershell": ".ps1 .psm1", "dart": ".dart", "ruby": ".rb", "matlab": ".m",
    "visual_basic": ".vb .bas .cls", "perl": ".pl .pm", "lua": ".lua", "assembly": ".asm .s",
    "scala": ".scala .sc", "objective_c": ".m .mm .h", "fortran": ".f .f90 .f95 .for", "delphi": ".pas .dpr",
    "groovy": ".groovy .gradle", "julia": ".jl", "ada": ".adb .ads", "elixir": ".ex .exs", "haskell": ".hs",
    "cobol": ".cob .cbl", "abap": ".abap", "solidity": ".sol", "zig": ".zig", "clojure": ".clj .cljs .cljc",
    "fsharp": ".fs .fsx", "erlang": ".erl .hrl", "cuda": ".cu .cuh", "sas": ".sas", "apex": ".cls .trigger",
    "gdscript": ".gd", "ocaml": ".ml .mli", "lisp": ".lisp .lsp .cl", "prolog": ".pl", "tcl": ".tcl",
    "mojo": ".mojo", "verilog_vhdl": ".v .sv .vhd .vhdl", "webassembly": ".wat .wast",
}
BY_EXTENSION = {}
for _lang, _exts in EXTENSIONS.items():
    for _ext in _exts.split():
        BY_EXTENSION[_ext] = BY_EXTENSION.get(_ext, ()) + (_lang,)
# These languages ignore case, so their names are compared in lower case.
CASELESS = {"abap", "ada", "cobol", "delphi", "fortran", "lisp", "powershell", "sas", "sql", "visual_basic"}
HYPHENATED = {"clojure", "cobol", "lisp", "powershell"}  # names such as uiop:run-program and Invoke-Expression
SUFFIXED = {"clojure", "elixir", "ruby", "visual_basic"}  # names such as File.read!, html_safe? and Command$
SEPARATOR = re.compile(r"(::|->|\.|:|/)")
SKIP_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "vendor", "dist", "build", "target", "__pycache__"}


class Match(NamedTuple):
    name: str      # the listed part of the name, as written
    roles: tuple   # ("sinks",), ("sources",) or ("sources", "sinks")
    weight: float  # share of the name's parts it covers: 1.0 when the whole name is listed


class Hit(NamedTuple):
    line: int
    text: str      # the name as it appears in the code
    name: str
    roles: tuple
    weight: float


def fold(lang, name):
    return name.lower() if lang in CASELESS else name


@lru_cache(maxsize=None)
def index():
    """The lists as one hash map: (language, name) -> roles."""
    out = {}
    for lang, lists in json.loads(DATA.read_text(encoding="utf-8"))["languages"].items():
        for role in ROLES:
            for name in lists[role]:
                key = (lang, fold(lang, name))
                if role not in out.get(key, ()):
                    out[key] = out.get(key, ()) + (role,)
    return out


def lookup(lang, name):
    """Roles of one exact name in one language, or () when it is not listed."""
    return index().get((lang, fold(lang, name)), ())


def match(lang, text):
    """The longest run of parts of a dotted name that is listed in `lang`, a key or a tuple of keys."""
    return _match((lang,) if isinstance(lang, str) else tuple(lang), text)


@lru_cache(maxsize=1 << 16)
def _match(langs, text):
    parts = SEPARATOR.split(text)  # names at even indexes, separators between them
    n = (len(parts) + 1) // 2
    for size in range(n, 0, -1):
        for start in range(n - size + 1):
            name = "".join(parts[2 * start:2 * (start + size) - 1])
            for lang in langs:
                roles = lookup(lang, name)
                if roles:
                    return Match(name, roles, round(size / n, 2))
    return None


@lru_cache(maxsize=None)
def _token(lang):
    word = r"[A-Za-z_][\w-]*" if lang in HYPHENATED else r"[A-Za-z_]\w*"
    tail = r"[!?$]?" if lang in SUFFIXED else ""
    return re.compile(rf"[$@%]?{word}(?:(?:::|->|\.|:|/){word})*{tail}")


@lru_cache(maxsize=None)
def _literals(lang):
    """Listed names a token can't spell, such as `EXECUTE IMMEDIATE` or `$@`, with a pattern for each."""
    flags = re.IGNORECASE if lang in CASELESS else 0
    return [(name, re.compile(r"(?<![\w$@%])" + r"\s+".join(map(re.escape, name.split())) + r"(?!\w)", flags))
            for (listed_lang, name) in index() if listed_lang == lang and not _token(lang).fullmatch(name)]


def languages(path):
    """Language keys for a file name, from its extension: ('c', 'cpp', 'objective_c') for .h."""
    return BY_EXTENSION.get(Path(path).suffix.lower(), ())


def scan(text, langs):
    """Yield a Hit for each listed name in source text; `langs` is a language key or a tuple of keys."""
    langs = (langs,) if isinstance(langs, str) else tuple(langs)
    for number, line in enumerate(text.splitlines(), 1):
        best = {}
        for lang in langs:
            for m in _token(lang).finditer(line):
                found = _match((lang,), m.group())
                if found and (m.span() not in best or found.weight > best[m.span()].weight):
                    best[m.span()] = Hit(number, m.group(), *found)
            for name, pattern in _literals(lang):
                for m in pattern.finditer(line):
                    best.setdefault(m.span(), Hit(number, m.group(), name, lookup(lang, name), 1.0))
        yield from (best[span] for span in sorted(best))


def scan_file(path, langs=None, limit=2_000_000):
    """Hits in one file, reading at most `limit` characters; the languages come from its extension by default."""
    langs = langs or languages(path)
    if not langs:
        return []
    with open(path, encoding="utf-8", errors="replace") as source:
        return list(scan(source.read(limit), langs))


def rank(root, top=None):
    """Files under `root` as (score, path, names), most leads first.

    The score adds the best weight of each distinct listed name, so a file calling `open` 50 times counts it once.
    """
    results = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for file in sorted(files):
            path = os.path.join(folder, file)
            names = {}
            for hit in scan_file(path):
                names[hit.name] = max(names.get(hit.name, 0.0), hit.weight)
            if names:
                relative = os.path.relpath(path, root).replace(os.sep, "/")
                results.append((round(sum(names.values()), 2), relative, sorted(names, key=names.get, reverse=True)))
    results.sort(key=lambda r: (-r[0], r[1]))
    return results[:top] if top else results


def main(argv=None):
    parser = argparse.ArgumentParser(description="List tainted-kitchen-sink leads in a file, or rank a directory.")
    parser.add_argument("path")
    parser.add_argument("--lang", help="language keys for a file, comma-separated (default: from its extension)")
    parser.add_argument("--top", type=int, default=20, help="files to list for a directory (default: 20)")
    args = parser.parse_args(argv)
    if os.path.isdir(args.path):
        for score, path, names in rank(args.path, args.top):
            print(f"{score:7.2f}  {path}  ({', '.join(names[:5])})")
        return
    langs = tuple(args.lang.split(",")) if args.lang else languages(args.path)
    if not langs:
        parser.error(f"no language for {args.path}; pass --lang")
    for hit in scan_file(args.path, langs):
        print(f"{hit.line}: {hit.text} -> {hit.name} ({', '.join(hit.roles)}, weight {hit.weight})")


if __name__ == "__main__":
    main()

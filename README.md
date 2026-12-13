# Tainted kitchen sink

Two case-preserving lookup lists for code auditing, covering 50 languages:

- [By language](tainted-kitchen-sink-by-lang.json): start here to reduce unrelated matches.
- [Global](tainted-kitchen-sink.json): the sorted union within each role. An identifier can legitimately occur in both roles.

> [!IMPORTANT]
> These are **audit leads, not vulnerability findings**. The lists are broad on purpose: they trade precision for coverage, so expect many matches to be safe. Don't use the lists as a pass/fail check.
>
> Whether a match matters depends on context. For example, `open` depends on the mode, `HttpClient.SendAsync` on the destination, and `yaml.load` on the loader. The data does not trace values, resolve imports, or determine whether a call is safe. It contains no payloads, rule bodies, or AST matchers.

Each file is a JSON object with a `metadata` block. Load a `sinks` or `sources` array into a `set` for membership tests.

## Use the dataset directly

The release consists of the two JSON files at the repository root, the [`tks.py`](tks.py) helper, this README, the [MIT license](LICENSE), and the [Git ignore list](.gitignore). Build scripts, tests, and intermediate data are local-only and are not included in a clone. No SAST engine or additional package is needed to read the files.

```python
import json
from pathlib import Path

dataset = json.loads(Path("tainted-kitchen-sink-by-lang.json").read_text(encoding="utf-8"))
python_sinks = set(dataset["languages"]["python"]["sinks"])
print("subprocess.Popen" in python_sinks)  # True
```

Global totals count distinct spellings **per role**, not the sum of language totals.

## Use the helper

[`tks.py`](tks.py) loads the by-language file into one hash map keyed by `(language, name)` and scans code with it. It needs only the Python 3.9+ standard library; keep it next to the JSON file.

```python
import tks

tks.lookup("python", "subprocess.Popen")    # ('sinks',)
tks.match("python", "self.cursor.execute")  # Match(name='cursor.execute', roles=('sinks',), weight=0.67)
for hit in tks.scan_file("app.py"):         # the languages come from the file extension
    print(hit.line, hit.text, hit.roles)
```

- `match` finds the longest run of a dotted name's parts that is listed. `weight` is the share of the parts it covers, so `self.cursor.execute` scores 0.67 and a lone listed word such as `open` in `zipfile.open` scores 0.5.
- `scan` also finds listed phrases and symbols, such as `EXECUTE IMMEDIATE` and `$@`. It compares names in lower case for languages that ignore case, such as SQL and PowerShell, and checks an extension shared by several languages, such as `.h`, against each of them.
- `rank` orders the files under a directory by their distinct leads; each name counts once per file.

From the command line, `python tks.py app.py` lists every lead in a file, and `python tks.py src/ --top 20` ranks a directory.

Matching is textual. Names in comments and strings count, a call through a renamed import such as `p.loads` matches only through a listed short name, and bundled third-party code can outrank your own. The helper finds places to read, not vulnerabilities.

## Supported languages

| Language | `sinks` | `sources` |
|---|---:|---:|
| `python` | 195 | 91 |
| `javascript` | 377 | 106 |
| `java` | 1,737 | 670 |
| `c` | 21 | 14 |
| `cpp` | 32 | 96 |
| `typescript` | 377 | 106 |
| `csharp` | 437 | 158 |
| `sql` | 15 | 13 |
| `go` | 1,046 | 1,032 |
| `rust` | 230 | 223 |
| `php` | 50 | 19 |
| `bash` | 16 | 10 |
| `r` | 15 | 13 |
| `swift` | 14 | 10 |
| `kotlin` | 238 | 29 |
| `powershell` | 12 | 11 |
| `dart` | 12 | 12 |
| `ruby` | 38 | 15 |
| `matlab` | 16 | 10 |
| `visual_basic` | 12 | 14 |
| `perl` | 16 | 11 |
| `lua` | 12 | 11 |
| `assembly` | 12 | 9 |
| `scala` | 239 | 28 |
| `objective_c` | 14 | 12 |
| `fortran` | 7 | 7 |
| `delphi` | 10 | 10 |
| `groovy` | 11 | 10 |
| `julia` | 13 | 10 |
| `ada` | 7 | 6 |
| `elixir` | 13 | 11 |
| `haskell` | 12 | 11 |
| `cobol` | 8 | 7 |
| `abap` | 12 | 8 |
| `solidity` | 10 | 8 |
| `zig` | 8 | 8 |
| `clojure` | 11 | 12 |
| `fsharp` | 9 | 9 |
| `erlang` | 10 | 10 |
| `cuda` | 13 | 9 |
| `sas` | 11 | 9 |
| `apex` | 9 | 9 |
| `gdscript` | 11 | 9 |
| `ocaml` | 12 | 11 |
| `lisp` | 11 | 10 |
| `prolog` | 12 | 10 |
| `tcl` | 10 | 9 |
| `mojo` | 7 | 8 |
| `verilog_vhdl` | 9 | 10 |
| `webassembly` | 11 | 9 |

## Specialized coverage

| Key | How to interpret it |
|---|---|
| `sql` | A union of dialects, including SQL Server `sp_executesql`, Oracle `EXECUTE IMMEDIATE`, PostgreSQL `COPY` and MySQL `LOAD DATA`. Not all are available on every server. |
| `assembly` | Instructions and ABI symbols for several platforms: e.g. `syscall`, `svc`, `SYS_read`, `ReadFile`. A syscall's role depends on its number and arguments. |
| `cuda` | Host-side C/C++ I/O and process calls are distinct from device `asm`, CUDA memory transfers and runtime module loading. `system` is not a device function. A copy's direction determines which side receives data. |
| `verilog_vhdl` | Simulator system tasks such as `$system` and `$value$plusargs` are distinct from VHDL `std.textio.readline` and `writeline`. Not synthesizable hardware capabilities. |
| `webassembly` | WebAssembly has no intrinsic shell or file API. Use [WASI Preview 1](https://wasi.dev/releases/wasi-p1) import fields or host bindings such as [Emscripten's `emscripten_run_script`](https://emscripten.org/docs/api_reference/emscripten.h.html). `module.field` denotes a resolved import pair; in WAT these are separate string fields. Import names and granted capabilities depend on the host. |
| `solidity` | Transaction/calldata fields and EVM calls or storage operations, not OS, HTTP or filesystem primitives. |
| `mojo` | [Mojo standard library](https://mojolang.org/docs/std/): builtin I/O, OS, subprocess and explicit Python interop. |
| `zig`, `visual_basic`, `lisp` | Includes version- or implementation-specific names: Zig 0.13-era `std` APIs; classic VB/VBA and VB.NET; Common Lisp with UIOP and common libraries. |

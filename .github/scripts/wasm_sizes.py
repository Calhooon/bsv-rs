#!/usr/bin/env python3
"""Measure the wasm32 slices' release size as data (#96, its record).

The slices are `docs/wasm-budgets.json`: each a name and the feature set a wasm32 consumer
builds this crate with (`combined`, a step of `ci.yml`'s `checks`, and the seven cells of
`features.yml`'s `wasm32-slices`). The file holds no ceiling yet; a ceiling and the check
against it are a later step of #96.

A slice is measured as one artifact, built from this crate alone: the release `cdylib`

    cargo rustc --release --lib --crate-type cdylib --target wasm32-unknown-unknown \
        --no-default-features --features <slice> -- -C link-dead-code=yes -C opt-level=s

whose raw bytes and `gzip -9` bytes (the gzip format at level 9, no file name and no time in
its header, so the same module gives the same count) are written to `wasm-sizes.json` with
the commit and `rustc -V`. It bounds what a slice can bring, not what a Worker links.

The size a Worker can reach is the probe's (`tools/wasm-probe/`): a `cdylib` of its own that
exports a named list of this crate's public doors, built in release with the slice's features
and a Worker's profile (`opt-level = "s"`, `lto = true`, `codegen-units = 1`), so the link keeps
only what those doors reach. Its size is the module less what a deploy removes: the custom
sections (names, debug information, wasm-bindgen's description) and the bodies of
wasm-bindgen's `__wbindgen_describe` functions, which its command-line tool runs and removes;
the raw bytes of that module and its `gzip -9` bytes are written beside the record's
(`probe_raw_bytes`, `probe_gzip_bytes`). Its attribution reads the module's name section: each
function body's bytes go to the crate of the function's path (the crate that defines the
function, so a generic instantiated for another crate's type counts for the generic's crate),
the data segments and the module's other sections each a line of their own; written as
`wasm-attribution.json`. A report: no figure here is checked against a ceiling.

    python3 -B .github/scripts/wasm_sizes.py names              # the slices, one a line
    python3 -B .github/scripts/wasm_sizes.py features <slice>   # its feature set
    python3 -B .github/scripts/wasm_sizes.py measure <slice> [--out <path>]
    python3 -B .github/scripts/wasm_sizes.py record <slice> <wasm> [--out <path>]
    python3 -B .github/scripts/wasm_sizes.py probe <slice> [--out <path>] [--attribution <path>]
    python3 -B .github/scripts/wasm_sizes.py reach <slice> <wasm> [--out <path>] [--attribution <path>]

`measure` builds and records; `record` records a module already built (the unit tests' door).
Both print one line, `<slice>: <raw> bytes, <gzip> bytes gzip -9 (release cdylib, dead code
retained)`, and write the record when `--out` is given. `probe` builds the probe and adds its
size to the record at `--out` (the slice's entry of a record `measure` wrote, or a new record),
writes the attribution at `--attribution`, and prints its line and the attribution's leading
lines; `reach` does the same for a probe module already built.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cli_paths  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
BUDGETS = ROOT / "docs" / "wasm-budgets.json"
PROBE = ROOT / "tools" / "wasm-probe"
PROBE_CRATE = "bsv_rs_wasm_probe"
PROBE_ARTIFACT = (
    "tools/wasm-probe release cdylib (opt-level s, lto, one codegen unit), "
    "less its custom sections and wasm-bindgen's description functions"
)
DESCRIBE = "__wbindgen_describe"
# The library features the probe forwards (tools/wasm-probe/Cargo.toml's [features]).
PROBE_FEATURES = ("block", "transaction", "wallet", "auth", "overlay", "socketio", "wasm")
# The probe's own two exports beside the doors: the input buffer's.
PROBE_BUFFER = ("probe_input_clear", "probe_input_push")
EXPORT_ROW = re.compile(r'^\s*\("([a-z0-9]+)", "(probe_[a-z0-9_]+)"\),$', re.M)
TARGET = "wasm32-unknown-unknown"
CRATE = "bsv_rs"
WASM_MAGIC = b"\0asm"
SCHEMA = 1


class SizeError(Exception):
    """A refusal of this script, printed as one line."""


def load_slices(path: Path = BUDGETS) -> list[dict]:
    """The slice table, checked: a list of `{name, features}`, names unique and non-empty."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SizeError(f"{path}: {e}") from e
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise SizeError(f"{path}: expected an object with \"schema\": {SCHEMA}")
    slices = data.get("slices")
    if not isinstance(slices, list) or not slices:
        raise SizeError(f"{path}: \"slices\" is not a non-empty list")
    seen = set()
    for i, s in enumerate(slices):
        if not isinstance(s, dict) or set(s) != {"name", "features"}:
            raise SizeError(f"{path}: slice {i} is not an object of `name` and `features` alone")
        name, features = s["name"], s["features"]
        if not isinstance(name, str) or not name or not name.replace("-", "").isalnum():
            raise SizeError(f"{path}: slice {i} has no plain name")
        if name in seen:
            raise SizeError(f"{path}: slice `{name}` is named twice")
        seen.add(name)
        if (
            not isinstance(features, str)
            or not features
            or any(not f or not f.replace("-", "").isalnum() for f in features.split(","))
        ):
            raise SizeError(f"{path}: slice `{name}` has no comma-separated feature list")
    return slices


def slice_named(name: str, path: Path = BUDGETS) -> dict:
    for s in load_slices(path):
        if s["name"] == name:
            return s
    raise SizeError(f"{path}: no slice named `{name}`")


def build_command(features: str) -> list[str]:
    return [
        "cargo",
        "rustc",
        "--release",
        "--lib",
        "--crate-type",
        "cdylib",
        "--target",
        TARGET,
        "--no-default-features",
        "--features",
        features,
        "--message-format=json-render-diagnostics",
        "--",
        "-C",
        "link-dead-code=yes",
        "-C",
        "opt-level=s",
    ]


def sizes(module: bytes) -> tuple[int, int]:
    """The raw and `gzip -9` byte counts of a wasm module; anything else is refused."""
    if len(module) < 8 or module[:4] != WASM_MAGIC:
        raise SizeError("not a wasm module: no `\\0asm` header")
    packed = gzip.compress(module, compresslevel=9, mtime=0)
    return len(module), len(packed)


def record(slice_: dict, module: bytes, commit: str, rustc: str) -> dict:
    raw, packed = sizes(module)
    return {
        "schema": SCHEMA,
        "commit": commit,
        "rustc": rustc,
        "target": TARGET,
        "artifact": "release cdylib, -C link-dead-code=yes -C opt-level=s",
        "slices": [
            {
                "name": slice_["name"],
                "features": slice_["features"],
                "raw_bytes": raw,
                "gzip_bytes": packed,
            }
        ],
    }


def line(rec: dict) -> str:
    s = rec["slices"][0]
    return (
        f"{s['name']}: {s['raw_bytes']} bytes, {s['gzip_bytes']} bytes gzip -9 "
        "(release cdylib, dead code retained)"
    )


def commit_of() -> str:
    sha = os.environ.get("GITHUB_SHA")
    if sha:
        return sha
    out = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    if out.returncode != 0:
        raise SizeError(f"git rev-parse HEAD: {out.stderr.strip()}")
    return out.stdout.strip()


def rustc_version() -> str:
    out = subprocess.run(["rustc", "-V"], cwd=ROOT, capture_output=True, text=True, check=False)
    if out.returncode != 0:
        raise SizeError(f"rustc -V: {out.stderr.strip()}")
    return out.stdout.strip()


def artifact_of(messages: str) -> Path:
    """The `.wasm` cargo reports for this package's cdylib, from its JSON messages."""
    found = []
    for raw in messages.splitlines():
        try:
            msg = json.loads(raw)
        except ValueError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        if "cdylib" not in target.get("kind", []):
            continue
        if target.get("name") != CRATE:
            continue
        found += [f for f in msg.get("filenames", []) if f.endswith(".wasm")]
    if len(found) != 1:
        raise SizeError(f"cargo reported {len(found)} cdylib .wasm artifacts, expected one")
    return Path(found[0])


def probe_features(features: str) -> str:
    """The probe's feature list for a slice: each of the slice's features the probe forwards."""
    names = features.split(",")
    unknown = [f for f in names if f not in PROBE_FEATURES]
    if unknown:
        raise SizeError(f"the probe forwards no feature named {', '.join(unknown)}")
    return ",".join(names)


def probe_implications(manifest: Path = PROBE / "Cargo.toml") -> dict[str, set[str]]:
    """Each probe feature with the probe features it turns on, itself included."""
    try:
        table = tomllib.loads(manifest.read_text(encoding="utf-8")).get("features", {})
    except (OSError, ValueError) as e:
        raise SizeError(f"{manifest}: {e}") from e
    closure: dict[str, set[str]] = {}
    for name in table:
        seen, todo = set(), [name]
        while todo:
            f = todo.pop()
            if f in seen:
                continue
            seen.add(f)
            todo += [d for d in table.get(f, []) if d in table]
        closure[name] = seen
    return closure


def expected_exports(features: str, source: Path = PROBE / "src" / "lib.rs",
                     manifest: Path = PROBE / "Cargo.toml") -> set[str]:
    """The doors the probe exports for a slice: the rows of its `EXPORTS` whose feature the
    slice's features turn on (`primitives` always), and the input buffer's two."""
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as e:
        raise SizeError(f"{source}: {e}") from e
    rows = EXPORT_ROW.findall(text)
    if not rows:
        raise SizeError(f"{source}: no `EXPORTS` rows")
    closure = probe_implications(manifest)
    on = {"primitives"}
    for f in probe_features(features).split(","):
        on |= closure.get(f, {f})
    return {name for feature, name in rows if feature in on} | set(PROBE_BUFFER)


def exported_functions(module: bytes) -> set[str]:
    """The names the module exports as functions."""
    names = set()
    for sid, _name, payload in sections(module):
        if sid != 7:
            continue
        count, at = leb128(payload, 0)
        for _ in range(count):
            length, at = leb128(payload, at)
            name = payload[at : at + length].decode("utf-8", "replace")
            at += length
            kind = payload[at]
            _, at = leb128(payload, at + 1)
            if kind == 0:
                names.add(name)
    return names


def check_exports(slice_: dict, module: bytes) -> None:
    """The probe's build test on wasm32: the module exports exactly the slice's doors."""
    want = expected_exports(slice_["features"])
    have = {n for n in exported_functions(module) if n.startswith("probe_")}
    if want != have:
        missing = ", ".join(sorted(want - have)) or "none"
        extra = ", ".join(sorted(have - want)) or "none"
        raise SizeError(f"the probe of `{slice_['name']}` exports other doors: missing {missing}; not listed {extra}")


def probe_command(features: str) -> list[str]:
    return [
        "cargo",
        "build",
        "--release",
        "--lib",
        "--manifest-path",
        str(PROBE / "Cargo.toml"),
        "--target",
        TARGET,
        "--no-default-features",
        "--features",
        probe_features(features),
        "--message-format=json-render-diagnostics",
    ]


def leb128(data: bytes, at: int) -> tuple[int, int]:
    """An unsigned LEB128 number at `at`: the value and the offset after it."""
    value = shift = 0
    while True:
        if at >= len(data) or shift > 63:
            raise SizeError("not a wasm module: a number runs past its section")
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, at


def leb_bytes(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def sections(module: bytes) -> list[tuple[int, str, bytes]]:
    """The module's sections in order: `(id, custom name or "", payload)`."""
    if len(module) < 8 or module[:4] != WASM_MAGIC:
        raise SizeError("not a wasm module: no `\\0asm` header")
    out, at = [], 8
    while at < len(module):
        sid = module[at]
        size, start = leb128(module, at + 1)
        end = start + size
        if end > len(module):
            raise SizeError("not a wasm module: a section runs past the end")
        payload = module[start:end]
        name = ""
        if sid == 0:
            length, body = leb128(payload, 0)
            name = payload[body : body + length].decode("utf-8", "replace")
        out.append((sid, name, payload))
        at = end
    return out


def imported_functions(payload: bytes) -> int:
    """How many functions the import section imports (they come first in the index space)."""
    count, at = leb128(payload, 0)
    functions = 0
    for _ in range(count):
        for _ in range(2):  # module and field names
            length, at = leb128(payload, at)
            at += length
        kind = payload[at]
        at += 1
        if kind == 0:  # a function: its type index
            _, at = leb128(payload, at)
            functions += 1
        elif kind == 1:  # a table: element type, limits
            at += 1
            flags, at = leb128(payload, at)
            _, at = leb128(payload, at)
            if flags & 1:
                _, at = leb128(payload, at)
        elif kind == 2:  # a memory: limits
            flags, at = leb128(payload, at)
            _, at = leb128(payload, at)
            if flags & 1:
                _, at = leb128(payload, at)
        elif kind == 3:  # a global: value type, mutability
            at += 2
        elif kind == 4:  # a tag: attribute, type index
            at += 1
            _, at = leb128(payload, at)
        else:
            raise SizeError(f"not a wasm module: import kind {kind}")
    return functions


def function_names(payload: bytes) -> dict[int, str]:
    """The name section's function names, by function index."""
    length, at = leb128(payload, 0)
    at += length
    names: dict[int, str] = {}
    while at < len(payload):
        kind = payload[at]
        size, start = leb128(payload, at + 1)
        at = start + size
        if kind != 1:
            continue
        count, j = leb128(payload, start)
        for _ in range(count):
            index, j = leb128(payload, j)
            length, j = leb128(payload, j)
            names[index] = payload[j : j + length].decode("utf-8", "replace")
            j += length
    return names


def code_bodies(payload: bytes) -> list[tuple[int, int]]:
    """Each function body of the code section: `(offset of its size, bytes including it)`."""
    count, at = leb128(payload, 0)
    out = []
    for _ in range(count):
        size, body = leb128(payload, at)
        out.append((at, body + size - at))
        at = body + size
    if at != len(payload):
        raise SizeError("not a wasm module: the code section's bodies do not fill it")
    return out


EMPTY_BODY = b"\x02\x00\x0b"  # size 2: no locals, `end`


def deployed(module: bytes) -> tuple[bytes, dict[int, int], dict[int, str], int]:
    """The module a deploy ships, with what it reads: the module less its custom sections and
    with each wasm-bindgen description function's body emptied; each defined function's body
    bytes by index; the function names; the bytes of the description bodies removed."""
    parts = sections(module)
    names: dict[int, str] = {}
    imports = 0
    for sid, name, payload in parts:
        if sid == 0 and name == "name":
            names = function_names(payload)
        elif sid == 2:
            imports = imported_functions(payload)
    out = bytearray(module[:8])
    bodies: dict[int, int] = {}
    removed = 0
    for sid, _name, payload in parts:
        if sid == 0:
            continue
        if sid == 10:
            code = bytearray()
            listed = code_bodies(payload)
            code += leb_bytes(len(listed))
            for n, (at, size) in enumerate(listed):
                index = imports + n
                if names.get(index, "").startswith(DESCRIBE):
                    removed += size - len(EMPTY_BODY)
                    code += EMPTY_BODY
                    bodies[index] = len(EMPTY_BODY)
                else:
                    code += payload[at : at + size]
                    bodies[index] = size
            payload = bytes(code)
        out.append(sid)
        out += leb_bytes(len(payload))
        out += payload
    return bytes(out), bodies, names, removed


def _v0_ident(sym: str, at: int) -> tuple[str, int]:
    punycode = sym.startswith("u", at)
    if punycode:
        at += 1
    end = at
    while end < len(sym) and sym[end].isdigit():
        end += 1
    if end == at:
        raise ValueError("no identifier")
    length = int(sym[at:end])
    at = end
    if at < len(sym) and sym[at] == "_":
        at += 1
    return sym[at : at + length], at + length


def _v0_disambiguator(sym: str, at: int) -> int:
    if sym.startswith("s", at):
        end = sym.index("_", at)
        return end + 1
    return at


def _v0_base62(sym: str, at: int) -> tuple[int, int]:
    end = sym.index("_", at)
    digits = sym[at:end]
    value = 0
    for c in digits:
        value = value * 62 + "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".index(c)
    return (value + 1 if digits else 0), end + 1


def _v0_path_crate(sym: str, at: int, depth: int = 0) -> str:
    """The crate a v0 path names at `at` (the crate root its outermost path stands on)."""
    if depth > 64:
        raise ValueError("too deep")
    tag = sym[at]
    if tag == "C":
        return _v0_ident(sym, _v0_disambiguator(sym, at + 1))[0]
    if tag in "NI":
        return _v0_path_crate(sym, at + 2 if tag == "N" else at + 1, depth + 1)
    if tag in "MX":
        return _v0_path_crate(sym, _v0_disambiguator(sym, at + 1), depth + 1)
    if tag == "Y":
        ty = at + 1
        if sym[ty] in "RQ":  # a reference: its optional lifetime, then the type it refers to
            ty += 1
            if sym[ty] == "L":
                _, ty = _v0_base62(sym, ty + 1)
        if sym[ty] in "CNMXYIB":
            return _v0_path_crate(sym, ty, depth + 1)
        if sym[ty] in "abcdefhijklmnopstuvxyz":
            return _v0_path_crate(sym, ty + 1, depth + 1)  # a basic type: the trait's crate
        raise ValueError("a type that is no path")
    if tag == "B":
        offset, _ = _v0_base62(sym, at + 1)
        return _v0_path_crate(sym, 2 + offset, depth + 1)
    raise ValueError(f"tag {tag}")


def crate_of(name: str) -> str:
    """The crate a function's linked name belongs to: the crate of a Rust symbol's path (v0 or
    legacy mangling), `[wasm-bindgen]` for wasm-bindgen's generated functions, `[probe]` for the
    probe's own exports and functions, `[unmangled]` for any other name, `[unnamed]` for no name.
    A trait method whose type is a basic type or a generic (`<&T as Trait>`, v0 `Y` then a
    one-letter type, either behind a reference) is its trait's crate; one whose type is a path,
    behind a reference or not, is that type's crate."""
    if not name:
        return "[unnamed]"
    if name.startswith("_R"):
        start = 2
        while start < len(name) and name[start].isdigit():
            start += 1  # an encoding version
        try:
            crate = _v0_path_crate(name, start)
        except (ValueError, IndexError):
            return "[unparsed]"
        return "[probe]" if crate == PROBE_CRATE else crate
    if name.startswith("_ZN"):
        end = 3
        while end < len(name) and name[end].isdigit():
            end += 1
        first = name[end : end + int(name[3:end] or 0)]
        impl = False
        for prefix in ("_$LT$", "$LT$"):
            if first.startswith(prefix):
                first = first[len(prefix) :]
                impl = True
        if impl:
            # `<&T as Trait>`, `<&mut x..Y as Trait>`: the referred type's crate where it is a
            # path, else (a generic or a basic type) the trait's crate
            for ref in ("$RF$", "mut$u20$"):
                if first.startswith(ref):
                    first = first[len(ref) :]
            head = first.split("$u20$as$u20$")[0]
            if ".." not in head.split("$LT$")[0] and "$u20$as$u20$" in first:
                first = first.split("$u20$as$u20$", 1)[1]
        crate = first.split("..")[0].split("$")[0] or "[unparsed]"
        return "[probe]" if crate == PROBE_CRATE else crate
    if name.startswith(("__wbindgen", "__wbg", "__externref")):
        return "[wasm-bindgen]"
    if name.startswith("probe_"):
        return "[probe]"
    return "[unmangled]"


def attribution(module: bytes) -> tuple[bytes, list[dict], int]:
    """The deployed module, its bytes by crate (largest first) and the description bytes it
    removed. Every byte of the deployed module is on exactly one line."""
    shipped, bodies, names, removed = deployed(module)
    by_crate: dict[str, list[int]] = {}
    code_total = 0
    for index, size in bodies.items():
        crate = crate_of(names.get(index, ""))
        entry = by_crate.setdefault(crate, [0, 0])
        entry[0] += size
        entry[1] += 1
        code_total += size
    data = 0
    for sid, _name, payload in sections(shipped):
        if sid == 11:
            data += len(payload)
    by_crate["[data segments]"] = [data, 0]
    by_crate["[module sections and headers]"] = [len(shipped) - code_total - data, 0]
    ordered = sorted(by_crate.items(), key=lambda kv: (-kv[1][0], kv[0]))
    lines = [{"crate": c, "bytes": v[0], "functions": v[1]} for c, v in ordered]
    return shipped, lines, removed


def reach(slice_: dict, module: bytes, commit: str, rustc: str) -> tuple[dict, dict]:
    """The probe's size entry and its attribution record."""
    shipped, lines, removed = attribution(module)
    raw, packed = sizes(shipped)
    entry = {"probe_raw_bytes": raw, "probe_gzip_bytes": packed}
    attr = {
        "schema": SCHEMA,
        "commit": commit,
        "rustc": rustc,
        "target": TARGET,
        "slice": slice_["name"],
        "features": slice_["features"],
        "artifact": PROBE_ARTIFACT,
        "raw_bytes": raw,
        "description_bytes_removed": removed,
        "crates": lines,
    }
    return entry, attr


def merge_reach(slice_: dict, entry: dict, existing: dict | None, commit: str, rustc: str) -> dict:
    """The record with the probe's size beside the record's, for the slice's entry: the record
    `measure` wrote for this slice and commit when one is given, else a record of its own."""
    if existing is not None:
        listed = existing.get("slices")
        if (
            existing.get("schema") == SCHEMA
            and existing.get("commit") == commit
            and isinstance(listed, list)
            and len(listed) == 1
            and isinstance(listed[0], dict)
            and listed[0].get("name") == slice_["name"]
        ):
            rec = dict(existing)
            rec["probe_artifact"] = PROBE_ARTIFACT
            rec["slices"] = [{**listed[0], **entry}]
            return rec
        raise SizeError(f"the record given is not `{slice_['name']}`'s at this commit")
    return {
        "schema": SCHEMA,
        "commit": commit,
        "rustc": rustc,
        "target": TARGET,
        "probe_artifact": PROBE_ARTIFACT,
        "slices": [{"name": slice_["name"], "features": slice_["features"], **entry}],
    }


def reach_lines(rec: dict, attr: dict, top: int = 12) -> list[str]:
    s = rec["slices"][0]
    out = [
        f"{s['name']}: {s['probe_raw_bytes']} bytes, {s['probe_gzip_bytes']} bytes gzip -9 "
        "(the probe: what a Worker reaches)"
    ]
    total = attr["raw_bytes"] or 1
    for e in attr["crates"][:top]:
        share = 100.0 * e["bytes"] / total
        out.append(f"  {e['bytes']:>9}  {share:5.1f}%  {e['crate']}")
    return out


def probe_artifact_of(messages: str) -> Path:
    found = []
    for raw in messages.splitlines():
        try:
            msg = json.loads(raw)
        except ValueError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        if "cdylib" not in target.get("kind", []) or target.get("name") != PROBE_CRATE:
            continue
        found += [f for f in msg.get("filenames", []) if f.endswith(".wasm")]
    if len(found) != 1:
        raise SizeError(f"cargo reported {len(found)} probe .wasm artifacts, expected one")
    return Path(found[0])


def build_probe(slice_: dict) -> bytes:
    out = subprocess.run(
        probe_command(slice_["features"]), cwd=PROBE, stdout=subprocess.PIPE, text=True, check=False
    )
    if out.returncode != 0:
        raise SizeError(f"the probe of `{slice_['name']}` did not build")
    return probe_artifact_of(out.stdout).read_bytes()


def write_reach(slice_: dict, module: bytes, out: str | None, attr_out: str | None) -> None:
    check_exports(slice_, module)
    commit, rustc = commit_of(), rustc_version()
    entry, attr = reach(slice_, module, commit, rustc)
    existing = None
    if out and Path(out).exists():
        try:
            existing = json.loads(Path(out).read_text(encoding="utf-8"))
        except ValueError as e:
            raise SizeError(f"{out}: {e}") from e
    rec = merge_reach(slice_, entry, existing, commit, rustc)
    for text in reach_lines(rec, attr):
        print(text)
    for path_text, value in ((out, rec), (attr_out, attr)):
        if path_text:
            path = Path(path_text)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def measure(slice_: dict) -> dict:
    out = subprocess.run(
        build_command(slice_["features"]), cwd=ROOT, stdout=subprocess.PIPE, text=True, check=False
    )
    if out.returncode != 0:
        raise SizeError(f"the release cdylib of `{slice_['name']}` did not build")
    module = artifact_of(out.stdout).read_bytes()
    return record(slice_, module, commit_of(), rustc_version())


def write(rec: dict, out: str | None) -> None:
    print(line(rec))
    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--budgets", default=str(BUDGETS), help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("names")
    features = sub.add_parser("features")
    features.add_argument("slice")
    measure_p = sub.add_parser("measure")
    measure_p.add_argument("slice")
    measure_p.add_argument("--out", type=cli_paths.output_text)
    record_p = sub.add_parser("record")
    record_p.add_argument("slice")
    record_p.add_argument("wasm")
    record_p.add_argument("--out", type=cli_paths.output_text)
    probe_p = sub.add_parser("probe")
    probe_p.add_argument("slice")
    probe_p.add_argument("--out", type=cli_paths.output_text)
    probe_p.add_argument("--attribution", type=cli_paths.output_text)
    reach_p = sub.add_parser("reach")
    reach_p.add_argument("slice")
    reach_p.add_argument("wasm")
    reach_p.add_argument("--out", type=cli_paths.output_text)
    reach_p.add_argument("--attribution", type=cli_paths.output_text)
    args = parser.parse_args(argv)
    budgets = Path(args.budgets)
    try:
        if args.command == "names":
            for s in load_slices(budgets):
                print(s["name"])
        elif args.command == "features":
            print(slice_named(args.slice, budgets)["features"])
        elif args.command == "measure":
            write(measure(slice_named(args.slice, budgets)), args.out)
        elif args.command == "probe":
            slice_ = slice_named(args.slice, budgets)
            write_reach(slice_, build_probe(slice_), args.out, args.attribution)
        elif args.command == "reach":
            slice_ = slice_named(args.slice, budgets)
            write_reach(slice_, Path(args.wasm).read_bytes(), args.out, args.attribution)
        else:
            module = Path(args.wasm).read_bytes()
            write(record(slice_named(args.slice, budgets), module, commit_of(), rustc_version()), args.out)
    except (SizeError, OSError) as e:
        print(f"wasm_sizes: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

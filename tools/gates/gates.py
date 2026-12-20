"""Run, on a contributor's machine, the gates of the required checks of `ci.yml` that such a
machine can run: the steps of the jobs `test`, `test-integration`, `lint`, `checks`,
`scripts-tests` and `semver` (`test-verdict` and `checks-verdict`, which report the Test Suite and
`checks` for their two parts, read their results). The required checks
it cannot run are rows of the table with their reasons (`dependents`, which builds other
repositories against the tree on hosted runners; `sibling-judge`, another workflow's, whose
file-class rule runs here as a gate); `--list` names them.

Every gate is a row of `gates.toml` beside this file: the step of `ci.yml` it mirrors and where
its command is read from (the step's own `run:` block, some lines of it, or the table). The
selection with no option is CI's own: the plan script the Test Suite runs (`affected_tests.py`),
run on the files the working tree changes against the line, and each step's `if:` read against
its outputs. Written for the Python 3 of a stock Mac (3.9) and the bash 3.2 of `/bin/bash`.

    tools/gates/run [--list | --fast | --all | --only NAME] [--quiet] [--body FILE]

`--body FILE` names the file that holds the pull request's body; a gate's `env` reads its text
as `{body}` (the gate `public-text` reads it as a pull request's), and as nothing when none is
named.
"""

import argparse
import datetime
import hashlib
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

HERE = Path(__file__).resolve().parent

# A shim for the one bash 4 builtin a step's block uses (`mapfile -t name < file`), so that a
# block runs under the bash 3.2 a Mac has; bash 4 and later keep their own.
PRELUDE = """\
if ! type mapfile >/dev/null 2>&1; then
  mapfile() {
    [ "$1" = -t ] || { echo "mapfile: only the form 'mapfile -t name' is read here" >&2; return 2; }
    eval "$2=()"
    while IFS= read -r __gates_line || [ -n "$__gates_line" ]; do
      eval "$2+=(\\"\\$__gates_line\\")"
    done
  }
fi
"""


class Refusal(Exception):
    """A gate, or the tool, cannot run here; the text says why."""


# -- the table: the TOML that gates.toml is written in ----------------------------------------

def _string(text: str, pos: int) -> Tuple[str, int]:
    """A TOML string at `pos`: basic, literal or literal multi-line."""
    if text.startswith("'''", pos):
        end = text.index("'''", pos + 3)
        body = text[pos + 3:end]
        if body.startswith("\n"):
            body = body[1:]
        return body, end + 3
    if text[pos] == "'":
        end = text.index("'", pos + 1)
        return text[pos + 1:end], end + 1
    if text[pos] == '"':
        out = []
        i = pos + 1
        while text[i] != '"':
            if text[i] == "\\":
                nxt = text[i + 1]
                out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}[nxt])
                i += 2
            else:
                out.append(text[i])
                i += 1
        return "".join(out), i + 1
    raise ValueError(f"no string at offset {pos}")


def _skip(text: str, pos: int) -> int:
    """Past spaces, newlines and comments."""
    while pos < len(text):
        if text[pos] in " \t\r\n,":
            pos += 1
        elif text[pos] == "#":
            pos = text.index("\n", pos) if "\n" in text[pos:] else len(text)
        else:
            break
    return pos


def _value(text: str, pos: int) -> Tuple[Any, int]:
    if text.startswith("true", pos):
        return True, pos + 4
    if text.startswith("false", pos):
        return False, pos + 5
    if text[pos] == "[":
        items = []
        pos = _skip(text, pos + 1)
        while text[pos] != "]":
            item, pos = _string(text, pos)
            items.append(item)
            pos = _skip(text, pos)
        return items, pos + 1
    return _string(text, pos)


def parse_table(text: str) -> Dict[str, Any]:
    """The subset of TOML the table is written in: top-level keys, arrays of tables, strings
    (basic, literal, literal multi-line), booleans and arrays of strings."""
    doc: Dict[str, Any] = {}
    current: Dict[str, Any] = doc
    pos = _skip(text, 0)
    while pos < len(text):
        header = re.compile(r"\[\[([A-Za-z0-9_-]+)\]\]").match(text, pos)
        if header:
            current = {}
            doc.setdefault(header.group(1), []).append(current)
            pos = header.end()
        else:
            key = re.compile(r"([A-Za-z0-9_-]+)\s*=\s*").match(text, pos)
            if not key:
                raise ValueError(f"gates.toml: cannot read at offset {pos}: {text[pos:pos + 40]!r}")
            value, pos = _value(text, key.end())
            if key.group(1) in current:
                raise ValueError(f"gates.toml: the key {key.group(1)} is written twice")
            current[key.group(1)] = value
        pos = _skip(text, pos)
    return doc


# -- the workflow: the YAML that ci.yml is written in ------------------------------------------

def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def _block(lines: List[str], start: int, indent: int) -> Tuple[List[str], int]:
    """The lines after `start` indented deeper than `indent` (blank lines kept), and the
    index past them."""
    out = []
    i = start
    while i < len(lines) and (not lines[i].strip() or _indent(lines[i]) > indent):
        out.append(lines[i])
        i += 1
    while out and not out[-1].strip():
        out.pop()
    return out, i


def _map(lines: List[str]) -> Dict[str, str]:
    """A one-level map of scalars (an `env:` or a `with:`); a key whose value is a block
    keeps the block's text."""
    out = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.strip().startswith("#"):
            i += 1
            continue
        key, _, value = line.strip().partition(":")
        value = value.strip()
        if value in ("|", ">-", ">"):
            body, i = _block(lines, i + 1, _indent(line))
            out[key] = "\n".join(b[_indent(line) + 2:] for b in body)
            continue
        out[key] = _scalar(value)
        i += 1
    return out


def parse_workflow(text: str) -> Dict[str, Any]:
    """The workflow's `env:` and each job's `env:` and steps (name, if, shell, env, run,
    uses, with), read by indentation as `ci.yml` is written."""
    lines = text.split("\n")
    workflow: Dict[str, Any] = {"env": {}, "jobs": {}}
    i = 0
    while i < len(lines):
        line = lines[i]
        if line == "env:":
            body, i = _block(lines, i + 1, 0)
            workflow["env"] = _map(body)
            continue
        if line == "jobs:":
            body, i = _block(lines, i + 1, 0)
            workflow["jobs"] = _jobs(body)
            continue
        i += 1
    return workflow


def _jobs(lines: List[str]) -> Dict[str, Any]:
    jobs: Dict[str, Any] = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        match = re.fullmatch(r"  ([A-Za-z0-9_-]+):", line)
        if not match:
            i += 1
            continue
        body, i = _block(lines, i + 1, 2)
        jobs[match.group(1)] = _job(body)
    return jobs


def _job(lines: List[str]) -> Dict[str, Any]:
    job: Dict[str, Any] = {"env": {}, "steps": []}
    i = 0
    while i < len(lines):
        line = lines[i]
        if line == "    env:":
            body, i = _block(lines, i + 1, 4)
            job["env"] = _map(body)
            continue
        if line == "    steps:":
            body, i = _block(lines, i + 1, 4)
            job["steps"] = _steps(body)
            continue
        i += 1
    return job


def _steps(lines: List[str]) -> List[Dict[str, Any]]:
    steps: List[Dict[str, Any]] = []
    starts = [n for n, line in enumerate(lines) if line.startswith("      - ")]
    for k, start in enumerate(starts):
        end = starts[k + 1] if k + 1 < len(starts) else len(lines)
        body = ["        " + lines[start][8:]] + lines[start + 1:end]
        step: Dict[str, Any] = {"env": {}, "with": {}}
        i = 0
        while i < len(body):
            line = body[i]
            key = re.fullmatch(r"        ([A-Za-z0-9_-]+):(.*)", line)
            if not key:
                i += 1
                continue
            name, value = key.group(1), key.group(2).strip()
            if value in ("|", ">-", ">") or (not value and name in ("env", "with")):
                block, i = _block(body, i + 1, 8)
                if name in ("env", "with"):
                    step[name] = _map(block)
                else:
                    step[name] = "\n".join(b[10:] for b in block)
                continue
            step[name] = _scalar(value)
            i += 1
        steps.append(step)
    return steps


def find_step(workflow: Dict[str, Any], job: str, name: str) -> Optional[Dict[str, Any]]:
    for step in workflow["jobs"].get(job, {}).get("steps", []):
        if step.get("name") == name:
            return step
    return None


def named_toolchains(lines: List[str], env: Dict[str, str],
                     manifest: Optional[str] = None) -> Set[str]:
    """The toolchains a block names beside its job's: each `cargo +N`; each `cargo "+$V"` whose
    variable a line of the block reads from `Cargo.toml`'s `rust-version` (`manifest`, the
    minimum compiler's step); and each `RUSTUP_TOOLCHAIN=` a line sets, a value or a variable
    of the gate's environment."""
    text = "\n".join(lines)
    names = set(re.findall(r"cargo \+([0-9][0-9.]*)", text))
    for variable in sorted(set(re.findall(r'cargo "?\+\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?', text))):
        reads = re.search(rf"^\s*{variable}=\$\(sed -n '[^']*rust-version[^']*' Cargo\.toml\)\s*$",
                          text, re.M)
        if not reads:
            raise Refusal(f"cargo +${variable} names no toolchain here")
        found = re.search(r'^rust-version = "([0-9][0-9.]*)"$', manifest or "", re.M)
        if not found:
            raise Refusal(f"Cargo.toml names no rust-version for cargo +${variable}")
        names.add(found.group(1))
    for value in re.findall(r'RUSTUP_TOOLCHAIN="?([^"\s]+)"?\s', text):
        variable = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", value)
        name = env.get(variable.group(1), "") if variable else value
        if not name:
            raise Refusal(f"RUSTUP_TOOLCHAIN={value} names no toolchain here")
        names.add(name)
    return names


def job_toolchain(workflow: Dict[str, Any], job: str, name: str, stable: str) -> str:
    """The toolchain the job's last rust-toolchain step before the named step installs:
    `stable` (or the matrix's stable cell) as the table's number."""
    toolchain = "stable"
    for step in workflow["jobs"][job]["steps"]:
        if step.get("name") == name:
            break
        if "rust-toolchain" in step.get("uses", ""):
            toolchain = step["with"].get("toolchain", toolchain)
    return stable if toolchain in ("stable", "${{ matrix.rust }}") else toolchain


# -- the conditions: a step's `if:` against the plan's outputs ---------------------------------

def evaluate(condition: str, outputs: Dict[str, str]) -> bool:
    """A step's `if:`, of the forms `ci.yml`'s required jobs write, on a pull request.
    A reference this reader does not know reads as unknown, and an unknown condition holds."""
    text = condition.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    if not text:
        return True
    tokens = re.findall(r"\(|\)|&&|\|\||!cancelled\(\)|[!=]=|'[^']*'|[A-Za-z0-9_.-]+|!", text)
    pos = [0]

    def ref(name: str) -> Optional[str]:
        if name.startswith("steps.plan.outputs."):
            return outputs.get(name[len("steps.plan.outputs."):])
        if name == "steps.ready.outcome":
            return "skipped" if outputs.get("docs_only") == "true" else "success"
        if name == "github.event_name":
            return "pull_request"
        return None

    def atom() -> Optional[bool]:
        tok = tokens[pos[0]]
        pos[0] += 1
        if tok == "(":
            value = expr()
            pos[0] += 1
            return value
        if tok == "!cancelled()":
            return True
        if tok == "!":
            inner = atom()
            return None if inner is None else not inner
        if pos[0] < len(tokens) and tokens[pos[0]] in ("==", "!="):
            op, literal = tokens[pos[0]], tokens[pos[0] + 1].strip("'")
            pos[0] += 2
            left = ref(tok)
            if left is None:
                return None
            return (left == literal) == (op == "==")
        return None

    def conj() -> Optional[bool]:
        value = atom()
        while pos[0] < len(tokens) and tokens[pos[0]] == "&&":
            pos[0] += 1
            right = atom()
            value = False if value is False or right is False else (
                None if value is None or right is None else True)
        return value

    def expr() -> Optional[bool]:
        value = conj()
        while pos[0] < len(tokens) and tokens[pos[0]] == "||":
            pos[0] += 1
            right = conj()
            value = True if value is True or right is True else (
                None if value is None or right is None else False)
        return value

    try:
        value = expr()
    except IndexError:
        return True
    return True if value is None else value


# -- the gates ---------------------------------------------------------------------------------

def gate_lines(gate: Dict[str, Any], step: Dict[str, Any]) -> List[str]:
    """The lines the gate runs, read from the step's block or the table."""
    source = gate.get("source", "ci")
    if source == "table":
        return gate["run"].rstrip("\n").split("\n")
    block = step.get("run", "").split("\n")
    drop = gate.get("drop", [])

    def dropped(line: str) -> bool:
        return any(line.strip().startswith(prefix) for prefix in drop)

    if source == "ci":
        return [line for line in block if not dropped(line)]
    if source == "lines":
        return [line.strip() for line in block
                if any(line.strip().startswith(p) for p in gate.get("match", []))
                and not dropped(line)]
    raise ValueError(f"gate {gate['name']}: no source {source}")


EXPRESSION = re.compile(r"\$\{\{\s*([^}]*?)\s*\}\}")


def substitute(value: str, known: Dict[str, str]) -> str:
    """The `${{ }}` expressions the tool can answer; any other refuses the gate."""
    def one(match: "re.Match[str]") -> str:
        name = match.group(1)
        if name in known:
            return known[name]
        raise Refusal(f"an expression this tool does not read: ${{{{ {name} }}}}")
    return EXPRESSION.sub(one, value)


class Runner:
    def __init__(self, root: Path, table: Dict[str, Any], workflow: Dict[str, Any],
                 home: Path, quiet: bool, out=sys.stdout) -> None:
        self.root = root
        self.table = table
        self.workflow = workflow
        self.home = home
        self.quiet = quiet
        self.out = out
        self.runner_temp = home / "runner-temp"
        self.runner_temp.mkdir(parents=True, exist_ok=True)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        self.logs = home / "logs" / stamp
        self.logs.mkdir(parents=True, exist_ok=True)
        target = os.environ.get("CARGO_TARGET_DIR") or str(home / "target")
        if not os.path.isabs(target) or is_within(Path(target), root):
            raise Refusal(f"CARGO_TARGET_DIR must be an absolute path outside the checkout: {target}")
        self.target = target
        self.base = ""
        self.body = ""
        self.outputs: Dict[str, str] = {}

    def say(self, line: str, always: bool = False) -> None:
        if always or not self.quiet:
            print(line, file=self.out, flush=True)

    def step_of(self, gate: Dict[str, Any]) -> Dict[str, Any]:
        if gate.get("workflow", "ci.yml") != "ci.yml":
            return {"name": gate["step"], "env": {}}
        step = find_step(self.workflow, gate["job"], gate["step"])
        if step is None:
            raise Refusal(f"ci.yml has no step '{gate['step']}' in the job {gate['job']}")
        return step

    def holds(self, gate: Dict[str, Any]) -> bool:
        if gate.get("workflow", "ci.yml") != "ci.yml":
            return True
        return evaluate(self.step_of(gate).get("if", ""), self.outputs)

    def known(self) -> Dict[str, str]:
        """The `${{ }}` expressions the tool answers: the runner's scratch folder, the
        checkout and the plan's outputs."""
        known = {"runner.temp": str(self.runner_temp), "github.workspace": str(self.root)}
        known.update({f"steps.plan.outputs.{k}": v for k, v in self.outputs.items()})
        return known

    def environment(self, gate: Dict[str, Any], step: Dict[str, Any]) -> Dict[str, str]:
        known = self.known()
        env = dict(os.environ)
        env.update({
            "RUNNER_TEMP": str(self.runner_temp),
            "GITHUB_WORKSPACE": str(self.root),
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_OUTPUT": str(self.runner_temp / "github-output"),
            "GITHUB_ENV": str(self.runner_temp / "github-env"),
            "GITHUB_STEP_SUMMARY": str(self.runner_temp / "github-step-summary"),
            "CARGO_TARGET_DIR": self.target,
            "GATES_BASE": self.base,
        })
        overrides = {}
        for item in gate.get("env", []):
            key, _, value = item.partition("=")
            overrides[key] = value.replace("{base}", self.base).replace("{body}", self.body)
        job = self.workflow["jobs"].get(gate["job"], {})
        # the step's own env serves its whole block; a gate of some lines or of the table
        # takes the workflow's and the job's alone
        own = step.get("env", {}) if gate.get("source", "ci") == "ci" else {}
        for layer in (self.workflow["env"], job.get("env", {}), own):
            for key, value in layer.items():
                if key in overrides:
                    continue
                if key in os.environ and "${{" in value:
                    continue  # a path the caller names, where CI names its own checkout
                env[key] = substitute(value, known)
        env.update(overrides)
        return env

    def needs(self, gate: Dict[str, Any], env: Dict[str, str], toolchains: List[str]) -> None:
        """Make or find what the gate needs, or refuse it in words; a target is asked of every
        toolchain the gate's block runs."""
        bin_dir = self.runner_temp / "bin"
        bin_dir.mkdir(exist_ok=True)
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        for need in gate.get("needs", []):
            words = need.split()
            kind = words[0]
            if kind == "venv":
                self.venv(words[1], self.root / words[2], env)
            elif kind == "tool":
                binary = words[1]
                version = re.sub(r"\{env:([A-Z0-9_]+)\}", lambda m: env.get(m.group(1), ""), words[2])
                if not version:
                    raise Refusal(f"ci.yml names no version for {binary} ({words[2]})")
                found = shutil.which(binary, path=os.environ.get("PATH", ""))
                if not found:
                    raise Refusal(f"{binary} {version} is not on PATH")
                shown = subprocess.run([found] + words[4:], capture_output=True, text=True,
                                       check=False)
                if version not in (shown.stdout + shown.stderr).split() and \
                        f"version: {version}" not in shown.stdout + shown.stderr and \
                        f"v{version}" not in (shown.stdout + shown.stderr).split():
                    printed = (shown.stdout + shown.stderr).strip().splitlines()
                    raise Refusal(f"{binary} on PATH is not version {version} "
                                  f"({printed[0] if printed else 'no version printed'})")
                link = bin_dir / binary
                if link.is_symlink() or link.exists():
                    link.unlink()
                link.symlink_to(found)
            elif kind == "env":
                if not os.environ.get(words[1]):
                    raise Refusal(f"{words[1]} is not set (CI checks out its own; name yours)")
            elif kind == "corpus":
                refused = corpus_refusal(self.root, env.get(CORPUS_ENV, ""))
                if refused:
                    raise Refusal(refused)
            elif kind == "target":
                for toolchain in toolchains:
                    try:
                        installed = subprocess.run(
                            ["rustup", "target", "list", "--installed", "--toolchain", toolchain],
                            capture_output=True, text=True, check=False).stdout.split()
                    except OSError:
                        installed = []
                    if words[1] not in installed:
                        raise Refusal(f"the target {words[1]} is not installed for {toolchain}: "
                                      f"rustup target add {words[1]} --toolchain {toolchain}")
            else:
                raise Refusal(f"a need this tool does not read: {need}")

    def venv(self, name: str, requirements: Path, env: Dict[str, str]) -> None:
        """A virtual environment outside the checkout at the requirement file's pins: by their
        hashes where the hashed wheels are for this machine (Linux on x86-64), by version name
        where they are for Linux alone. Linked at `$RUNNER_TEMP/<name>`, as CI makes it."""
        try:
            text = requirements.read_text()
        except OSError as error:
            raise Refusal(f"the requirements of {name} cannot be read: {error}") from None
        python = os.environ.get("BSV_RS_GATES_PYTHON") or venv_python()
        hashed = sys.platform.startswith("linux") and platform.machine() in ("x86_64", "AMD64")
        key = hashlib.sha256((text + python + str(hashed)).encode()).hexdigest()[:16]
        place = self.home / "venv" / f"{name}-{key}"
        log = self.logs / f"venv-{name}.log"
        if not (place / ".complete").exists():
            if place.exists():
                shutil.rmtree(place)
            with open(log, "w") as handle:
                handle.write(f"python: {python}\n")
                handle.write("installed by their hashes\n" if hashed else
                             "installed by version name: the hashed wheels are for Linux on "
                             "x86-64 alone\n")
                handle.flush()
                made = subprocess.run([python, "-m", "venv", str(place)], stdout=handle,
                                      stderr=subprocess.STDOUT, check=False)
                if made.returncode == 0:
                    if hashed:
                        args = ["--require-hashes", "-r", str(requirements)]
                    else:
                        pins = re.findall(r"^([A-Za-z0-9_.-]+==[^ \\\n]+)", text, re.M)
                        args = pins
                    made = subprocess.run(
                        [str(place / "bin" / "python"), "-m", "pip", "install", "--quiet",
                         "--disable-pip-version-check", "--no-deps", "--only-binary", ":all:"]
                        + args, stdout=handle, stderr=subprocess.STDOUT, check=False)
            if made.returncode != 0:
                raise Refusal(f"the virtual environment {name} was not made (log {log})")
            (place / ".complete").write_text("")
        link = self.runner_temp / name
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(place)

    def toolchain_ready(self, toolchain: str, lines: List[str], env: Dict[str, str]) -> List[str]:
        """Refuse the gate unless every toolchain its block names is installed: the job's,
        each `cargo +N`, the minimum compiler a `cargo "+$msrv"` names by `rust-version`, and
        each a line selects by `RUSTUP_TOOLCHAIN=` (the combined wasm32 slice's probe, #1354).
        The toolchains, sorted."""
        manifest = self.root / "Cargo.toml"
        wanted = {toolchain} | named_toolchains(
            lines, env, manifest.read_text() if manifest.is_file() else None)
        for name in sorted(wanted):
            try:
                shown = subprocess.run(["rustup", "run", name, "rustc", "--version"],
                                       capture_output=True, text=True, check=False)
            except OSError:
                raise Refusal("rustup is not on PATH; the gates of cargo name their toolchain "
                              "through it") from None
            # `rustc 1.88.0` answers for the toolchain `1.88` as for `1.88.0`
            words = shown.stdout.split()
            if shown.returncode != 0 or words[:1] != ["rustc"] or len(words) < 2 or \
                    not (words[1] == name or words[1].startswith(name + ".")):
                raise Refusal(f"the toolchain {name} is not installed (rustup toolchain install "
                              f"{name}); this tool installs none and changes no default")
        return sorted(wanted)

    def report(self, name: str, verdict: str, detail: str) -> str:
        """The gate's one line: `ok`, `FAILED` with its log, or `not run:` with the reason."""
        if verdict == "ok":
            self.say(f"{name} ok")
        elif verdict == "FAILED":
            self.say(f"{name} FAILED {detail}", always=True)
        else:
            self.say(f"{name} not run: {detail}", always=True)
        return verdict

    def run_gate(self, gate: Dict[str, Any]) -> str:
        """Run one gate and print its line."""
        verdict, detail = self.attempt(gate)
        return self.report(gate["name"], verdict, detail)

    def attempt(self, gate: Dict[str, Any]) -> Tuple[str, str]:
        """Run one gate: (`ok` | `FAILED` | `not run`, the log or the reason)."""
        name = gate["name"]
        log = self.logs / f"{name}.log"
        try:
            step = self.step_of(gate)
            # the expressions of a block are the runner's to expand before the shell reads it
            lines = [substitute(line, self.known()) for line in gate_lines(gate, step)]
            env = self.environment(gate, step)
            toolchain = ""
            toolchains: List[str] = []
            if gate.get("cargo"):
                toolchain = job_toolchain(self.workflow, gate["job"], gate["step"],
                                          self.table["stable"])
                toolchains = self.toolchain_ready(toolchain, lines, env)
                env["RUSTUP_TOOLCHAIN"] = toolchain
            self.needs(gate, env, toolchains or [toolchain or self.table["stable"]])
        except Refusal as refusal:
            return "not run", str(refusal)
        script = self.runner_temp / "scripts" / f"{name}.sh"
        script.parent.mkdir(exist_ok=True)
        body = PRELUDE + "\n".join(gate.get("prepare", []) + lines) + "\n"
        script.write_text(body)
        flags = ["-e", "-o", "pipefail"] if step.get("shell") == "bash" or \
            gate.get("source") == "table" else ["-e"]
        with open(log, "w") as handle:
            handle.write(f"$ {' '.join(shlex.quote(f) for f in flags)} {script}\n")
            handle.write(f"toolchain: {env.get('RUSTUP_TOOLCHAIN', 'none')}\n")
            handle.flush()
            done = subprocess.run(["/bin/bash", "--noprofile", "--norc"] + flags + [str(script)],
                                  cwd=self.root, env=env, stdout=handle,
                                  stderr=subprocess.STDOUT, check=False)
        return ("ok", str(log)) if done.returncode == 0 else ("FAILED", str(log))

    def plan(self, whole: bool) -> Tuple[str, str]:
        """CI's plan on the working tree against the line (`whole`: everything); its outputs
        are what the steps' conditions read."""
        line = self.table["line"]
        merged = subprocess.run(["git", "merge-base", "HEAD", f"origin/{line}"], cwd=self.root,
                                capture_output=True, text=True, check=False)
        if merged.returncode != 0:
            raise Refusal(f"no commit is shared with origin/{line}: git fetch origin {line}")
        self.base = merged.stdout.strip()
        ci = (self.root / ".github" / "workflows" / "ci.yml").read_text()
        runs = sorted(set(re.findall(r"--test ([a-z0-9_]*)", ci)))
        output = self.runner_temp / "github-output"
        output.write_text("")
        os.environ["GATES_PLAN_RANGE"] = "--whole everything" if whole else f"--range {self.base}"
        os.environ["GATES_PLAN_RUNS"] = ",".join(runs)
        plan_gate = next(g for g in self.table["gate"] if g["name"] == "plan")
        verdict = self.attempt(plan_gate)
        for line_text in output.read_text().splitlines():
            key, _, value = line_text.partition("=")
            self.outputs[key] = value
        self.outputs["file"] = str(self.runner_temp / "affected.json")
        return verdict


def venv_python() -> str:
    """The newest Python 3 on PATH (the pinned tools' wheels are built for 3.12 to 3.14; a
    stock Mac's 3.9 serves the tool, not them), else the one running this tool."""
    for minor in range(20, 9, -1):
        found = shutil.which(f"python3.{minor}")
        if found:
            return found
    return sys.executable


def is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def judge_class(root: Path, base: str) -> int:
    """The node oracle's judge's class rule on the diff against the line: at most one of the
    judge (J), the pin (P) and the crate (C), and the column (W) never beside the judge, each
    path classed by the judge's own `class_of`."""
    import importlib.util
    path = root / ".github" / "scripts" / "sibling_judge.py"
    spec = importlib.util.spec_from_file_location("sibling_judge", path)
    if spec is None or spec.loader is None:
        raise Refusal(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    spec.loader.exec_module(module)
    changed = subprocess.run(["git", "diff", "--name-only", "--no-renames", "-z", base], cwd=root,
                             capture_output=True, text=True, check=True).stdout.split("\0")
    changed += subprocess.run(["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=root,
                              capture_output=True, text=True, check=True).stdout.split("\0")
    changed = [item for item in changed if item]
    classes: Dict[str, List[str]] = {}
    for item in sorted(set(changed)):
        classes.setdefault(module.class_of(item), []).append(item)
    core = [kind for kind in ("J", "P", "C") if kind in classes]
    names = {"J": "the judge", "P": "the pin", "C": "the crate", "W": "the column"}
    for kind in sorted(classes):
        print(f"{names.get(kind, 'words no verdict reads')} ({kind}): {len(classes[kind])} path(s)")
    if len(core) > 1:
        print(f"one change holds {' and '.join(names[k] for k in core)}; the judge refuses it: "
              "split it")
        for kind in core:
            for item in classes[kind][:20]:
                print(f"  {kind}: {item}")
        return 1
    if "W" in classes and "J" in classes:
        print("one change holds the judge and the column; the judge refuses it")
        return 1
    return 0


def load(root: Path, table_path: Path) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    table = parse_table(table_path.read_text())
    workflow = parse_workflow((root / ".github" / "workflows" / "ci.yml").read_text())
    return table, workflow


def home_dir(root: Path) -> Path:
    home = os.environ.get("BSV_RS_GATES_HOME")
    if not home:
        cache = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
        home = str(Path(cache) / "bsv-rs-gates")
    path = Path(home)
    if not path.is_absolute() or is_within(path, root):
        raise Refusal(f"BSV_RS_GATES_HOME must be an absolute path outside the checkout: {home}")
    return path


# The variable that names the conformance corpus, and the file that names the commit of it CI
# checks out with git's id of that commit's `conformance` tree.
CORPUS_ENV = "BSV_CONFORMANCE_DIR"
CORPUS_PIN = Path("tests") / "conformance_corpus.pin"


def corpus_pin(root: Path) -> Dict[str, str]:
    """The `commit` and the `tree` of the pin file, each 40 hex digits, or a `Refusal`."""
    try:
        text = (root / CORPUS_PIN).read_text()
    except OSError as error:
        raise Refusal(f"{CORPUS_PIN.as_posix()} cannot be read: {error}") from None
    pin = {}
    for key in ("commit", "tree"):
        found = re.findall(rf"^{key} ([0-9a-f]{{40}})$", text, re.MULTILINE)
        if len(found) != 1:
            raise Refusal(f"{CORPUS_PIN.as_posix()} holds no one `{key}` line of 40 hex digits")
        pin[key] = found[0]
    return pin


def checkout(folder: Path) -> Optional[Dict[str, Optional[str]]]:
    """A git checkout's view of the folder whose `META.json` it tracks: its `commit`, the
    `tree` that commit holds at the folder, and a file of the folder `changed` or added in place,
    the one git lists at its top (or None); None when the folder is no part of a git checkout."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    out = []
    try:
        for args in (["ls-files", "--error-unmatch", "META.json"], ["rev-parse", "HEAD"],
                     ["rev-parse", "HEAD:./"],
                     ["status", "--porcelain", "--untracked-files=all", "--", "."]):
            done = subprocess.run(["git", "-C", str(folder)] + args, capture_output=True,
                                  text=True, check=False, env=env)
            if done.returncode != 0:
                return None
            out.append(done.stdout.strip())
    except OSError:
        return None
    changed = out[3].splitlines()
    return {"commit": out[1], "tree": out[2], "changed": changed[0].strip() if changed else None}


def git_tree_id(folder: Path) -> Optional[str]:
    """Git's id of the tree the folder's files make, read from the files alone: a file by its
    bytes and its user execute bit, a link by its target, a folder by its own tree; a
    folder that holds no file is left out, as git holds none, and is None."""
    def object_id(kind: bytes, body: bytes) -> bytes:
        return hashlib.sha1(kind + b" %d\0" % len(body) + body, usedforsecurity=False).digest()

    entries = []
    for item in os.scandir(folder):
        name = os.fsencode(item.name)
        if item.is_symlink():
            entries.append((name, b"120000", name, object_id(b"blob", os.fsencode(os.readlink(item.path)))))
        elif item.is_dir():
            sub = git_tree_id(Path(item.path))
            if sub is not None:
                entries.append((name + b"/", b"40000", name, bytes.fromhex(sub)))
        else:
            mode = b"100755" if item.stat().st_mode & 0o100 else b"100644"
            entries.append((name, mode, name, object_id(b"blob", Path(item.path).read_bytes())))
    if not entries:
        return None
    body = b"".join(mode + b" " + name + b"\0" + oid for _key, mode, name, oid in sorted(entries))
    return object_id(b"tree", body).hex()


def corpus_refusal(root: Path, named: str) -> Optional[str]:
    """Why the conformance corpus a gate's tests would read is not the one CI pins, in one
    line, or None: no corpus stands there (the tests skip), or it is the pinned one. `named`
    is the gate's `BSV_CONFORMANCE_DIR`, a relative one read from the repository's folder as
    cargo's tests read it; unset, the tests read `../ts-stack/conformance`. The folder is judged
    by its tree: a checkout's by the tree its commit holds there and then by any file changed
    or added in place, a copy's by the tree its files make."""
    folder = (root / named) if named else root.parent / "ts-stack" / "conformance"
    folder = folder.resolve()
    if not (folder / "META.json").is_file():
        return None
    pin = corpus_pin(root)
    seen = checkout(folder)
    if seen is not None:
        if seen["tree"] != pin["tree"]:
            return (f"the conformance corpus at {folder} is ts-stack {seen['commit']}, whose "
                    f"conformance tree is {seen['tree']}; CI pins ts-stack {pin['commit']}, whose "
                    f"conformance tree is {pin['tree']}: check that commit out, or point "
                    f"{CORPUS_ENV} at a copy of it")
        if seen["changed"]:
            return (f"the conformance corpus at {folder} is ts-stack {seen['commit']} with a file "
                    f"changed or added in place ({seen['changed']}); CI pins ts-stack "
                    f"{pin['commit']}, whose conformance tree is {pin['tree']}: restore the "
                    f"folder, or point {CORPUS_ENV} at a copy of that commit")
        return None
    try:
        tree = git_tree_id(folder) or "none (no file)"
    except OSError as error:
        tree = f"unreadable ({error})"
    if tree == pin["tree"]:
        return None
    return (f"the conformance corpus at {folder} is no git checkout and its tree is {tree}; CI "
            f"pins ts-stack {pin['commit']}, whose conformance tree is {pin['tree']}: point "
            f"{CORPUS_ENV} at a copy of that commit")


def builds_nothing(gate: Dict[str, Any]) -> bool:
    """A gate that needs no cargo, or one of cargo that builds nothing (`fast`, rustfmt's)."""
    return not gate.get("cargo") or bool(gate.get("fast"))


def run_order(gates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The gates in the order a run takes them: those that build nothing before the rest, each
    group in the table's order, so a run cut short has reported the quick verdicts."""
    return [g for g in gates if builds_nothing(g)] + [g for g in gates if not builds_nothing(g)]


def main(argv: Optional[List[str]] = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(prog="tools/gates/run", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--list", action="store_true", help="the gates, one a line, then the required checks not run here")
    choice.add_argument("--fast", action="store_true",
                        help="every gate that builds nothing: no cargo, or `fast` in the table")
    choice.add_argument("--all", action="store_true", help="every gate, on a plan of everything")
    choice.add_argument("--only", metavar="NAME", help="the one gate of that name")
    parser.add_argument("--quiet", action="store_true", help="print only what did not pass")
    parser.add_argument("--body", type=Path, help="the file holding the pull request's body")
    parser.add_argument("--root", type=Path, default=HERE.parent.parent, help=argparse.SUPPRESS)
    parser.add_argument("--table", type=Path, default=HERE / "gates.toml", help=argparse.SUPPRESS)
    if argv and argv[0] == "judge-class":
        sub = argparse.ArgumentParser(prog="gates.py judge-class")
        sub.add_argument("--base", required=True)
        sub.add_argument("--root", type=Path, default=Path("."))
        sub_args = sub.parse_args(argv[1:])
        return judge_class(sub_args.root, sub_args.base)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        table, workflow = load(root, args.table)
    except (OSError, ValueError) as error:
        print(f"gates: {error}", file=sys.stderr)
        return 2
    gates = table.get("gate", [])
    if args.list:
        for gate in gates:
            where = f"{gate.get('workflow', 'ci.yml')} {gate['job']} / {gate['step']}"
            print(f"{gate['name']}\t{where}\t{'cargo' if gate.get('cargo') else 'no cargo'}",
                  file=out)
        for check in table.get("left-to-ci", []):
            print(f"{check['check']}\trequired check not run here\t{check['reason']}", file=out)
        return 0
    if args.only and args.only not in {g["name"] for g in gates}:
        print(f"gates: no gate named {args.only} (tools/gates/run --list)", file=sys.stderr)
        return 2
    try:
        runner = Runner(root, table, workflow, home_dir(root), args.quiet, out)
        if args.body is not None:
            try:
                runner.body = args.body.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as error:
                raise Refusal(f"the body {args.body} cannot be read: {error}")
        planned = runner.plan(whole=args.all)
    except Refusal as refusal:
        print(f"gates: {refusal}", file=sys.stderr)
        return 2
    verdicts = []
    if args.only in (None, "plan") or planned[0] != "ok":
        verdicts.append(runner.report("plan", *planned))
    if planned[0] != "ok":
        return 1 if planned[0] == "FAILED" else 3
    for gate in run_order(gates):
        if gate["name"] == "plan":
            continue
        if args.only:
            chosen = gate["name"] == args.only
        elif args.fast:
            chosen = builds_nothing(gate)
        else:
            chosen = runner.holds(gate)
        if chosen:
            verdicts.append(runner.run_gate(gate))
    if "FAILED" in verdicts:
        return 1
    return 3 if "not run" in verdicts else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

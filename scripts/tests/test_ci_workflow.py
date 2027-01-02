"""Properties of `.github/workflows/ci.yml` that no run of it reports."""

import fnmatch
import importlib.util
import re
import shlex
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text()

_SPEC = importlib.util.spec_from_file_location(
    "ci_input_hash", ROOT / "scripts/ci-input-hash.py"
)
ci_input_hash = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ci_input_hash)


def hashed_paths(step):
    """The pathspecs `ci-cached.sh <step>` hashes: its `--extra` ones, and the
    directory of every crate its package reaches."""
    args = shlex.split(re.search(rf"ci-cached\.sh {step} (.*?) -- ", WORKFLOW)[1])
    workspace = "--workspace" in args
    args = [arg for arg in args if arg != "--workspace"]
    options = list(zip(args[::2], args[1::2], strict=True))
    named = dict(options)
    crates = []
    if workspace or "--package" in named:
        crates, _ = ci_input_hash.crate_closure(
            ROOT / named.get("--manifest-path", "Cargo.toml"),
            None if workspace else named["--package"],
        )
    for name, value in options:
        if name == "--also-package":
            crates += ci_input_hash.crate_closure(ROOT / "Cargo.toml", value)[0]
    extra = [value for name, value in options if name == "--extra"]
    return extra + [str(crate.relative_to(ROOT)) for crate in crates]


# What the step's tests read, by the file that reads it.
@pytest.mark.parametrize(
    ("step", "read"),
    [
        pytest.param("python", "sim/tests/test_sandbox_presets.py", id="control"),
        ("python", "www/sim/sandbox/presets"),
        ("python", "www/sim/data"),
        ("python", "libs/wayfinder-sandbox/tests/parity"),
        ("python", ".github/gitleaks-report.tmpl"),
        ("python", ".github/workflows/secret-scan.yml"),
        ("python", ".github/workflows/site.yml"),
        ("python", ".github/actions/nix/action.yml"),
        ("python", "justfile"),
        ("python", "containers/Dockerfile"),
        # `wayfinderctl`, which the `needs_ctl` tests in sim/tests/test_live.py run.
        ("python", "bins/wayfinder-ctl/src/main.rs"),
        ("python", "libs/wayfinder-client/src/lib.rs"),
        ("web", "assets/logo"),
        # The three workspace jobs (wf-pbnl): every member, and what they read
        # from outside one.
        ("clippy", "bins/wayfinder-tap/src/main.rs"),
        ("clippy", "libs/wayfinder-sandbox/src/lib.rs"),
        ("clippy", "assets/logo"),
        ("rust", "bins/wayfinder-tap/src/main.rs"),
        ("rust", "assets/logo"),
        ("rust", ".config/nextest.toml"),
        # `libs/wayfinder-sandbox/tests/presets.rs`.
        ("rust", "www/sim/sandbox/presets"),
        ("rust", "scripts/ci-test-rust.sh"),
        ("static", "bins/wayfinder-tap/src/main.rs"),
        ("static", "flake.lock"),
        ("static", "nix/default.nix"),
        ("static", "scripts/ci-build-static.sh"),
    ],
)
def test_a_skippable_step_hashes_what_its_tests_read(step, read):
    assert (ROOT / read).exists(), "moved: update this list"
    assert any(
        read == spec or read.startswith(f"{spec}/") or fnmatch.fnmatch(read, spec)
        for spec in hashed_paths(step)
    )


def reads_out_of_crate():
    """Every file the root workspace's crates compile in or open from outside
    their own directory: each `include_str!`/`include_bytes!` literal (relative
    to its source file) and each `"../../…"` literal (relative to the crate,
    as `CARGO_MANIFEST_DIR` joins it). A literal naming no file is test data."""
    crates, _ = ci_input_hash.crate_closure(ROOT / "Cargo.toml", None)
    include = re.compile(r'include_(?:str|bytes)!\(\s*"([^"]+)"')
    relative = re.compile(r'"(\.\./\.\.[^"]*)"')
    reads = set()
    for crate in crates:
        for source in crate.rglob("*.rs"):
            if "target" in source.relative_to(crate).parts:
                continue
            text = source.read_text()
            found = [source.parent / p for p in include.findall(text)]
            found += [crate / p for p in relative.findall(text)]
            for path in found:
                path = path.resolve()
                # The repo root itself: `wayfinder-hil`'s `#[ignore]`d runs.
                if path == ROOT or not path.exists() or path.is_relative_to(crate):
                    continue
                reads.add(str(path.relative_to(ROOT)))
    return sorted(reads)


@pytest.mark.parametrize("step", ["clippy", "rust"])
def test_a_workspace_step_hashes_every_file_its_crates_read_from_outside(step):
    """A hand list of these is how wf-rddt happened: a board's `memory.x` read
    by a root-workspace test, skipped as unchanged."""
    reads = reads_out_of_crate()
    assert "bins/wayfinder-nrf52840/memory.x" in reads, "moved: update this test"
    hashed = hashed_paths(step)
    missed = [
        read
        for read in reads
        if not any(read == spec or read.startswith(f"{spec}/") for spec in hashed)
    ]
    assert not missed


def test_the_static_step_hashes_every_root_nix_builds_crates_from():
    """`crateRoots` in nix/default.nix is what the static binaries are built
    from; one it gains that the step does not hash would skip a real change."""
    roots = re.search(
        r"crateRoots = \[(.*?)\];", (ROOT / "nix/default.nix").read_text(), re.DOTALL
    )
    roots = re.findall(r'"([^"]+)"', roots[1])
    assert "libs" in roots, "moved: update this test"
    hashed = hashed_paths("static")
    for root in roots:
        assert root in hashed, root


def test_test_rust_runs_on_main_whatever_its_marker_says():
    """`main` makes the coverage report on every run (wf-pbnl)."""
    body = WORKFLOW.split("\n  test-rust:\n", 1)[1].split("\n  test-alloc-gate:\n")[0]
    assert "CI_CACHED_ALWAYS: ${{ github.ref == 'refs/heads/main' }}" in body
    assert "ci-cached.sh rust " in body


def pass_cache_prefixes():
    """Each job's pass-marker `restore-keys`, with its `${{ github.job }}`
    filled in."""
    jobs = re.split(r"\n  ([\w-]+):\n", WORKFLOW.split("\njobs:\n", 1)[1])[1:]
    return [
        prefix.replace("${{ github.job }}", name)
        for name, body in zip(jobs[::2], jobs[1::2], strict=True)
        for prefix in re.findall(r"restore-keys: (ci-passed-.*)$", body, re.MULTILINE)
    ]


def test_no_job_restores_another_jobs_pass_markers():
    """`restore-keys` is a prefix: `ci-passed-build-` would match
    `build-embedded`'s cache too, and `build` would seldom get its own back."""
    prefixes = pass_cache_prefixes()
    assert "ci-passed-test-rust-" in prefixes, "the parser found the keys"
    for prefix in prefixes:
        for other in prefixes:
            assert other == prefix or not other.startswith(prefix), (prefix, other)


def test_the_python_step_builds_wayfinderctl_before_pytest():
    """Else `needs_ctl` in sim/tests/test_live.py skips its tests (wf-ctl7)."""
    command = re.search(r"ci-cached\.sh python .*? -- (.*)", WORKFLOW)[1]
    assert "cargo build -p wayfinder-ctl" in command
    assert command.index("cargo build -p wayfinder-ctl") < command.index("pytest")


def test_the_python_step_runs_pytest_on_every_core_a_module_per_worker():
    """One process left three of the runner's four cores idle for the whole
    longest job (wf-fbo2). `loadfile` keeps a module on one worker, so its
    module-scoped fixtures are built once, as they are in a serial run."""
    command = re.search(r"ci-cached\.sh python .*? -- (.*)", WORKFLOW)[1]
    pytest_args = shlex.split(command.split("uv run pytest", 1)[1].rstrip("'"))
    assert pytest_args[pytest_args.index("-n") + 1] == "auto"
    assert pytest_args[pytest_args.index("--dist") + 1] == "loadfile"


def test_deploys_of_two_commits_do_not_share_a_concurrency_group():
    """GitHub keeps one pending job per group and cancels the others, and
    deploys do not queue in merge order, so a shared group can drop the newer."""
    deploy = WORKFLOW.split("\n  deploy:\n", 1)[1]
    group = re.search(r"concurrency:\n\s+group: (.*)", deploy)[1]
    older, newer = (
        group.replace("${{ github.ref }}", "refs/heads/main").replace(
            "${{ github.sha }}", sha
        )
        for sha in ("aaaa", "bbbb")
    )
    assert "${{" not in older, "this test does not know that expression"
    assert older != newer


KEYED_BOARDS = [
    main.parent.parent.name.removeprefix("wayfinder-")
    for main in sorted(ROOT.glob("bins/wayfinder-*/src/main.rs"))
    if 'option_env!("WAYFINDER_FIRMWARE_KEY")' in main.read_text()
]


def test_a_board_that_takes_updates_is_measured_with_its_update_path():
    """Without a key the update path is compiled out, so the budgets would
    pass an image smaller than the one that takes updates."""
    assert {"esp32", "nrf52840"} <= set(KEYED_BOARDS), "moved: update this test"
    justfile = (ROOT / "justfile").read_text()
    for board in KEYED_BOARDS:
        recipe = re.search(
            rf"^stack-budget-{board}:.*(?:\n[ \t]+.*)*", justfile, re.MULTILINE
        )[0]
        assert "WAYFINDER_FIRMWARE_KEY=" in recipe, f"just stack-budget-{board}"
        # CI checks the Xtensa boards through `nix/firmware.nix` instead.
        step = re.search(rf"ci-cached\.sh {board} .* -- .*stack-budget\.py.*", WORKFLOW)
        if step:
            key = re.search(r"WAYFINDER_FIRMWARE_KEY=(\S+) cargo build", step[0])
            assert key, f"ci.yml's {board} step"
            assert re.fullmatch("[0-9a-f]{64}", key[1]), "the board ignores this key"


def job_needs(job):
    """The jobs `job` waits for, however its `needs` is written."""
    body = re.split(
        r"\n  [\w-]+:\n", WORKFLOW.split(f"\n  {job}:\n", 1)[1], maxsplit=1
    )[0]
    needs = re.search(r"^    needs:(.*(?:\n      - .*)*)", body, re.MULTILINE)
    return set(re.findall(r"[\w-]*\w", needs[1])) if needs else set()


def test_the_required_check_sees_every_job_its_jobs_wait_for():
    """GitHub skips a job when one it needs fails, and `ci-ok` lets a skipped
    job pass. So a failure it does not list reads as green with nothing run."""
    required = job_needs("ci-ok")
    assert {"test-rust", "test-python"} <= required, "the parser found the list"
    unseen = {
        need for job in required for need in job_needs(job) if need not in required
    }
    assert not unseen


def test_ci_runs_every_benchmark_once():
    """Some fixtures are checked only by the benchmark that uses them, so
    without this a fixture that stops converging times the drop path."""
    assert re.search(
        r"cargo bench -p wayfinder-bench --profile dev -- --test$",
        WORKFLOW,
        re.MULTILINE,
    )


def gitleaks_args(workflow):
    """The image and arguments of the workflow's one gitleaks command, less the
    commits it scans."""
    [command] = re.findall(r"docker run .*gitleaks:.*", workflow)
    args = shlex.split(command)
    image = next(i for i, arg in enumerate(args) if "gitleaks:" in arg)
    return [arg for arg in args[image:] if not arg.startswith("--log-opts=")]


def test_a_failed_secret_scan_names_the_commit_and_not_the_secret():
    """gitleaks alone prints only how many leaks it found. `--verbose` prints
    the text around each one, which can hold part of another secret, and the
    log is public. So a template picks the fields."""
    args = gitleaks_args(WORKFLOW)
    template = ".github/gitleaks-report.tmpl"
    assert {
        "--redact",
        "--report-format=template",
        f"--report-template={template}",
        "--report-path=-",
    } <= set(args)
    assert "--verbose" not in args
    fields = set(re.findall(r"\.[A-Z]\w*", (ROOT / template).read_text()))
    assert fields == {".RuleID", ".File", ".StartLine", ".Commit"}
    daily = (ROOT / ".github/workflows/secret-scan.yml").read_text()
    assert gitleaks_args(daily) == args


def test_every_action_is_pinned_to_a_commit():
    """Whoever controls an action's repository can move its tags, and the
    next run would hand the new code this repository's secrets."""
    used = [
        (path.relative_to(ROOT), use)
        for path in sorted((ROOT / ".github").rglob("*.yml"))
        for use in re.findall(r"^[\s-]*uses:\s*(.*)", path.read_text(), re.MULTILINE)
        if not use.startswith("./")
    ]
    assert len({path for path, _ in used}) >= 4, "the search finds the actions"
    loose = [
        (str(path), use)
        for path, use in used
        if not re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v[\d.]+", use)
    ]
    assert not loose


def test_nothing_runs_npms_newest_release():
    """`npx <tool>@4` runs whatever was published last, with that day's
    dependencies, and the site's deploy holds a Cloudflare token."""
    files = [
        ROOT / "justfile",
        *(ROOT / ".github").rglob("*.yml"),
        *(ROOT / "scripts").glob("*.sh"),
    ]
    assert not [
        str(path.relative_to(ROOT))
        for path in files
        if re.search(r"\bnpx\b|\bnpm (i|install|exec)\b", path.read_text())
    ]


def changes_code(*changed):
    """What the `changes` job's `code=$(…)` line leaves in `$code` for these
    changed paths: empty means nothing but skippable files changed."""
    line = re.search(r"^\s*(code=\$\(.*)$", WORKFLOW, re.MULTILINE)[1]
    script = f'set -eo pipefail\nchanged="$1"\n{line}\nprintf %s "$code"'
    return subprocess.run(
        ["bash", "-c", script, "bash", "\n".join(changed)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


@pytest.mark.parametrize(
    "changed",
    [
        [".beans/wf-1234--x.md"],
        [".beans.yml"],
        ["docs/design/76-x.md"],
        ["README.md", "libs/batman/CLAUDE.md", ".beans/wf-1234--x.md"],
    ],
)
def test_a_change_to_only_prose_builds_nothing(changed):
    assert changes_code(*changed) == ""


@pytest.mark.parametrize(
    "changed",
    [
        pytest.param(["libs/batman/src/lib.rs"], id="control"),
        ["docs/design/76-x.md", "libs/batman/src/lib.rs"],
        # Rendered into the site and read by scripts/tests/test_render_site.py.
        ["www/content.md"],
        ["docs/design/diagram.svg"],
        ["notes.md.in"],
    ],
)
def test_a_change_to_anything_else_builds_everything(changed):
    assert changes_code(*changed) != ""


def test_renaming_code_to_markdown_builds_everything(tmp_path):
    """Git's rename detection prints only a rename's new name, so without
    `--no-renames` a source file renamed to `*.md` would hide the deletion."""
    git = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q"], check=True)
    (tmp_path / "lib.rs").write_text("fn main() {}\n" * 20)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "a"], check=True)
    subprocess.run([*git, "mv", "lib.rs", "lib.md"], check=True)
    subprocess.run([*git, "commit", "-qm", "b"], check=True)
    line = re.search(r"^\s*(changed=\$\(git diff .*)$", WORKFLOW, re.MULTILINE)[1]
    changed = subprocess.run(
        ["bash", "-c", f'base=HEAD^1\n{line}\nprintf %s "$changed"'],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert changes_code(*changed.splitlines()) != ""


def test_a_skippable_step_asks_before_entering_the_dev_shell():
    """`nix develop` costs a skipped run minutes of setup (fetching the shell,
    and its hook compiling `wayfinder-py`), so `ci-cached.sh` must run first,
    with the shell inside the command it guards (wf-km4h)."""
    steps = re.findall(r"^.*ci-cached\.sh \S+ .*$", WORKFLOW, re.MULTILINE)
    assert steps, "moved: update this test"
    for step in steps:
        before = step.split("ci-cached.sh", 1)[0]
        assert "nix develop" not in before, step.strip()


def sandbox_wasm_commands():
    """Every workflow line that runs `just sandbox-wasm`, with its file."""
    for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        for line in path.read_text().splitlines():
            if "just sandbox-wasm" in line and not line.lstrip().startswith("#"):
                yield path.name, line.split(" -- ", 1)[-1].split("run: ", 1)[-1]


def test_the_sandbox_is_never_built_in_the_shell_that_builds_wayfinder_py():
    """The default shell's hook runs `uv sync`, which compiles `wayfinder-py`
    (about two minutes of a three-minute job), and `just sandbox-wasm` reads
    nothing it installs (wf-d0og)."""
    commands = list(sandbox_wasm_commands())
    assert {name for name, _ in commands} == {"ci.yml", "site.yml"}, commands
    flake = (ROOT / "flake.nix").read_text()
    for name, command in commands:
        shell = re.fullmatch(
            r"nix develop \.#(\S+) --command just sandbox-wasm", command.strip()
        )
        assert shell, (name, command)
        block = re.search(
            rf"devShells\.{re.escape(shell[1])} = .*?\n          }};", flake, re.DOTALL
        )
        assert block, f"no devShells.{shell[1]} in flake.nix"
        assert "shellHook" not in block[0] and "pytestEnv" not in block[0]


def test_every_lockfile_is_checked_on_every_build():
    """Not behind `ci-cached.sh`: its `--workspace` hash does not reach the
    fuzz workspaces, so a pass marker would skip the very change that stales
    one (wf-zpmf), and the root workspace's commands run without `--locked`."""
    assert re.search(r"^\s+- run: scripts/check-locks\.sh$", WORKFLOW, re.MULTILINE)

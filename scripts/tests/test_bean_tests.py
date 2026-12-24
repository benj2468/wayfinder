"""`bean-tests.py`: a test may be marked failing only while its bean is open.

Each test builds a small repository with beans and marked tests in it, and
runs the script there. The `known_bug` pytest marker itself (the root
`conftest.py`) is covered at the end, by running pytest on a scratch test.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT = ROOT / "scripts" / "bean-tests.py"


@pytest.fixture
def repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for bean, status in [
        ("wf-open", "todo"),
        ("wf-busy", "in-progress"),
        ("wf-idea", "draft"),
        ("wf-wont", "scrapped"),
        ("archive/wf-done", "completed"),
    ]:
        # The body quotes a status line, which must not count.
        write(
            tmp_path,
            f".beans/{bean}--fix-it.md",
            f"---\n# {Path(bean).name}\ntitle: x\nstatus: {status}\n---\n\nstatus: other\n",
        )
    return tmp_path


def write(repo, path, text):
    file = repo / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text)


def run(repo, *args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args, "--root", str(repo)],
        capture_output=True,
        text=True,
        check=False,
    )


def rust(bean, extra=""):
    return f'#[known_bug("{bean}"{extra})]\n#[test]\nfn lost_frame() {{}}\n'


def python(bean, extra=""):
    return (
        f'@pytest.mark.known_bug("{bean}"{extra})\ndef test_lost_frame():\n    pass\n'
    )


SOURCES = [("libs/a/src/lib.rs", rust), ("sim/tests/test_a.py", python)]


@pytest.mark.parametrize(("path", "source"), SOURCES)
@pytest.mark.parametrize("bean", ["wf-open", "wf-busy", "wf-idea"])
def test_an_open_bean_may_have_failing_tests(repo, path, source, bean):
    write(repo, path, source(bean))
    result = run(repo, "check")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(("path", "source"), SOURCES)
@pytest.mark.parametrize(
    ("bean", "why"),
    [("wf-done", "completed"), ("wf-wont", "scrapped"), ("wf-gone", "no such bean")],
)
def test_a_closed_or_missing_bean_may_not(repo, path, source, bean, why):
    write(repo, path, "\n\n" + source(bean))
    result = run(repo, "check")
    assert result.returncode == 1
    assert f"{path}:3" in result.stderr
    assert "lost_frame" in result.stderr
    assert bean in result.stderr
    assert why in result.stderr


def test_every_problem_is_reported_at_once(repo):
    for path, source in SOURCES:
        write(repo, path, source("wf-done"))
    result = run(repo, "check")
    assert all(path in result.stderr for path, _ in SOURCES)


@pytest.mark.parametrize(
    "text",
    [
        '/// #[known_bug("wf-done")]\nfn f() {}\n',
        '/* a /* nested */ #[known_bug("wf-done")] */\n',
        'const A: &str = "#[known_bug(\\"wf-done\\")]";\n',
        'const A: &str = r#"#[known_bug("wf-done")]"#;\n',
    ],
)
def test_rust_comments_and_strings_are_not_markers(repo, text):
    write(repo, "src/lib.rs", text)
    result = run(repo, "check")
    assert result.returncode == 0, result.stderr


def test_a_quote_character_does_not_hide_the_rust_after_it(repo):
    text = "const Q: char = '\"';\nfn f<'a>(x: &'a u8) {}\n" + rust("wf-done")
    write(repo, "src/lib.rs", text)
    assert "src/lib.rs:3" in run(repo, "check").stderr


def test_a_rust_marker_split_over_lines_or_qualified_is_found(repo):
    text = '#[wayfinder_known_bug::known_bug(\n    "wf-done",\n    expected = "x",\n)]\n#[test]\nfn t() {}\n'
    write(repo, "src/lib.rs", text)
    assert run(repo, "check").returncode == 1


def test_a_rust_marker_inside_cfg_attr_is_found(repo):
    write(repo, "src/lib.rs", '#[cfg_attr(unix, known_bug("wf-done"))]\nfn t() {}\n')
    assert run(repo, "check").returncode == 1


def test_module_and_parameter_marks_are_found(repo):
    write(
        repo,
        "test_m.py",
        'import pytest\npytestmark = pytest.mark.known_bug("wf-done")\n',
    )
    write(
        repo,
        "test_p.py",
        "import pytest\n"
        '@pytest.mark.parametrize("x", [pytest.param(1, marks=pytest.mark.known_bug("wf-done"))])\n'
        "def test_p(x): pass\n",
    )
    result = run(repo, "check")
    assert "test_m.py:2" in result.stderr
    assert "test_p.py:2" in result.stderr


@pytest.mark.parametrize(
    "marker",
    [
        "@pytest.mark.known_bug",
        "@pytest.mark.known_bug()",
        "@pytest.mark.known_bug(BEAN)",
    ],
)
def test_a_python_marker_must_name_a_bean(repo, marker):
    write(repo, "test_a.py", f"{marker}\ndef test_a(): pass\n")
    result = run(repo, "check")
    assert result.returncode == 1
    assert "test_a.py:1" in result.stderr


@pytest.mark.parametrize(
    "marker",
    [
        "@pytest.mark.xfail",
        "@pytest.mark.xfail(strict=True)",
        "@unittest.expectedFailure",
    ],
)
def test_an_expected_failure_without_a_bean_is_refused(repo, marker):
    write(repo, "test_a.py", f"{marker}\ndef test_a(): pass\n")
    result = run(repo, "check")
    assert result.returncode == 1
    assert "known_bug" in result.stderr


def test_ignored_files_are_not_read(repo):
    write(repo, ".gitignore", "target/\n")
    write(repo, "target/gen.rs", rust("wf-done"))
    assert run(repo, "check").returncode == 0


def test_list_shows_each_beans_tests(repo):
    for path, source in SOURCES:
        write(repo, path, source("wf-open"))
    result = run(repo, "list")
    assert result.returncode == 0
    assert "wf-open" in result.stdout
    assert "libs/a/src/lib.rs:1 lost_frame" in result.stdout
    assert "sim/tests/test_a.py:1 test_lost_frame" in result.stdout


def run_marked(tmp_path, body, marker='"wf-open"'):
    """Run pytest on one test marked with `known_bug(<marker>)`."""
    shutil.copy(ROOT / "conftest.py", tmp_path / "conftest.py")
    (tmp_path / "test_it.py").write_text(
        f"import pytest\n@pytest.mark.known_bug({marker})\ndef test_it():\n    {body}\n"
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-ra",
            "-p",
            "no:cacheprovider",
            "--rootdir",
            ".",
            ".",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode, result.stdout + result.stderr


def test_a_known_bug_that_still_fails_does_not_fail_the_run(tmp_path):
    code, out = run_marked(tmp_path, "assert False")
    assert code == 0, out
    assert "1 xfailed" in out
    assert "wf-open" in out


def test_a_known_bug_that_passes_fails_the_run(tmp_path):
    code, out = run_marked(tmp_path, "pass")
    assert code == 1, out
    assert "wf-open" in out


def test_a_failure_of_another_kind_fails_the_run(tmp_path):
    code, out = run_marked(
        tmp_path, "raise KeyError", '"wf-open", raises=AssertionError'
    )
    assert code == 1, out

"""The `known_bug` marker, for every Python suite in the repository.

A test that fails because of a bug tracked as a bean is marked with its ID:

    @pytest.mark.known_bug("wf-105", raises=AssertionError)
    def test_a_lost_ogm_keeps_the_route(): ...

It becomes a strict `xfail`: the test runs, and once the bug is fixed its
unexpected pass fails the run. `raises` is optional and is `xfail`'s own: a
failure of any other type then counts as a real one. `scripts/bean-tests.py`
fails CI while a completed or scrapped bean is still named by a marker. The
Rust half is `libs/wayfinder-known-bug`.
"""

import pytest


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "known_bug(bean, *, raises=None): fails because of the bug tracked as this open bean",
    )


def pytest_collection_modifyitems(items):
    for item in items:
        for mark in list(item.iter_markers("known_bug")):
            (bean,) = mark.args
            reason = f"known bug {bean}; if this passes, delete the marker and complete the bean"
            item.add_marker(
                pytest.mark.xfail(strict=True, reason=reason, **mark.kwargs)
            )

"""The JSON a scenario exports for the website's results page."""

import json

from wayfinder_sim.showcase import Chart, Headline, Series, Showcase, write_showcase


def _showcase() -> Showcase:
    return Showcase(
        slug="failover",
        title="Kill a node, watch it heal",
        question="How long does traffic stop when a relay dies?",
        headlines=[Headline(value="2.1 s", label="to reroute")],
        summary="A relay is powered off mid-stream.",
        charts=[
            Chart(
                title="Delivery",
                x_label="time (s)",
                y_label="delivered",
                series=[Series(name="a→d", x=[0.0, 1.0], y=[1.0, 0.0])],
            )
        ],
        params={"rate_hz": 20},
    )


def test_write_showcase_round_trips(tmp_path):
    path = write_showcase(_showcase(), tmp_path)
    assert path == tmp_path / "failover.json"
    data = json.loads(path.read_text())
    assert data["slug"] == "failover"
    assert data["headlines"] == [
        {"value": "2.1 s", "label": "to reroute", "detail": None}
    ]
    assert data["charts"][0]["series"][0]["kind"] == "line"
    assert data["params"] == {"rate_hz": 20}
    assert data["schema"] == 1


def test_series_lengths_must_match():
    import pytest

    with pytest.raises(ValueError):
        Series(name="bad", x=[1.0], y=[1.0, 2.0])


def test_floats_are_rounded_to_keep_the_page_small(tmp_path):
    showcase = _showcase()
    showcase.charts[0].series[0].y[0] = 0.123456789
    data = json.loads(write_showcase(showcase, tmp_path).read_text())
    assert data["charts"][0]["series"][0]["y"][0] == 0.1235


def test_downsample_keeps_every_edge_of_a_step_signal():
    from wayfinder_sim.showcase import downsample

    x = [float(i) for i in range(5000)]
    y = [1 if 1000 <= i < 1200 or i == 4321 else 0 for i in range(5000)]
    xs, ys = downsample(x, y, max_points=300)
    assert len(xs) <= 5000 and len(xs) < 1000
    for edge in (999.0, 1000.0, 1199.0, 1200.0, 4320.0, 4321.0, 4322.0):
        assert edge in xs
    assert xs == sorted(xs)
    assert dict(zip(xs, ys))[4321.0] == 1


def test_downsample_leaves_short_series_alone():
    from wayfinder_sim.showcase import downsample

    assert downsample([1.0, 2.0], [3, 4]) == ([1.0, 2.0], [3, 4])


def test_a_chart_can_carry_a_heatmap(tmp_path):
    from wayfinder_sim.showcase import Heatmap

    showcase = _showcase()
    showcase.charts.append(
        Chart(
            title="Jammer map",
            x_label="east (m)",
            y_label="north (m)",
            series=[],
            heatmap=Heatmap(
                xs=[0.0, 100.0],
                ys=[0.0, 50.0, 100.0],
                values=[[1.0, 0.5], [0.2, 0.0], [None, 1.0]],
                label="delivery",
            ),
        )
    )
    data = json.loads(write_showcase(showcase, tmp_path).read_text())
    heat = data["charts"][-1]["heatmap"]
    assert heat["values"][1] == [0.2, 0.0]
    assert heat["label"] == "delivery"


def test_heatmap_shape_must_match_its_axes():
    import pytest
    from wayfinder_sim.showcase import Heatmap

    with pytest.raises(ValueError):
        Heatmap(xs=[0.0, 1.0], ys=[0.0], values=[[1.0]], label="x")


def test_a_non_finite_number_is_refused_rather_than_written(tmp_path):
    """`Infinity` is not JSON: the page's data bundle would still load (it is a
    script), but the raw-results download would not parse."""
    import pytest

    showcase = _showcase()
    showcase.charts[0].series[0].y[0] = float("inf")
    with pytest.raises(ValueError):
        write_showcase(showcase, tmp_path)


def test_the_page_assumptions_are_checked_up_front():
    import pytest
    from wayfinder_sim.showcase import Heatmap

    with pytest.raises(ValueError):
        Chart(title="t", x_label="x", y_label="y", series=[], y_range=(1.0, 1.0))
    with pytest.raises(ValueError):
        Chart(title="t", x_label="x", y_label="y", series=[])  # nothing to draw
    with pytest.raises(ValueError):
        Heatmap(xs=[0.0, 2.0, 3.0], ys=[0.0], values=[[1.0, 1.0, 1.0]], label="uneven")
    with pytest.raises(ValueError):
        Heatmap(xs=[0.0, 1.0], ys=[0.0], values=[[None, None]], label="all empty")
    s = _showcase()
    with pytest.raises(ValueError):
        Showcase(**{**s.__dict__, "slug": "Not A Slug"})
    with pytest.raises(ValueError):
        Showcase(**{**s.__dict__, "category": "marketing"})


def test_a_summary_is_a_takeaway_not_an_essay():
    """The page leads with charts; the prose under the numbers is one or two
    sentences. A cap in the contract keeps it from growing back."""
    import pytest
    from wayfinder_sim.showcase import MAX_SUMMARY_WORDS

    s = _showcase()
    with pytest.raises(ValueError, match="summary"):
        Showcase(**{**s.__dict__, "summary": "word " * (MAX_SUMMARY_WORDS + 1)})
    Showcase(**{**s.__dict__, "summary": "word " * MAX_SUMMARY_WORDS})


def test_a_caption_is_one_short_line():
    import pytest
    from wayfinder_sim.showcase import MAX_CAPTION_WORDS

    series = [Series(name="a", x=[0.0], y=[1.0])]
    with pytest.raises(ValueError, match="caption"):
        Chart(
            title="t",
            x_label="x",
            y_label="y",
            series=series,
            caption="word " * (MAX_CAPTION_WORDS + 1),
        )


def test_a_setup_diagram_round_trips(tmp_path):
    from wayfinder_sim.showcase import Route, Setup, SetupNode

    showcase = _showcase()
    showcase.setup = Setup(
        caption="The relay on the path dies.",
        nodes=[
            SetupNode("hq", 0.0, 0.0, role="hq", label="HQ"),
            SetupNode("a", 1.0, 0.0, role="target"),
            SetupNode("b", 1.0, 1.0),
            SetupNode("team", 2.0, 0.0, role="team", label="team"),
        ],
        links=[("hq", "a"), ("a", "team"), ("hq", "b"), ("b", "team")],
        routes=[
            Route("before", ["team", "a", "hq"], style="before"),
            Route("after", ["team", "b", "hq"], style="after"),
        ],
    )
    data = json.loads(write_showcase(showcase, tmp_path).read_text())
    assert data["setup"]["nodes"][1] == {
        "name": "a",
        "x": 1.0,
        "y": 0.0,
        "role": "target",
        "label": None,
    }
    assert data["setup"]["links"][0] == ["hq", "a"]
    assert data["setup"]["routes"][1]["nodes"] == ["team", "b", "hq"]


def test_a_setup_diagram_names_only_its_own_nodes():
    import pytest
    from wayfinder_sim.showcase import Route, Setup, SetupNode

    nodes = [SetupNode("a", 0.0, 0.0), SetupNode("b", 1.0, 0.0)]
    with pytest.raises(ValueError, match="unknown"):
        Setup(caption="c", nodes=nodes, links=[("a", "zz")])
    with pytest.raises(ValueError, match="unknown"):
        Setup(caption="c", nodes=nodes, routes=[Route("r", ["a", "zz"])])
    with pytest.raises(ValueError, match="twice"):
        Setup(caption="c", nodes=[*nodes, SetupNode("a", 2.0, 0.0)])

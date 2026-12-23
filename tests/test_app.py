from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest

from test_features import SCANNER, write_scan

APP = Path(__file__).parents[1] / "src" / "app.py"


@pytest.fixture
def app():
    return AppTest.from_file(str(APP), default_timeout=60).run()


def test_a_folder_with_a_growing_capture_shows_the_scanner(app, tmp_path):
    write_scan(tmp_path / "link.pcap", truncated=True)
    app.sidebar.text_input[0].set_value(str(tmp_path)).run()
    assert not app.exception
    alerts = app.dataframe[0].value
    assert SCANNER in set(alerts["Equipo"])


def test_wrong_inputs_are_explained(app, tmp_path):
    app.sidebar.text_input[0].set_value(str(tmp_path / "missing.pcap")).run()
    assert app.info and not app.exception
    (tmp_path / "text.pcap").write_text("not a capture")
    app.sidebar.text_input[0].set_value(str(tmp_path / "text.pcap")).run()
    assert app.error and not app.exception


def test_it_refuses_to_be_reachable_from_the_network(monkeypatch):
    monkeypatch.setattr("streamlit.get_option", lambda name: "0.0.0.0")
    app = AppTest.from_file(str(APP), default_timeout=60).run()
    assert app.error and not app.sidebar.text_input

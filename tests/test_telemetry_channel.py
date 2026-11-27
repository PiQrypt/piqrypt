"""system.channel: real usage is told apart from CI runs and test suites."""
import importlib
import json
from unittest.mock import patch

import pytest


@pytest.fixture
def tel(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("PIQRYPT_TELEMETRY", raising=False)
    monkeypatch.delenv("PIQRYPT_TELEMETRY_CHANNEL", raising=False)
    import aiss.telemetry as tel_mod

    importlib.reload(tel_mod)
    # The machine running these tests may itself be a CI runner.
    for name in tel_mod._CI_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    yield tel_mod
    importlib.reload(tel_mod)


@pytest.fixture
def outside_test(tel, monkeypatch):
    """The module as a normal process sees it: not under pytest, no CI variable."""
    monkeypatch.setattr(tel, "_running_under_test", lambda: False)
    return tel


def _sent_body(tel):
    with patch("urllib.request.urlopen") as urlopen:
        tel._telemetry._send_to_server("install")
    request = urlopen.call_args[0][0]
    return json.loads(request.data)


def test_pytest_run_is_the_test_channel(tel):
    assert tel._detect_channel() == "test"


def test_terminal_is_interactive(outside_test, monkeypatch):
    monkeypatch.setattr(outside_test, "_is_server", False)
    assert outside_test._detect_channel() == "interactive"


def test_no_terminal_is_headless(outside_test, monkeypatch):
    monkeypatch.setattr(outside_test, "_is_server", True)
    assert outside_test._detect_channel() == "headless"


@pytest.mark.parametrize("name", [
    "CI", "GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI", "BUILDKITE", "TRAVIS",
    "JENKINS_URL", "TF_BUILD", "TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER",
    "APPVEYOR", "DRONE",
])
def test_ci_variable_is_the_ci_channel(outside_test, monkeypatch, name):
    monkeypatch.setattr(outside_test, "_is_server", True)
    monkeypatch.setenv(name, "true")
    assert outside_test._detect_channel() == "ci"


@pytest.mark.parametrize("value", ["", "0", "false", "False", "no", "off", "  "])
def test_ci_variable_set_to_off_is_ignored(outside_test, monkeypatch, value):
    monkeypatch.setattr(outside_test, "_is_server", True)
    monkeypatch.setenv("CI", value)
    assert outside_test._detect_channel() == "headless"


def test_ci_wins_over_the_terminal_check(outside_test, monkeypatch):
    monkeypatch.setattr(outside_test, "_is_server", False)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert outside_test._detect_channel() == "ci"


def test_test_wins_over_ci(tel, monkeypatch):
    monkeypatch.setenv("CI", "true")
    assert tel._detect_channel() == "test"


@pytest.mark.parametrize("name", ["interactive", "headless", "ci", "test"])
def test_override_wins_over_detection(tel, monkeypatch, name):
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("PIQRYPT_TELEMETRY_CHANNEL", name)
    assert tel._detect_channel() == name


def test_override_ignores_case_and_spaces(tel, monkeypatch):
    monkeypatch.setenv("PIQRYPT_TELEMETRY_CHANNEL", "  Interactive ")
    assert tel._detect_channel() == "interactive"


@pytest.mark.parametrize("value", ["", "prod", "admin", "1"])
def test_invalid_override_is_ignored(tel, monkeypatch, value):
    monkeypatch.setenv("PIQRYPT_TELEMETRY_CHANNEL", value)
    assert tel._detect_channel() == "test"  # falls back to detection (pytest run)


def test_payload_carries_the_channel_and_keeps_is_server(tel):
    body = _sent_body(tel)
    assert set(body["system"]) == {"os", "arch", "is_server", "channel"}
    assert body["system"]["channel"] == "test"
    assert isinstance(body["system"]["is_server"], bool)


def test_payload_follows_the_override(tel, monkeypatch):
    monkeypatch.setenv("PIQRYPT_TELEMETRY_CHANNEL", "headless")
    assert _sent_body(tel)["system"]["channel"] == "headless"


def test_payload_fields_outside_system_are_unchanged(tel):
    body = _sent_body(tel)
    assert set(body) == {"installation_id", "version", "event", "system"}
    assert body["event"] == "install"


def test_nothing_is_sent_when_telemetry_is_off(tel, monkeypatch):
    monkeypatch.setenv("PIQRYPT_TELEMETRY", "0")
    monkeypatch.setenv("PIQRYPT_TELEMETRY_CHANNEL", "interactive")
    with patch("urllib.request.urlopen") as urlopen:
        tel._telemetry._send_to_server("install")
    urlopen.assert_not_called()

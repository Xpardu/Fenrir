from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import pytest

if os.name == "nt":
    from ultron.server import desktop_control as desktop
else:
    desktop = None


pytestmark = pytest.mark.skipif(
    os.name != "nt", reason="Windows desktop-control adapter"
)


class _AutomationScope:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def _element(
    name: str = "Save",
    control_type: str = "Button",
    rect: tuple[int, int, int, int] = (10, 20, 30, 40),
) -> desktop._El:
    return desktop._El(name, control_type, 20, 30, False, "save-button", rect)


def _fake_uia() -> SimpleNamespace:
    return SimpleNamespace(
        UIAutomationInitializerInThread=_AutomationScope,
        ControlFromHandle=lambda _hwnd: object(),
    )


def test_find_requires_an_exact_unique_control_name(monkeypatch):
    monkeypatch.setattr(desktop, "_snapshot", lambda _win: [_element("Save As")])

    assert desktop._find(object(), "Save") is None

    monkeypatch.setattr(
        desktop, "_snapshot", lambda _win: [_element(), _element(rect=(40, 50, 60, 70))]
    )
    with pytest.raises(ValueError, match="More than one"):
        desktop._find(object(), "Save")


def test_click_is_queued_for_confirmation_with_window_and_control_binding(monkeypatch):
    monkeypatch.setitem(sys.modules, "uiautomation", _fake_uia())
    target = SimpleNamespace(Name="Editor", NativeWindowHandle=42)
    element = _element()
    identity = {"hwnd": 42, "pid": 7, "created": 12.5, "title": "Editor"}
    monkeypatch.setattr(desktop, "_window", lambda _app: target)
    monkeypatch.setattr(desktop, "_find", lambda _win, _name: element)
    monkeypatch.setattr(desktop, "_window_identity", lambda _win: identity)
    monkeypatch.setattr(
        desktop,
        "execute",
        lambda *_args: pytest.fail("desktop input must not run before confirmation"),
    )

    result = desktop.run("desktop_click", {"name": "Save"}, "save the file")

    assert result["action"] == "click"
    assert result["args"]["expected_window"] == identity
    assert result["args"]["expected_element"] == desktop._element_identity(element)
    assert "Save" in result["confirm"]


def test_keys_are_always_queued_and_invalid_combinations_are_rejected(monkeypatch):
    monkeypatch.setitem(sys.modules, "uiautomation", _fake_uia())
    target = SimpleNamespace(Name="Editor", NativeWindowHandle=42)
    identity = {"hwnd": 42, "pid": 7, "created": 12.5, "title": "Editor"}
    monkeypatch.setattr(desktop, "_window", lambda _app: target)
    monkeypatch.setattr(desktop, "_window_identity", lambda _win: identity)

    result = desktop.run("desktop_keys", {"keys": "ctrl+s"}, "save")

    assert result["action"] == "keys"
    assert result["args"]["keys"] == "ctrl+s"
    assert result["args"]["expected_window"] == identity
    with pytest.raises(ValueError, match="Unknown key"):
        desktop.run("desktop_keys", {"keys": "ctrl+madeup"}, "press it")


def test_type_requires_a_named_non_password_text_field(monkeypatch):
    monkeypatch.setitem(sys.modules, "uiautomation", _fake_uia())
    target = SimpleNamespace(Name="Editor", NativeWindowHandle=42)
    identity = {"hwnd": 42, "pid": 7, "created": 12.5, "title": "Editor"}
    monkeypatch.setattr(desktop, "_window", lambda _app: target)
    monkeypatch.setattr(desktop, "_window_identity", lambda _win: identity)
    monkeypatch.setattr(
        desktop, "_find", lambda _win, _name: _element("Search", "Edit")
    )

    result = desktop.run(
        "desktop_type", {"field": "Search", "text": "query"}, "search for query"
    )
    assert result["action"] == "type"
    assert result["args"]["expected_window"] == identity

    password = _element("Secret", "Edit")
    password = password._replace(password=True)
    monkeypatch.setattr(desktop, "_find", lambda _win, _name: password)
    result = desktop.run(
        "desktop_type", {"field": "Secret", "text": "secret"}, "type secret"
    )
    assert "non-password" in result


def test_execute_fails_closed_when_window_identity_is_stale(monkeypatch):
    monkeypatch.setitem(sys.modules, "uiautomation", _fake_uia())
    monkeypatch.setattr(
        desktop,
        "_expected_window",
        lambda _args: (_ for _ in ()).throw(ValueError("target changed")),
    )
    monkeypatch.setattr(
        desktop, "click_at", lambda *_args, **_kwargs: pytest.fail("must not click")
    )

    with pytest.raises(ValueError, match="target changed"):
        desktop.execute(
            "click",
            {
                "expected_window": {"hwnd": 42},
                "expected_element": desktop._element_identity(_element()),
                "name": "Save",
            },
        )


def test_execute_fails_closed_when_control_moves_after_approval(monkeypatch):
    monkeypatch.setitem(sys.modules, "uiautomation", _fake_uia())
    target = SimpleNamespace(Name="Editor", NativeWindowHandle=42)
    monkeypatch.setattr(desktop, "_expected_window", lambda _args: target)
    moved = _element(rect=(50, 60, 70, 80))
    monkeypatch.setattr(desktop, "_find", lambda _win, _name: moved)
    monkeypatch.setattr(desktop, "focus", lambda _hwnd: True)
    monkeypatch.setattr(desktop._user32, "GetForegroundWindow", lambda: 42)
    monkeypatch.setattr(
        desktop, "click_at", lambda *_args, **_kwargs: pytest.fail("must not click")
    )

    with pytest.raises(ValueError, match="changed or moved"):
        desktop.execute(
            "click",
            {
                "expected_window": {"hwnd": 42, "pid": 7},
                "expected_element": desktop._element_identity(_element()),
                "name": "Save",
            },
        )

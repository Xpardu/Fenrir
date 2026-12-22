"""Ultron desktop control: real mouse clicks and key presses in any Windows app.

Ultron finds *where* to click with Windows UI Automation (the accessibility
tree screen readers use: every button's name and on-screen rectangle), then
moves the real mouse there and clicks, like a person would. That also works on
the browser's own prompts (e.g. Edge's "Open DevTools?") and native apps.

Safety (OWASP LLM06): every desktop input is prepared and run only after the
user's next message explicitly confirms that exact, window-bound action.
Password fields (flagged by Windows itself) are never typed into.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as w
import re
import time
from typing import Any, NamedTuple

import psutil

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "desktop_elements",
            "description": "List the buttons, links, menus and fields visible in a desktop app window (any app, incl. the browser's own prompts). Use before desktop_click.",
            "parameters": {
                "type": "object",
                "properties": {
                    "app": {
                        "type": "string",
                        "description": "App name, e.g. Edge, File Explorer, Settings, Notepad; empty = the active window",
                    }
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "desktop_click",
            "description": "Prepare a click on one uniquely named visible button/link/menu item. The user must confirm before input is sent.",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "app": {"type": "string"},
                    "double": {"type": "boolean"},
                    "right": {"type": "boolean"},
                },
                "required": ["name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "desktop_type",
            "description": "Prepare typing into an exactly named, non-password text field. The user must confirm before input is sent.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "field": {"type": "string"},
                    "app": {"type": "string"},
                },
                "required": ["text", "field"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "desktop_keys",
            "description": "Prepare a key or shortcut for an exactly identified desktop window. The user must confirm before input is sent.",
            "parameters": {
                "type": "object",
                "properties": {"keys": {"type": "string"}, "app": {"type": "string"}},
                "required": ["keys"],
            },
        },
    },
]
NAMES = {t["function"]["name"] for t in TOOLS}

_VK = {
    "ctrl": 0x11,
    "control": 0x11,
    "shift": 0x10,
    "alt": 0x12,
    "win": 0x5B,
    "enter": 0x0D,
    "return": 0x0D,
    "esc": 0x1B,
    "escape": 0x1B,
    "tab": 0x09,
    "space": 0x20,
    "backspace": 0x08,
    "delete": 0x2E,
    "del": 0x2E,
    "up": 0x26,
    "down": 0x28,
    "left": 0x25,
    "right": 0x27,
    "pageup": 0x21,
    "pagedown": 0x22,
    "home": 0x24,
    "end": 0x23,
    "insert": 0x2D,
    "printscreen": 0x2C,
}
_VK.update({f"f{i}": 0x6F + i for i in range(1, 13)})

_user32 = ctypes.windll.user32
_kernel32 = ctypes.windll.kernel32


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", w.LONG),
        ("dy", w.LONG),
        ("mouseData", w.DWORD),
        ("dwFlags", w.DWORD),
        ("time", w.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", w.WORD),
        ("wScan", w.WORD),
        ("dwFlags", w.DWORD),
        ("time", w.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _INPUTUNION(ctypes.Union):
    _fields_ = [
        ("mi", _MOUSEINPUT),
        ("ki", _KEYBDINPUT),
        ("padding", ctypes.c_byte * 32),
    ]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", w.DWORD), ("u", _INPUTUNION)]


def _send_inputs(inputs: list[_INPUT]) -> None:
    if not inputs:
        return
    batch = (_INPUT * len(inputs))(*inputs)
    sent = _user32.SendInput(len(inputs), batch, ctypes.sizeof(_INPUT))
    if sent != len(inputs):
        pending_keys: dict[tuple[int, int], _INPUT] = {}
        pending_mouse: dict[int, _INPUT] = {}
        for event in inputs[:sent]:
            if event.type == 1:
                key = (event.u.ki.wVk, event.u.ki.wScan)
                if event.u.ki.dwFlags & 0x0002:
                    pending_keys.pop(key, None)
                else:
                    pending_keys[key] = _keyboard_input(
                        event.u.ki.wVk,
                        event.u.ki.dwFlags | 0x0002,
                        event.u.ki.wScan,
                    )
            elif event.type == 0:
                flags = event.u.mi.dwFlags
                if flags in (0x0002, 0x0008):
                    pending_mouse[flags] = _mouse_input(
                        0x0004 if flags == 0x0002 else 0x0010
                    )
                elif flags in (0x0004, 0x0010):
                    pending_mouse.pop(0x0002 if flags == 0x0004 else 0x0008, None)
        releases = list(pending_keys.values()) + list(pending_mouse.values())
        released = _user32.SendInput(
            len(releases),
            (_INPUT * len(releases))(*releases) if releases else None,
            ctypes.sizeof(_INPUT),
        ) if releases else 0
        detail = " Synthetic input release also failed." if releases and released != len(releases) else ""
        raise OSError(
            f"Windows accepted {sent} of {len(inputs)} input events.{detail}"
        )


def _keyboard_input(vk: int, flags: int = 0, scan: int = 0) -> _INPUT:
    return _INPUT(
        type=1,
        u=_INPUTUNION(
            ki=_KEYBDINPUT(vk, scan, flags, 0, 0),
        ),
    )


def _mouse_input(flags: int) -> _INPUT:
    return _INPUT(
        type=0,
        u=_INPUTUNION(mi=_MOUSEINPUT(0, 0, 0, flags, 0, 0)),
    )


# -- real input --------------------------------------------------------------------


def focus(hwnd: int) -> bool:
    """Bring a window to the foreground reliably.

    Windows only lets the app that owns the foreground take focus. Attaching
    our thread's input to the foreground thread for a moment makes us part of
    that owner, so SetForegroundWindow is honoured (no Alt-key trick needed).
    """
    if _user32.IsIconic(hwnd):
        _user32.ShowWindow(hwnd, 9)  # SW_RESTORE
    fg = _user32.GetForegroundWindow()
    if fg == hwnd:
        return True
    me = _kernel32.GetCurrentThreadId()
    fg_thread = _user32.GetWindowThreadProcessId(fg, None)
    target_thread = _user32.GetWindowThreadProcessId(hwnd, None)
    for t in {fg_thread, target_thread} - {me}:
        _user32.AttachThreadInput(me, t, True)
    try:
        _user32.BringWindowToTop(hwnd)
        _user32.SetForegroundWindow(hwnd)
        _user32.SetFocus(hwnd)
    finally:
        for t in {fg_thread, target_thread} - {me}:
            _user32.AttachThreadInput(me, t, False)
    time.sleep(0.15)
    return _user32.GetForegroundWindow() == hwnd


def press(combo: str) -> None:
    """Press e.g. 'f12', 'ctrl+shift+i' with real key events."""
    keys = [k.strip().lower() for k in combo.split("+") if k.strip()]
    vks = []
    for k in keys:
        if k in _VK:
            vks.append(_VK[k])
        elif len(k) == 1 and k.isalnum():
            vks.append(ord(k.upper()))
        else:
            raise ValueError(f"Unknown key: {k}")
    _send_inputs(
        [_keyboard_input(vk) for vk in vks]
        + [_keyboard_input(vk, 0x0002) for vk in reversed(vks)]
    )


def click_at(x: int, y: int, *, double: bool = False, right: bool = False) -> None:
    """Move the real mouse to screen point (x, y) and click."""
    down, up = (0x0008, 0x0010) if right else (0x0002, 0x0004)
    if not _user32.SetCursorPos(int(x), int(y)):
        raise OSError("Windows could not move the pointer to the target control.")
    time.sleep(0.05)
    inputs = []
    for _ in range(2 if double else 1):
        inputs.extend((_mouse_input(down), _mouse_input(up)))
    _send_inputs(inputs)
    time.sleep(0.05)


def type_text(text: str) -> None:
    """Type any Unicode text with real key events (no clipboard involved)."""
    inputs = []
    for ch in text:
        if ch == "\n":
            inputs.extend((_keyboard_input(_VK["enter"]), _keyboard_input(_VK["enter"], 0x0002)))
            continue
        inputs.extend(
            (
                _keyboard_input(0, 0x0004, ord(ch)),
                _keyboard_input(0, 0x0004 | 0x0002, ord(ch)),
            )
        )
    _send_inputs(inputs)


# -- UI Automation -----------------------------------------------------------------


def _window(app: str) -> Any:
    """Top-level window for *app* (process or title match), or the active one."""
    import uiautomation as auto

    want = (app or "").lower().strip().removesuffix(".exe")
    if not want or want in {"active", "current", "this"}:
        return auto.ControlFromHandle(_user32.GetForegroundWindow())
    alias = {
        "edge": "msedge",
        "microsoft edge": "msedge",
        "chrome": "chrome",
        "file explorer": "explorer",
        "explorer": "explorer",
        "settings": "systemsettings",
        "vs code": "code",
        "vscode": "code",
        "calculator": "calculatorapp",
        "notepad": "notepad",
        "terminal": "windowsterminal",
    }.get(want, want)
    hwnd = _find_hwnd(want, alias)
    return auto.ControlFromHandle(hwnd) if hwnd else None


def _find_hwnd(want: str, alias: str) -> int | None:
    fg = _user32.GetForegroundWindow()
    exes: dict[int, str] = {}
    candidates: list[int] = []

    @ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    def each(hwnd: int, _lp: int) -> bool:
        n = _user32.GetWindowTextLengthW(hwnd)
        if not n or not _user32.IsWindowVisible(hwnd):
            return True
        buf = ctypes.create_unicode_buffer(n + 1)
        _user32.GetWindowTextW(hwnd, buf, n + 1)
        pid = w.DWORD()
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value not in exes:
            try:
                exes[pid.value] = (
                    psutil.Process(pid.value).name().lower().removesuffix(".exe")
                )
            except psutil.Error:
                exes[pid.value] = ""
        exe = exes[pid.value]
        # UWP apps (Calculator, Settings) live in an ApplicationFrameHost window
        # titled with the app's name, so the title match covers them.
        if exe == alias or (alias and alias in exe) or want in buf.value.lower():
            candidates.append(hwnd)
        return True

    _user32.EnumWindows(each, 0)
    if fg in candidates:
        return fg
    return candidates[0] if len(candidates) == 1 else None


_CLICKABLE = {
    "ButtonControl",
    "HyperlinkControl",
    "MenuItemControl",
    "TabItemControl",
    "ListItemControl",
    "CheckBoxControl",
    "RadioButtonControl",
    "TreeItemControl",
    "SplitButtonControl",
    "EditControl",
    "ComboBoxControl",
    "DocumentControl",
}


class _El(NamedTuple):
    name: str
    type: str
    x: int  # screen point to click (centre of the control)
    y: int
    password: bool
    automation_id: str
    rectangle: tuple[int, int, int, int]


def _snapshot(win: Any) -> list[_El]:
    import uiautomation as auto

    els: list[_El] = []
    for ctrl, _depth in auto.WalkControl(win, maxDepth=25):
        if ctrl.ControlTypeName in _CLICKABLE and ctrl.Name:
            r = ctrl.BoundingRectangle
            if r.right <= r.left or r.bottom <= r.top or ctrl.IsOffscreen:
                continue
            kind = ctrl.ControlTypeName.removesuffix("Control")
            els.append(
                _El(
                    ctrl.Name,
                    kind,
                    (r.left + r.right) // 2,
                    (r.top + r.bottom) // 2,
                    kind == "Edit" and bool(getattr(ctrl, "IsPassword", False)),
                    str(getattr(ctrl, "AutomationId", "") or ""),
                    (r.left, r.top, r.right, r.bottom),
                )
            )
            if len(els) >= 400:
                break
    return els


def _elements(win: Any, limit: int = 80) -> list[_El]:
    return _snapshot(win)[:limit]


def _find(win: Any, name: str) -> _El | None:
    want = name.casefold().strip()
    matches = [
        el for el in _snapshot(win) if el.name.casefold().strip() == want
    ]
    if len(matches) > 1:
        raise ValueError(f"More than one visible control is named {name!r}.")
    return matches[0] if matches else None


def _window_identity(win: Any) -> dict[str, Any]:
    hwnd = int(win.NativeWindowHandle)
    pid = w.DWORD()
    _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    if not pid.value:
        raise ValueError("Could not identify the target window process.")
    process = psutil.Process(pid.value)
    return {
        "hwnd": hwnd,
        "pid": int(pid.value),
        "created": process.create_time(),
        "title": str(win.Name or ""),
    }


def _expected_window(args: dict[str, Any]) -> Any:
    import uiautomation as auto

    identity = args.get("expected_window")
    if not isinstance(identity, dict):
        raise ValueError("The approved action has no bound window identity.")
    hwnd = identity.get("hwnd")
    if not isinstance(hwnd, int) or hwnd <= 0 or not _user32.IsWindow(hwnd):
        raise ValueError("The approved target window is no longer available.")
    win = auto.ControlFromHandle(hwnd)
    if win is None:
        raise ValueError("The approved target window is no longer available.")
    current = _window_identity(win)
    if current != identity:
        raise ValueError("The approved target window changed before execution.")
    return win


def _matches_expected(element: _El, expected: Any) -> bool:
    if not isinstance(expected, dict):
        return False
    return (
        element.name == expected.get("name")
        and element.type == expected.get("type")
        and element.automation_id == expected.get("automation_id")
        and list(element.rectangle) == expected.get("rectangle")
        and not element.password
    )


def _element_identity(element: _El) -> dict[str, Any]:
    return {
        "name": element.name,
        "type": element.type,
        "automation_id": element.automation_id,
        "rectangle": list(element.rectangle),
    }


def _normalize_keys(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise ValueError("A valid key or key combination is required.")
    keys = [key.strip().lower() for key in value.split("+")]
    if any(not key for key in keys) or len(set(keys)) != len(keys):
        raise ValueError("The key combination is malformed.")
    for key in keys:
        if key not in _VK and not (len(key) == 1 and key.isalnum()):
            raise ValueError(f"Unknown key: {key}")
    return "+".join(keys)


def _confirmation(action: str, args: dict[str, Any], summary: str) -> dict[str, Any]:
    return {
        "confirm": f"{summary} Say yes to perform this exact action, or cancel.",
        "action": action,
        "args": args,
    }


# -- tools -------------------------------------------------------------------------


def run(name: str, args: dict[str, Any], said: str) -> Any:
    import uiautomation as auto

    with auto.UIAutomationInitializerInThread():
        app = str(args.get("app", "") or "")
        if name == "desktop_keys":
            combo = _normalize_keys(args.get("keys"))

        win = _window(app)
        if win is None:
            return f"I can't see a window for {app}. Is it open?"

        if name == "desktop_elements":
            items = [{"name": e.name[:60], "type": e.type} for e in _elements(win)]
            return {
                "page": {"window": win.Name, "elements": items}
            }  # untrusted, like a web page

        if name == "desktop_click":
            target = args.get("name")
            if not isinstance(target, str) or not target.strip() or len(target) > 100:
                return "A visible control name of 1–100 characters is required."
            ctrl = _find(win, target)
            if ctrl is None:
                return f"I couldn't find “{target}” in {win.Name}. Try desktop_elements to see what's there."
            double = args.get("double", False)
            right = args.get("right", False)
            if not isinstance(double, bool) or not isinstance(right, bool):
                return "Click options must be boolean values."
            payload = {
                "name": ctrl.name,
                "app": app,
                "double": double,
                "right": right,
                "expected_window": _window_identity(win),
                "expected_element": _element_identity(ctrl),
            }
            click_type = "double-click" if double else "right-click" if right else "click"
            return _confirmation(
                "click",
                payload,
                f"I'm about to {click_type} “{ctrl.name}” in “{win.Name}”.",
            )

        if name == "desktop_type":
            text, field = args.get("text"), args.get("field")
            if not isinstance(text, str) or not text or len(text) > 2000:
                return "Text must contain 1–2000 characters."
            if not isinstance(field, str) or not field.strip() or len(field) > 100:
                return "Name the exact text field before typing."
            if re.search(r"pass(word|code)|\bpin\b|otp|cvv|card number", field, re.I):
                return "I don't type passwords, PINs, codes or card numbers. Please type that yourself."
            ctrl = _find(win, field)
            if ctrl is None:
                return f"I couldn't find a field called {field} in {win.Name}."
            if ctrl.type not in {"Edit", "ComboBox"} or ctrl.password:
                return "The named control is not a supported, non-password text field."
            payload = {
                "text": text,
                "field": ctrl.name,
                "app": app,
                "expected_window": _window_identity(win),
                "expected_element": _element_identity(ctrl),
            }
            return _confirmation(
                "type",
                payload,
                f"I'm about to type {text!r} into “{ctrl.name}” in “{win.Name}”.",
            )

        if name == "desktop_keys":
            payload = {
                "keys": combo,
                "app": app,
                "expected_window": _window_identity(win),
            }
            return _confirmation(
                "keys",
                payload,
                f"I'm about to press {combo} in “{win.Name}”.",
            )

    return f"Unknown desktop tool {name}"


def execute(action: str, args: dict[str, Any]) -> str:
    import uiautomation as auto

    with auto.UIAutomationInitializerInThread():
        win = _expected_window(args)
        hwnd = int(win.NativeWindowHandle)
        if action == "keys":
            if not focus(hwnd) or _user32.GetForegroundWindow() != hwnd:
                return f"Windows wouldn't let me focus {win.Name}."
            press(args["keys"])
            return f"Keyboard input was sent to “{win.Name}”; the resulting app state was not independently verified."
        if action in {"click", "type"}:
            element_name = args.get("name") if action == "click" else args.get("field")
            ctrl = _find(win, element_name)
            if ctrl is None or not _matches_expected(ctrl, args.get("expected_element")):
                raise ValueError("The approved control changed or moved; no input was sent.")
            if not focus(hwnd) or _user32.GetForegroundWindow() != hwnd:
                raise ValueError(f"Windows wouldn't let me focus {win.Name}; no input was sent.")
            current = _find(_expected_window(args), element_name)
            if current is None or not _matches_expected(
                current, args.get("expected_element")
            ):
                raise ValueError("The approved control changed after focus; no input was sent.")
            click_at(
                current.x,
                current.y,
                double=args.get("double", False),
                right=args.get("right", False),
            )
            if action == "click":
                return f"Click input was sent to “{ctrl.name}” in “{win.Name}”; the resulting app state was not independently verified."

            time.sleep(0.1)
            focused = auto.GetFocusedControl()
            expected = args["expected_element"]
            if (
                focused is None
                or getattr(focused, "IsPassword", False)
                or str(getattr(focused, "Name", "")).strip() != expected["name"]
                or str(getattr(focused, "ControlTypeName", "")).removesuffix("Control")
                != expected["type"]
                or (
                    expected["automation_id"]
                    and str(getattr(focused, "AutomationId", "") or "")
                    != expected["automation_id"]
                )
            ):
                raise ValueError("The focused target is unavailable or password-protected; no text was sent.")
            focused_pid = getattr(focused, "ProcessId", None)
            if focused_pid is not None and int(focused_pid) != args["expected_window"]["pid"]:
                raise ValueError("Focus moved to a different process; no text was sent.")
            type_text(args["text"])
            return f"Text input was sent to “{ctrl.name}” in “{win.Name}”; the resulting app state was not independently verified."
    return f"Unknown desktop action {action}"


if __name__ == "__main__":  # read-only self-check: what's in the active window?
    import uiautomation as auto

    with auto.UIAutomationInitializerInThread():
        win = _window("")
        print("active window:", win.Name if win else None)
        print([e.name for e in _elements(win, 15)] if win else [])
        print(
            "keys accepted for confirmation:",
            [combo for combo in ("f12", "ctrl+shift+i", "alt+f4") if _normalize_keys(combo)],
        )

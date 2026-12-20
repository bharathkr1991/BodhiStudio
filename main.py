# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 bharathkr1991
#
# Bodhi Studio is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Bodhi Studio is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

import ctypes
import os
import sys
from pathlib import Path

APP_ID = "BodhiStudio.IDE.3" if getattr(sys, "frozen", False) else "BodhiStudio.Dev.3"
if os.name == "nt":
    shell32 = ctypes.windll.shell32
    shell32.SetCurrentProcessExplicitAppUserModelID.argtypes = [ctypes.c_wchar_p]
    shell32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long
    hr = shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)

    # Confirm what Windows actually stored for this process
    out_id = ctypes.c_wchar_p()
    shell32.GetCurrentProcessExplicitAppUserModelID.argtypes = [
        ctypes.POINTER(ctypes.c_wchar_p)
    ]
    shell32.GetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long
    hr_get = shell32.GetCurrentProcessExplicitAppUserModelID(ctypes.byref(out_id))
    print(f"[icon] AppUserModelID set={APP_ID!r} (hr={hr}) get={out_id.value!r} (hr={hr_get})")

from PySide6.QtCore import QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from ui.login_window import LoginWindow
from ui.main_window import BodhiStudioIDE
from ui.splash_screen import SplashScreen
from ui.theme import apply_modern_theme

_HICON_CACHE: dict[str, tuple[int, int]] = {}


def resource_path(relative_path: str) -> Path:
    """Resolves bundled resource paths across dev mode and PyInstaller builds."""
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(Path(meipass))
        candidates.append(Path(sys.executable).resolve().parent)
    candidates.append(Path(__file__).resolve().parent)

    for base in candidates:
        candidate = base / relative_path
        if candidate.exists():
            return candidate
    return candidates[0] / relative_path


def apply_win32_icon(widget, ico_path: Path) -> None:
    """Binds native ICON_BIG/ICON_SMALL and window-class icons on Windows."""
    if os.name != "nt":
        return
    resolved = ico_path.resolve()
    if not resolved.exists():
        print(f"[icon] Missing file: {resolved}")
        return
    try:
        from ctypes import wintypes

        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.GetSystemMetrics.argtypes = [ctypes.c_int]
        u32.GetSystemMetrics.restype = ctypes.c_int
        u32.LoadImageW.argtypes = [
            wintypes.HINSTANCE,
            wintypes.LPCWSTR,
            wintypes.UINT,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        u32.LoadImageW.restype = wintypes.HANDLE
        u32.SendMessageW.argtypes = [
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        ]
        u32.SendMessageW.restype = wintypes.LPARAM

        key = str(resolved)
        if key not in _HICON_CACHE:
            big_w, big_h = u32.GetSystemMetrics(11), u32.GetSystemMetrics(12)  # SM_CXICON / SM_CYICON
            sm_w, sm_h = u32.GetSystemMetrics(49), u32.GetSystemMetrics(50)    # SM_CXSMICON / SM_CYSMICON
            h_big = u32.LoadImageW(None, key, 1, big_w, big_h, 0x0010) or 0
            h_sm = u32.LoadImageW(None, key, 1, sm_w, sm_h, 0x0010) or 0
            if not h_big and not h_sm:
                print(f"[icon] LoadImageW failed for {key} (err={ctypes.get_last_error()})")
                return
            _HICON_CACHE[key] = (int(h_big), int(h_sm))

        hicon_big, hicon_sm = _HICON_CACHE[key]
        hwnd = int(widget.winId())

        # Per-window icon (WM_SETICON: ICON_BIG=1, ICON_SMALL=0)
        if hicon_big:
            u32.SendMessageW(hwnd, 0x0080, 1, hicon_big)
        if hicon_sm:
            u32.SendMessageW(hwnd, 0x0080, 0, hicon_sm)

        # Shared Qt window-class icon fallback (GCLP_HICON=-14, GCLP_HICONSM=-34)
        is_64 = hasattr(u32, "SetClassLongPtrW")
        set_cls = u32.SetClassLongPtrW if is_64 else u32.SetClassLongW
        ptr_t = ctypes.c_ssize_t if is_64 else ctypes.c_long
        ret_t = ctypes.c_size_t if is_64 else ctypes.c_ulong
        set_cls.argtypes = [wintypes.HWND, ctypes.c_int, ptr_t]
        set_cls.restype = ret_t
        if hicon_big:
            set_cls(hwnd, -14, hicon_big)
        if hicon_sm:
            set_cls(hwnd, -34, hicon_sm)

        print(
            f"[icon] applied big={bool(hicon_big)} sm={bool(hicon_sm)} "
            f"hwnd={hwnd:#x} title={widget.windowTitle()!r}"
        )
    except Exception as exc:
        print(f"[icon] apply_win32_icon error: {exc}")


def apply_win32_taskbar_identity(
    widget, ico_path: Path, app_id: str, display_name: str = "Bodhi Studio"
) -> None:
    """Sets AppUserModelID and RelaunchIconResource directly on the HWND property store."""
    if os.name != "nt":
        return
    resolved = ico_path.resolve()
    if not resolved.exists():
        return
    try:
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class PROPERTYKEY(ctypes.Structure):
            _fields_ = [("fmtid", GUID), ("pid", wintypes.DWORD)]

        class _PROPVARIANT_UNION(ctypes.Union):
            _fields_ = [
                ("pwszVal", ctypes.c_void_p),
                ("uhVal", ctypes.c_ulonglong),
                ("_pad", ctypes.c_void_p * 2),
            ]

        class PROPVARIANT(ctypes.Structure):
            _fields_ = [
                ("vt", ctypes.c_ushort),
                ("wReserved1", ctypes.c_ushort),
                ("wReserved2", ctypes.c_ushort),
                ("wReserved3", ctypes.c_ushort),
                ("val", _PROPVARIANT_UNION),
            ]

        VT_LPWSTR = 31
        iid_ps = GUID(
            0x886D8EEB, 0x8CF2, 0x4446,
            (ctypes.c_ubyte * 8)(0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99),
        )
        fmtid_aumid = GUID(
            0x9F4C2855, 0x9F79, 0x4B39,
            (ctypes.c_ubyte * 8)(0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3),
        )
        pkey_relaunch_cmd = PROPERTYKEY(fmtid_aumid, 2)
        pkey_relaunch_icon = PROPERTYKEY(fmtid_aumid, 3)
        pkey_relaunch_name = PROPERTYKEY(fmtid_aumid, 4)
        pkey_id = PROPERTYKEY(fmtid_aumid, 5)

        s32 = ctypes.windll.shell32
        s32.SHGetPropertyStoreForWindow.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(GUID),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        s32.SHGetPropertyStoreForWindow.restype = ctypes.c_long

        hwnd = int(widget.winId())
        store_ptr = ctypes.c_void_p()
        hr_ps = s32.SHGetPropertyStoreForWindow(
            hwnd, ctypes.byref(iid_ps), ctypes.byref(store_ptr)
        )
        if hr_ps != 0 or not store_ptr.value:
            print(f"[icon] SHGetPropertyStoreForWindow failed: HRESULT={hr_ps:#x}")
            return

        vtable = ctypes.cast(
            store_ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))
        ).contents
        set_value_fn = ctypes.WINFUNCTYPE(
            ctypes.c_long,
            ctypes.c_void_p,
            ctypes.POINTER(PROPERTYKEY),
            ctypes.POINTER(PROPVARIANT),
        )(vtable[6])
        commit_fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p)(vtable[7])
        release_fn = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtable[2])

        def _set_str(pkey: PROPERTYKEY, text: str) -> int:
            buf = ctypes.create_unicode_buffer(text)
            pv = PROPVARIANT()
            pv.vt = VT_LPWSTR
            pv.val.pwszVal = ctypes.addressof(buf)
            return set_value_fn(store_ptr, ctypes.byref(pkey), ctypes.byref(pv))

        try:
            if getattr(sys, "frozen", False):
                relaunch_cmd = f'"{sys.executable}"'
            else:
                relaunch_cmd = f'"{sys.executable}" "{Path(__file__).resolve()}"'

            r_id = _set_str(pkey_id, app_id)
            r_ic = _set_str(pkey_relaunch_icon, str(resolved))
            r_nm = _set_str(pkey_relaunch_name, display_name)
            r_cm = _set_str(pkey_relaunch_cmd, relaunch_cmd)
            r_ok = commit_fn(store_ptr)
            print(
                f"[icon] propstore hwnd={hwnd:#x} id={r_id} icon={r_ic} "
                f"name={r_nm} cmd={r_cm} commit={r_ok}"
            )
        finally:
            release_fn(store_ptr)
    except Exception as exc:
        print(f"[icon] propstore error: {exc}")


def _reapply_win32_icon(widget, ico_path: Path) -> None:
    try:
        if widget.isVisible():
            apply_win32_icon(widget, ico_path)
    except RuntimeError:
        pass


def main() -> None:
    app = QApplication(sys.argv)
    apply_modern_theme(app)

    icon_file = resource_path("assets/bodhi.ico")
    app_icon = QIcon(str(icon_file)) if icon_file.exists() else QIcon()
    print(f"[icon] loaded={not app_icon.isNull()} path={icon_file}")
    if not app_icon.isNull():
        app.setWindowIcon(app_icon)

    # ── 1. Login ──────────────────────────────────────────────────────────────
    login = LoginWindow()
    if not app_icon.isNull():
        login.setWindowIcon(app_icon)
    apply_win32_taskbar_identity(login, icon_file, APP_ID)
    apply_win32_icon(login, icon_file)
    login.show()
    apply_win32_icon(login, icon_file)
    QTimer.singleShot(0, lambda: _reapply_win32_icon(login, icon_file))

    screen = app.primaryScreen()
    if screen:
        geom = screen.availableGeometry()
        login.move(
            geom.center().x() - login.width() // 2,
            geom.center().y() - login.height() // 2,
        )

    authenticated_name: list[str] = []

    def _on_login_success(display_name: str) -> None:
        authenticated_name.append(display_name)

    login.loginSucceeded.connect(_on_login_success)
    result = login.exec()

    if result != LoginWindow.Accepted or not authenticated_name:
        sys.exit(0)

    # ── 2. Splash screen ──────────────────────────────────────────────────────
    splash = SplashScreen(display_name=authenticated_name[0])
    if not app_icon.isNull():
        splash.setWindowIcon(app_icon)
    apply_win32_taskbar_identity(splash, icon_file, APP_ID)
    apply_win32_icon(splash, icon_file)
    splash.show()

    main_window: list[BodhiStudioIDE] = []

    def _on_splash_done() -> None:
        win = main_window[0]
        if not app_icon.isNull():
            win.setWindowIcon(app_icon)
        apply_win32_taskbar_identity(win, icon_file, APP_ID)
        apply_win32_icon(win, icon_file)
        win.show()
        apply_win32_icon(win, icon_file)
        QTimer.singleShot(0, lambda: _reapply_win32_icon(win, icon_file))
        win.raise_()
        win.activateWindow()

    ide = BodhiStudioIDE()
    if not app_icon.isNull():
        ide.setWindowIcon(app_icon)
    main_window.append(ide)
    splash.loadingComplete.connect(_on_splash_done)

    sys.exit(app.exec())


if __name__ == "__main__":
    main()

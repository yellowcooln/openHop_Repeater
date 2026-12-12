"""The interactive desktop owns this hidden window and its notification icon, never SCM."""

from contextlib import contextmanager, suppress

import pywintypes
import win32api
import win32con as con
import win32event
import win32gui as gui
import winerror

from repeater.windows_host.pipe import installation
from repeater.windows_host.tray import menu_items, presentation


class NotificationArea:
    callback = con.WM_APP + 1
    activate = con.WM_APP + 2

    def __init__(self, directory, icons, *, service, submit):
        self.name = installation(directory) + "-tray"
        self.icons = icons
        self.service = service
        self.submit = submit
        self.hwnd = self.atom = self.mutex = None
        self.instance = win32api.GetModuleHandle(None)
        self.taskbar = gui.RegisterWindowMessage("TaskbarCreated")
        self.handles = {}
        self.status = self.presented = None
        self.closed = False

    def __enter__(self):
        self.mutex = win32event.CreateMutex(None, False, "Local\\" + self.name)
        try:
            if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
                previous = gui.FindWindow(self.name, None)
                if previous:
                    gui.PostMessage(previous, self.activate, 0, 0)
                return self
            window = gui.WNDCLASS()
            window.hInstance = self.instance
            window.lpszClassName = self.name
            window.lpfnWndProc = self._message
            self.atom = gui.RegisterClass(window)
            self.hwnd = gui.CreateWindowEx(
                0, self.atom, "openHop Repeater", 0, 0, 0, 0, 0, 0, 0, self.instance, None
            )
            self.update(None)
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self.hwnd:
            with suppress(pywintypes.error):
                gui.Shell_NotifyIcon(gui.NIM_DELETE, (self.hwnd, 1))
            gui.DestroyWindow(self.hwnd)
            self.hwnd = None
        if self.atom:
            gui.UnregisterClass(self.name, self.instance)
            self.atom = None
        for icon in self.handles.values():
            gui.DestroyIcon(icon)
        self.handles.clear()
        if self.mutex:
            self.mutex.Close()
            self.mutex = None

    def update(self, status):
        self.status = status
        colour, tooltip = presentation(status)
        if self.presented == (colour, tooltip):
            return
        if colour not in self.handles:
            size = win32api.GetSystemMetrics(con.SM_CXSMICON)
            self.handles[colour] = gui.LoadImage(
                0,
                str(self.icons / (colour + ".ico")),
                con.IMAGE_ICON,
                size,
                size,
                con.LR_LOADFROMFILE,
            )
        flags = gui.NIF_ICON | gui.NIF_MESSAGE | gui.NIF_TIP
        data = (self.hwnd, 1, flags, self.callback, self.handles[colour], tooltip)
        try:
            gui.Shell_NotifyIcon(gui.NIM_MODIFY if self.presented else gui.NIM_ADD, data)
            self.presented = colour, tooltip
        except pywintypes.error:
            self.presented = None  # Explorer may still be starting; retry on the next poll.

    @contextmanager
    def menu(self):
        popup = gui.CreatePopupMenu()
        choices = {}
        try:
            for code, item in enumerate(menu_items(self.status, service=self.service), 1):
                if not item:
                    gui.AppendMenu(popup, con.MF_SEPARATOR, 0, "")
                    continue
                flags = con.MF_STRING
                if not item.enabled:
                    flags |= con.MF_GRAYED
                if item.checked:
                    flags |= con.MF_CHECKED
                gui.AppendMenu(popup, flags, code, item.title)
                choices[code] = item
            yield popup, choices
        finally:
            gui.DestroyMenu(popup)

    def select(self, item):
        if not item or not item.enabled:
            return
        if item.confirm:
            answer = gui.MessageBox(
                self.hwnd,
                "Leave No TX? Monitor permits local transmissions. Repeater also forwards packets.",
                "openHop Repeater",
                con.MB_YESNO | con.MB_ICONWARNING | con.MB_DEFBUTTON2,
            )
            if answer != con.IDYES:
                return
        self.submit(item.action)

    def _message(self, hwnd, message, wparam, lparam):
        if message == self.taskbar:
            self.presented = None
            self.update(self.status)
        elif message == self.activate or (
            message == self.callback and lparam == con.WM_LBUTTONDBLCLK
        ):
            self.submit("open")
        elif message == self.callback and lparam == con.WM_RBUTTONUP:
            with self.menu() as (popup, choices):
                gui.SetForegroundWindow(hwnd)
                code = gui.TrackPopupMenu(
                    popup,
                    con.TPM_RIGHTBUTTON | con.TPM_RETURNCMD,
                    *gui.GetCursorPos(),
                    0,
                    hwnd,
                    None,
                )
                gui.PostMessage(hwnd, con.WM_NULL, 0, 0)
                self.select(choices.get(code))
        elif message == con.WM_CLOSE:
            self.submit("exit")
        elif message == con.WM_ENDSESSION and wparam:
            self.closed = True
        else:
            return gui.DefWindowProc(hwnd, message, wparam, lparam)
        return 0

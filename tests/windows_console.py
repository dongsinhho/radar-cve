"""Exercise the interactive binary under cmd.exe in a private Windows console."""
import ctypes as ct
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import traceback


def exercise(vt):
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.GetStdHandle.restype = ct.c_void_p
    stdin = ct.c_void_p(kernel.GetStdHandle(-10))
    stdout = ct.c_void_p(kernel.GetStdHandle(-11))

    def check(ok):
        if not ok:
            raise ct.WinError(ct.get_last_error())

    def mode():
        value = ct.c_uint()
        check(kernel.GetConsoleMode(stdin, ct.byref(value)))
        return value.value

    def wait_for(token):
        end = time.monotonic() + 5
        text = ct.create_unicode_buffer(4096)
        n = ct.c_uint()
        while time.monotonic() < end:
            check(kernel.ReadConsoleOutputCharacterW(stdout, text, len(text), 0, ct.byref(n)))
            if token in text[:n.value]:
                return
            if proc.poll() is not None:
                break
            time.sleep(0.03)
        raise AssertionError(f"Expected {token!r}, got {text[:240]!r}")

    def press(vk, char=0, modifiers=0):
        # INPUT_RECORD containing a KEY_EVENT_RECORD for key down and up.
        scan = ct.windll.user32.MapVirtualKeyW(vk, 0)
        records = b"".join(
            struct.pack("<H2xiHHHHI", 1, down, 1, vk, scan, char, modifiers)
            for down in (1, 0)
        )
        n = ct.c_uint()
        check(kernel.WriteConsoleInputW(stdin, records, 2, ct.byref(n)))
        assert n.value == 2

    # cmd itself clears mouse input on exit. Start with it off so we can
    # compare the whole mode word after the process returns.
    quick_edit, extended, vt_input, mouse = 0x40, 0x80, 0x200, 0x10
    original = (mode() | extended | quick_edit) & ~(mouse | vt_input)
    if vt:
        original |= vt_input
    check(kernel.SetConsoleMode(stdin, original))
    proc = subprocess.Popen(
        ["cmd.exe", "/d", "/c", r".\radar-cve.exe", "scan", ".", "--preview", "-i"]
    )
    try:
        wait_for("[+]")
        press(13, 13)
        wait_for("[-]")
        press(40)  # Down
        wait_for(">   |-- npm:lodash")
        assert not mode() & (quick_edit | vt_input)
        for char in "lod":
            press(ord(char.upper()), ord(char))
        wait_for("Search: lod")
        press(13, 13)
        wait_for("Package details")
        press(27, 27)
        wait_for("Search: lod")
        press(67, 3, 8)  # Ctrl+C
        assert proc.wait(timeout=5) == 0
        wait_for("1 eligible package")
        assert mode() == original, (mode(), original)
    finally:
        if proc.poll() is None:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)


if __name__ == "__main__":
    if sys.argv[1] == "--child":
        try:
            exercise(sys.argv[2] == "vt")
        except Exception:
            Path("failure.txt").write_text(traceback.format_exc(), encoding="utf-8")
            sys.exit(1)
    else:
        startup = subprocess.STARTUPINFO()
        startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = subprocess.SW_HIDE
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copyfile(sys.argv[1], root / "radar-cve.exe")
            (root / "package-lock.json").write_text(
                '{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20",'
                '"resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}',
                encoding="utf-8",
            )
            for case in ("vt", "native"):
                result = subprocess.run(
                    [sys.executable, str(Path(__file__).resolve()), "--child", case],
                    cwd=root, creationflags=subprocess.CREATE_NEW_CONSOLE,
                    startupinfo=startup, timeout=30,
                )
                if result.returncode:
                    raise AssertionError((root / "failure.txt").read_text(encoding="utf-8"))
                print(f"cmd.exe ({case} input): navigation, search, exit and mode restoration passed")

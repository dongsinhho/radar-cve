use std::{io, os::windows::io::AsRawHandle};
use windows_sys::Win32::{
    Foundation::HANDLE,
    System::Console::{
        ENABLE_ECHO_INPUT, ENABLE_EXTENDED_FLAGS, ENABLE_LINE_INPUT, ENABLE_MOUSE_INPUT,
        ENABLE_PROCESSED_INPUT, ENABLE_QUICK_EDIT_MODE, ENABLE_VIRTUAL_TERMINAL_INPUT,
        ENABLE_WINDOW_INPUT, GetConsoleMode, SetConsoleMode,
    },
};

/// Keep the calling shell's console settings intact, even on a failed redraw.
pub(super) struct ConsoleInput {
    handle: HANDLE,
    original: u32,
}

impl ConsoleInput {
    pub(super) fn enter() -> io::Result<Self> {
        let handle = io::stdin().as_raw_handle();
        let mut original = 0;
        // SAFETY: stdin is process-owned and original is writable for the call.
        if unsafe { GetConsoleMode(handle, &mut original) } == 0 {
            return Err(io::Error::last_os_error());
        }

        // Crossterm reads native key records. VT input turns arrows into escape
        // sequences, and QuickEdit can suspend the console during selection.
        let disabled = ENABLE_LINE_INPUT
            | ENABLE_ECHO_INPUT
            | ENABLE_PROCESSED_INPUT
            | ENABLE_VIRTUAL_TERMINAL_INPUT
            | ENABLE_QUICK_EDIT_MODE
            | ENABLE_MOUSE_INPUT;
        let mode = (original & !disabled) | ENABLE_EXTENDED_FLAGS | ENABLE_WINDOW_INPUT;
        // SAFETY: the console handle above remains open for the entire scan.
        if unsafe { SetConsoleMode(handle, mode) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle, original })
    }
}

impl Drop for ConsoleInput {
    fn drop(&mut self) {
        // SAFETY: this guard only borrows the process's standard input handle.
        unsafe { SetConsoleMode(self.handle, self.original) };
    }
}

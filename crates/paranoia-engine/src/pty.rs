//! Cross-platform native PTY bridge for `paranoia-engine --pty`.
//!
//! Uses Windows ConPTY (`CreatePseudoConsole` via `windows-sys`) on Windows and POSIX PTYs
//! (`posix_openpt` via `libc`) on Linux/macOS — zero extra dependencies and zero popup windows.
//!
//! Line-delimited JSON protocol on stdio:
//! - stdin:  `{"op":"input","data":"..."}` | `{"op":"resize","cols":100,"rows":30}` | `{"op":"kill"}`
//! - stdout: `{"ev":"data","data":"..."}`  | `{"ev":"exit","code":0}`               | `{"ev":"error","message":"..."}`

use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum PtyCommand {
    Input { data: String },
    Resize { cols: u16, rows: u16 },
    Kill,
}

pub struct PtyConfig {
    pub cols: u16,
    pub rows: u16,
    pub cwd: Option<String>,
    pub program: String,
    pub args: Vec<String>,
}

/// Parses `--pty [--cols N] [--rows N] [--cwd DIR] -- <program> [args...]`.
pub fn parse_args(args: &[String]) -> Result<PtyConfig, String> {
    let mut cols: u16 = 100;
    let mut rows: u16 = 28;
    let mut cwd: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cols" => {
                i += 1;
                cols = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(100).clamp(20, 400);
            }
            "--rows" => {
                i += 1;
                rows = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(28).clamp(5, 200);
            }
            "--cwd" => {
                i += 1;
                cwd = args.get(i).cloned();
            }
            "--" => {
                i += 1;
                break;
            }
            other if !other.starts_with('-') => break,
            _ => {}
        }
        i += 1;
    }
    let program = args.get(i).ok_or_else(|| "missing program after --pty".to_string())?.clone();
    let rest = if i + 1 < args.len() { args[i + 1..].to_vec() } else { Vec::new() };
    Ok(PtyConfig { cols, rows, cwd, program, args: rest })
}

fn emit(out: &Arc<Mutex<io::Stdout>>, val: serde_json::Value) {
    if let Ok(mut guard) = out.lock() {
        let _ = serde_json::to_writer(&mut *guard, &val);
        let _ = guard.write_all(b"\n");
        let _ = guard.flush();
    }
}

/// Decodes valid UTF-8 chunks while carrying over an incomplete trailing multibyte sequence.
fn decode_utf8_stream(pending: &mut Vec<u8>, chunk: &[u8]) -> String {
    pending.extend_from_slice(chunk);
    let mut out = String::new();
    loop {
        match std::str::from_utf8(pending) {
            Ok(s) => {
                out.push_str(s);
                pending.clear();
                break;
            }
            Err(e) => {
                let valid = e.valid_up_to();
                if valid > 0 {
                    // SAFETY: `valid_up_to()` guarantees the prefix is valid UTF-8.
                    out.push_str(std::str::from_utf8(&pending[..valid]).unwrap_or(""));
                }
                match e.error_len() {
                    Some(bad_len) => {
                        out.push('\u{FFFD}');
                        pending.drain(..valid + bad_len);
                    }
                    None => {
                        pending.drain(..valid);
                        break;
                    }
                }
            }
        }
    }
    out
}

pub fn run(args: &[String]) {
    let out = Arc::new(Mutex::new(io::stdout()));
    let cfg = match parse_args(args) {
        Ok(c) => c,
        Err(e) => {
            emit(&out, json!({ "ev": "error", "message": e }));
            emit(&out, json!({ "ev": "exit", "code": 1 }));
            return;
        }
    };
    if let Err(e) = run_platform(cfg, &out) {
        emit(&out, json!({ "ev": "error", "message": e }));
        emit(&out, json!({ "ev": "exit", "code": 1 }));
    }
}

#[cfg(windows)]
fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..backslashes * 2 + 1 {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn run_platform(cfg: PtyConfig, out: &Arc<Mutex<io::Stdout>>) -> Result<(), String> {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::Read;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE, INVALID_HANDLE_VALUE, S_OK};
    use windows_sys::Win32::System::Console::{ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON};
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject, EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    let mut pty_in_read: HANDLE = INVALID_HANDLE_VALUE;
    let mut pty_in_write: HANDLE = INVALID_HANDLE_VALUE;
    let mut pty_out_read: HANDLE = INVALID_HANDLE_VALUE;
    let mut pty_out_write: HANDLE = INVALID_HANDLE_VALUE;

    // SAFETY: `CreatePipe` writes valid pipe handles into the two out-pointers on success.
    let ok1 = unsafe { CreatePipe(&mut pty_in_read, &mut pty_in_write, ptr::null(), 0) };
    // SAFETY: Same as above for the PTY output pipe.
    let ok2 = unsafe { CreatePipe(&mut pty_out_read, &mut pty_out_write, ptr::null(), 0) };
    if ok1 == 0 || ok2 == 0 {
        return Err("CreatePipe failed".into());
    }

    let size = COORD { X: cfg.cols as i16, Y: cfg.rows as i16 };
    let mut hpcon: HPCON = 0;
    // SAFETY: Valid read/write pipe handles are passed to `CreatePseudoConsole`.
    let hr = unsafe { CreatePseudoConsole(size, pty_in_read, pty_out_write, 0, &mut hpcon) };
    if hr != S_OK {
        // SAFETY: Closing handles created by `CreatePipe`.
        unsafe {
            CloseHandle(pty_in_read);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            CloseHandle(pty_out_write);
        }
        return Err(format!("CreatePseudoConsole failed (0x{hr:08x})"));
    }

    // Attribute list attaching `hpcon` to the child process.
    let mut attr_size: usize = 0;
    // SAFETY: Querying required byte size for a 1-attribute list.
    unsafe {
        InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
    }
    let mut attr_buf = vec![0u8; attr_size.max(64)];
    let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    // SAFETY: `attr_buf` is allocated to at least `attr_size` bytes.
    if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
        // SAFETY: Clean up handles on init error.
        unsafe {
            ClosePseudoConsole(hpcon);
            CloseHandle(pty_in_read);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            CloseHandle(pty_out_write);
        }
        return Err("InitializeProcThreadAttributeList failed".into());
    }
    // SAFETY: `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` takes `hpcon` directly as its pointer value.
    let updated = unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpcon as *const c_void,
            size_of::<HPCON>(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if updated == 0 {
        // SAFETY: Clean up attribute list and handles.
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
            ClosePseudoConsole(hpcon);
            CloseHandle(pty_in_read);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            CloseHandle(pty_out_write);
        }
        return Err("UpdateProcThreadAttribute failed".into());
    }

    // Build Windows command line: quote program + args.
    let mut cmdline_str = quote_win_arg(&cfg.program);
    for a in &cfg.args {
        cmdline_str.push(' ');
        cmdline_str.push_str(&quote_win_arg(a));
    }
    let mut cmdline_w = to_wide(&cmdline_str);
    let cwd_w = cfg.cwd.as_deref().map(to_wide);

    // SAFETY: Zero-initialized `STARTUPINFOEXW` and `PROCESS_INFORMATION` are valid Win32 PODs.
    let mut si: STARTUPINFOEXW = unsafe { zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    // Prevent the child from inheriting the parent's redirected JSON-RPC stdio pipes so ConPTY owns stdio.
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.lpAttributeList = attr_list;
    // SAFETY: Zero-initialized `PROCESS_INFORMATION`.
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

    // SAFETY: All pointers (`cmdline_w`, `cwd_w`, `si`, `pi`) are valid and null-terminated for the call.
    let created = unsafe {
        CreateProcessW(
            ptr::null(),
            cmdline_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            FALSE,
            EXTENDED_STARTUPINFO_PRESENT,
            ptr::null(),
            cwd_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            &si.StartupInfo,
            &mut pi,
        )
    };

    // SAFETY: Attribute list and child-side pipe ends are no longer needed after `CreateProcessW`.
    unsafe {
        DeleteProcThreadAttributeList(attr_list);
        CloseHandle(pty_in_read);
        CloseHandle(pty_out_write);
    }

    if created == 0 {
        // SAFETY: Clean up remaining handles on spawn failure.
        unsafe {
            ClosePseudoConsole(hpcon);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
        }
        return Err(format!("Failed to start `{}` inside ConPTY", cfg.program));
    }

    // SAFETY: Close unused primary thread handle immediately.
    unsafe {
        CloseHandle(pi.hThread);
    }

    // SAFETY: `pty_out_read` is a valid, exclusively owned Win32 pipe handle; `File` closes it on drop.
    let mut out_reader = unsafe { File::from_raw_handle(pty_out_read as RawHandle) };
    let out_for_reader = Arc::clone(out);
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut pending = Vec::new();
        loop {
            match out_reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let text = decode_utf8_stream(&mut pending, &buf[..n]);
                    if !text.is_empty() {
                        emit(&out_for_reader, json!({ "ev": "data", "data": text }));
                    }
                }
            }
        }
        if !pending.is_empty() {
            emit(&out_for_reader, json!({ "ev": "data", "data": String::from_utf8_lossy(&pending).into_owned() }));
        }
    });

    // SAFETY: `pty_in_write` is a valid, exclusively owned Win32 pipe handle; `File` closes it when dropped.
    let in_writer = Arc::new(Mutex::new(Some(unsafe { File::from_raw_handle(pty_in_write as RawHandle) })));
    let in_writer_for_input = Arc::clone(&in_writer);
    let done = Arc::new(AtomicBool::new(false));
    let done_for_input = Arc::clone(&done);
    let proc_raw = pi.hProcess as usize;
    let hpcon_raw = hpcon as usize;
    let _input_thread = std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if done_for_input.load(Ordering::Relaxed) {
                break;
            }
            let Ok(cmd) = serde_json::from_str::<PtyCommand>(&line) else {
                continue;
            };
            match cmd {
                PtyCommand::Input { data } => {
                    if let Ok(mut guard) = in_writer_for_input.lock() {
                        if let Some(ref mut f) = *guard {
                            let _ = f.write_all(data.as_bytes());
                            let _ = f.flush();
                        }
                    }
                }
                PtyCommand::Resize { cols, rows } => {
                    let sz = COORD { X: cols.clamp(20, 400) as i16, Y: rows.clamp(5, 200) as i16 };
                    // SAFETY: `hpcon_raw` is valid while child is running.
                    unsafe {
                        ResizePseudoConsole(hpcon_raw as HPCON, sz);
                    }
                }
                PtyCommand::Kill => {
                    // SAFETY: Terminating the child process we spawned.
                    unsafe {
                        TerminateProcess(proc_raw as HANDLE, 1);
                    }
                    break;
                }
            }
        }
    });

    // Wait for child process to exit.
    // SAFETY: `pi.hProcess` is a valid process handle.
    unsafe {
        WaitForSingleObject(pi.hProcess, INFINITE);
    }
    let mut exit_code: u32 = 0;
    // SAFETY: `pi.hProcess` has exited.
    unsafe {
        GetExitCodeProcess(pi.hProcess, &mut exit_code);
    }
    done.store(true, Ordering::Relaxed);
    if let Ok(mut guard) = in_writer.lock() {
        let _ = guard.take();
    }

    // Closing the pseudo console flushes remaining ConPTY output and delivers EOF to `reader`.
    // SAFETY: Child exited; closing pseudo console and process handle in order.
    unsafe {
        ClosePseudoConsole(hpcon);
        CloseHandle(pi.hProcess);
    }
    let _ = reader.join();
    emit(out, json!({ "ev": "exit", "code": exit_code as i32 }));
    Ok(())
}

#[cfg(unix)]
fn run_platform(cfg: PtyConfig, out: &Arc<Mutex<io::Stdout>>) -> Result<(), String> {
    use std::ffi::{CStr, CString};
    use std::sync::atomic::{AtomicBool, Ordering};

    // SAFETY: Standard POSIX PTY master allocation.
    let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if master < 0 {
        return Err("posix_openpt failed".into());
    }
    // SAFETY: `master` is a valid PTY master fd.
    if unsafe { libc::grantpt(master) } != 0 || unsafe { libc::unlockpt(master) } != 0 {
        // SAFETY: Closing valid master fd on error.
        unsafe { libc::close(master) };
        return Err("grantpt/unlockpt failed".into());
    }
    // SAFETY: `ptsname` returns a pointer to the slave device path for `master`.
    let slave_ptr = unsafe { libc::ptsname(master) };
    if slave_ptr.is_null() {
        // SAFETY: Closing valid master fd on error.
        unsafe { libc::close(master) };
        return Err("ptsname failed".into());
    }
    // SAFETY: `slave_ptr` is a valid NUL-terminated path returned by `ptsname`.
    let slave_path = unsafe { CStr::from_ptr(slave_ptr) }.to_owned();
    // SAFETY: Opening slave PTY device.
    let slave = unsafe { libc::open(slave_path.as_ptr(), libc::O_RDWR) };
    if slave < 0 {
        // SAFETY: Closing valid master fd on error.
        unsafe { libc::close(master) };
        return Err("open slave pty failed".into());
    }

    let ws = libc::winsize { ws_row: cfg.rows, ws_col: cfg.cols, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: Setting initial PTY window size.
    unsafe {
        libc::ioctl(master, libc::TIOCSWINSZ as _, &ws);
    }

    let c_prog = CString::new(cfg.program.as_str()).map_err(|_| "invalid program name")?;
    let mut c_args: Vec<CString> = Vec::with_capacity(cfg.args.len() + 1);
    c_args.push(c_prog.clone());
    for a in &cfg.args {
        c_args.push(CString::new(a.as_str()).map_err(|_| "invalid arg")?);
    }
    let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());
    let c_cwd = cfg.cwd.as_deref().and_then(|s| CString::new(s).ok());

    // SAFETY: Forking child process immediately before execvp; child only calls async-signal-safe syscalls.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        // SAFETY: Closing open PTY fds on fork failure.
        unsafe {
            libc::close(slave);
            libc::close(master);
        }
        return Err("fork failed".into());
    }
    if pid == 0 {
        // SAFETY: Child process attaches to slave PTY, sets cwd, and execs the target command.
        unsafe {
            libc::close(master);
            libc::setsid();
            libc::ioctl(slave, libc::TIOCSCTTY as _, 0);
            libc::dup2(slave, 0);
            libc::dup2(slave, 1);
            libc::dup2(slave, 2);
            if slave > 2 {
                libc::close(slave);
            }
            if let Some(ref dir) = c_cwd {
                libc::chdir(dir.as_ptr());
            }
            libc::execvp(c_prog.as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }
    }

    // SAFETY: Parent does not use slave fd.
    unsafe {
        libc::close(slave);
    }

    let out_for_reader = Arc::clone(out);
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut pending = Vec::new();
        loop {
            // SAFETY: Reading from valid PTY master fd.
            let n = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let text = decode_utf8_stream(&mut pending, &buf[..n as usize]);
            if !text.is_empty() {
                emit(&out_for_reader, json!({ "ev": "data", "data": text }));
            }
        }
        if !pending.is_empty() {
            emit(&out_for_reader, json!({ "ev": "data", "data": String::from_utf8_lossy(&pending).into_owned() }));
        }
    });

    let done = Arc::new(AtomicBool::new(false));
    let done_for_input = Arc::clone(&done);
    let _input_thread = std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if done_for_input.load(Ordering::Relaxed) {
                break;
            }
            let Ok(cmd) = serde_json::from_str::<PtyCommand>(&line) else {
                continue;
            };
            match cmd {
                PtyCommand::Input { data } => {
                    let bytes = data.as_bytes();
                    // SAFETY: Writing user keystrokes to valid master fd.
                    unsafe {
                        libc::write(master, bytes.as_ptr().cast(), bytes.len());
                    }
                }
                PtyCommand::Resize { cols, rows } => {
                    let ws = libc::winsize { ws_row: rows.clamp(5, 200), ws_col: cols.clamp(20, 400), ws_xpixel: 0, ws_ypixel: 0 };
                    // SAFETY: Resizing valid PTY master fd.
                    unsafe {
                        libc::ioctl(master, libc::TIOCSWINSZ as _, &ws);
                    }
                }
                PtyCommand::Kill => {
                    // SAFETY: Sending SIGTERM to the child we spawned.
                    unsafe {
                        libc::kill(pid, libc::SIGTERM);
                    }
                    break;
                }
            }
        }
    });

    let mut status: libc::c_int = 0;
    // SAFETY: Waiting for child pid.
    unsafe {
        libc::waitpid(pid, &mut status, 0);
    }
    done.store(true, Ordering::Relaxed);
    let _ = reader.join();
    // SAFETY: Closing master fd after child and reader exit.
    unsafe {
        libc::close(master);
    }
    let code = if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 1 };
    emit(out, json!({ "ev": "exit", "code": code }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pty_args_extracts_options_and_command() {
        let raw: Vec<String> =
            ["--cols", "120", "--rows", "36", "--cwd", "/tmp", "--", "bash", "-l"].into_iter().map(String::from).collect();
        let cfg = parse_args(&raw).unwrap();
        assert_eq!(cfg.cols, 120);
        assert_eq!(cfg.rows, 36);
        assert_eq!(cfg.cwd.as_deref(), Some("/tmp"));
        assert_eq!(cfg.program, "bash");
        assert_eq!(cfg.args, vec!["-l"]);
    }

    #[test]
    fn utf8_stream_carries_over_split_ukrainian_char() {
        let word = "Привіт".as_bytes();
        let mut pending = Vec::new();
        let a = decode_utf8_stream(&mut pending, &word[..3]); // splits 2nd 2-byte char
        let b = decode_utf8_stream(&mut pending, &word[3..]);
        assert_eq!(format!("{a}{b}"), "Привіт");
        assert!(pending.is_empty());
    }
}

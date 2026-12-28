//! A small Windows user-mode debugger for x64 and 32-bit (WOW64) programs (IDA's local debugger).
//!
//! The Win32 debug API requires `WaitForDebugEvent` to be called from the thread
//! that created the debuggee, so the whole session lives on one worker thread
//! that receives commands over a channel. All addresses exchanged with the UI
//! are *static* virtual addresses of the analyzed image; the worker translates
//! them using the runtime image base (ASLR).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP, HANDLE, NTSTATUS,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    ContinueDebugEvent, DebugBreakProcess, FlushInstructionCache, GetThreadContext, ReadProcessMemory, SetThreadContext, WaitForDebugEvent,
    Wow64GetThreadContext, Wow64SetThreadContext, WriteProcessMemory, CONTEXT, CONTEXT_ALL_AMD64, CREATE_PROCESS_DEBUG_EVENT,
    CREATE_THREAD_DEBUG_EVENT, DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    OUTPUT_DEBUG_STRING_EVENT, WOW64_CONTEXT, WOW64_CONTEXT_ALL,
};
use windows_sys::Win32::System::Threading::{CreateProcessW, TerminateProcess, DEBUG_ONLY_THIS_PROCESS, PROCESS_INFORMATION, STARTUPINFOW};

/// A debugged console program gets a window of its own. Under test it gets a console without a window,
/// so running the tests does not fill the desktop with terminals.
#[cfg(not(test))]
const CONSOLE_FLAG: u32 = windows_sys::Win32::System::Threading::CREATE_NEW_CONSOLE;
#[cfg(test)]
const CONSOLE_FLAG: u32 = windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const TRAP_FLAG: u32 = 0x100;
/// Exception codes a 32-bit (WOW64) debuggee raises for `int3` and the trap flag.
const WX86_BREAKPOINT: NTSTATUS = 0x4000_001F;
const WX86_SINGLE_STEP: NTSTATUS = 0x4000_001E;

/// A thread's registers, native x64 or the 32-bit view of a WOW64 process.
enum Regs {
    X64(Box<CONTEXT>),
    X86(Box<WOW64_CONTEXT>),
}

impl Regs {
    fn pc(&self) -> u64 {
        match self {
            Regs::X64(c) => c.Rip,
            Regs::X86(c) => u64::from(c.Eip),
        }
    }
    fn sp(&self) -> u64 {
        match self {
            Regs::X64(c) => c.Rsp,
            Regs::X86(c) => u64::from(c.Esp),
        }
    }
    fn set_pc(&mut self, pc: u64) {
        match self {
            Regs::X64(c) => c.Rip = pc,
            Regs::X86(c) => c.Eip = pc as u32,
        }
    }
    fn set_trap_flag(&mut self) {
        match self {
            Regs::X64(c) => c.EFlags |= TRAP_FLAG,
            Regs::X86(c) => c.EFlags |= TRAP_FLAG,
        }
    }
    /// Pointer size in bytes.
    fn word(&self) -> usize {
        match self {
            Regs::X64(_) => 8,
            Regs::X86(_) => 4,
        }
    }
    fn list(&self) -> Vec<(String, u64)> {
        let named = |v: &[(&str, u64)]| v.iter().map(|(n, x)| (n.to_string(), *x)).collect();
        match self {
            Regs::X64(c) => named(&[
                ("rax", c.Rax),
                ("rbx", c.Rbx),
                ("rcx", c.Rcx),
                ("rdx", c.Rdx),
                ("rsi", c.Rsi),
                ("rdi", c.Rdi),
                ("rbp", c.Rbp),
                ("rsp", c.Rsp),
                ("r8", c.R8),
                ("r9", c.R9),
                ("r10", c.R10),
                ("r11", c.R11),
                ("r12", c.R12),
                ("r13", c.R13),
                ("r14", c.R14),
                ("r15", c.R15),
                ("rip", c.Rip),
                ("rflags", c.EFlags as u64),
            ]),
            Regs::X86(c) => named(&[
                ("eax", c.Eax.into()),
                ("ebx", c.Ebx.into()),
                ("ecx", c.Ecx.into()),
                ("edx", c.Edx.into()),
                ("esi", c.Esi.into()),
                ("edi", c.Edi.into()),
                ("ebp", c.Ebp.into()),
                ("esp", c.Esp.into()),
                ("eip", c.Eip.into()),
                ("eflags", c.EFlags.into()),
            ]),
        }
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Snapshot {
    /// idle, running, paused, exited
    pub state: String,
    pub reason: String,
    /// Static VA of the instruction pointer when it lies in the main image.
    pub pc: Option<u64>,
    pub pc_runtime: u64,
    pub base: u64,
    pub regs: Vec<(String, u64)>,
    /// (static or runtime address, value) for 16 stack slots.
    pub stack: Vec<(u64, u64)>,
    pub breakpoints: Vec<u64>,
    pub log: Vec<String>,
    pub exit_code: Option<u32>,
}

enum Cmd {
    Continue,
    StepInto,
    StepOver,
    RunTo(u64),
    Pause,
    Stop,
    SetBp(u64),
    ClearBp(u64),
    Read(u64, usize, Sender<Result<Vec<u8>, String>>),
}

pub struct Debugger {
    tx: Sender<Cmd>,
    shared: Arc<Mutex<Snapshot>>,
}

pub struct StartArgs {
    pub path: String,
    pub cmdline: String,
    pub image_base: u64,
    pub entry: u64,
    pub breakpoints: Vec<u64>,
    pub break_on_entry: bool,
    pub image_size: u64,
    /// A 32-bit program (runs under WOW64 on 64-bit Windows).
    pub wow64: bool,
}

impl Debugger {
    pub fn start(args: StartArgs) -> Result<Debugger, String> {
        let shared = Arc::new(Mutex::new(Snapshot { state: "running".into(), reason: "Starting…".into(), ..Default::default() }));
        let (tx, rx) = channel();
        let (ready_tx, ready_rx) = channel::<Result<(), String>>();
        let sh = shared.clone();
        std::thread::Builder::new()
            .name("paranoia-debugger".into())
            .spawn(move || {
                let mut w = match Worker::launch(&args, sh) {
                    Ok(w) => {
                        let _ = ready_tx.send(Ok(()));
                        w
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                w.run(rx, &args);
            })
            .map_err(|e| e.to_string())?;
        ready_rx.recv().map_err(|e| e.to_string())??;
        Ok(Debugger { tx, shared })
    }

    pub fn snapshot(&self) -> Snapshot {
        let mut s = self.shared.lock().unwrap();
        let snap = s.clone();
        s.log.clear(); // the log is delivered once
        snap
    }

    pub fn command(&self, name: &str, va: Option<u64>) -> Result<(), String> {
        let cmd = match name {
            "continue" => Cmd::Continue,
            "step_into" => Cmd::StepInto,
            "step_over" => Cmd::StepOver,
            "run_to" => Cmd::RunTo(va.ok_or("missing address")?),
            "pause" => Cmd::Pause,
            "stop" => Cmd::Stop,
            "set_bp" => Cmd::SetBp(va.ok_or("missing address")?),
            "clear_bp" => Cmd::ClearBp(va.ok_or("missing address")?),
            other => return Err(format!("unknown debugger command `{other}`")),
        };
        if matches!(cmd, Cmd::Continue | Cmd::StepInto | Cmd::StepOver | Cmd::RunTo(_)) {
            // Report "running" right away so a poll racing the worker never sees the old stop.
            let mut sh = self.shared.lock().unwrap();
            if sh.state == "paused" {
                sh.state = "running".into();
                sh.reason = String::new();
            }
        }
        self.tx.send(cmd).map_err(|_| "the debug session has ended".to_string())
    }

    pub fn read(&self, va: u64, len: usize) -> Result<Vec<u8>, String> {
        let (t, r) = channel();
        self.tx.send(Cmd::Read(va, len.min(1 << 20), t)).map_err(|_| "the debug session has ended".to_string())?;
        r.recv_timeout(Duration::from_secs(5)).map_err(|_| "debugger did not answer".to_string())?
    }
}

impl Drop for Debugger {
    fn drop(&mut self) {
        let _ = self.tx.send(Cmd::Stop);
    }
}

struct Worker {
    shared: Arc<Mutex<Snapshot>>,
    process: HANDLE,
    pid: u32,
    main_tid: u32,
    threads: HashMap<u32, HANDLE>,
    /// runtime - static
    delta: i64,
    image_size_hint: u64,
    /// Static VA -> original byte, for armed user breakpoints.
    user_bps: BTreeMap<u64, Option<u8>>,
    /// One-shot breakpoints (entry, run-to, step-over), static VA -> original byte.
    temp_bps: BTreeMap<u64, u8>,
    /// Breakpoint to re-arm after single-stepping off it.
    rearm: Option<u64>,
    /// User breakpoints taken out of the code; a hit already on its way may still arrive.
    removed: BTreeSet<u64>,
    /// The process has been created, so `delta` is known (it is 0 at the preferred base).
    image_known: bool,
    stepping: bool,
    seen_system_bp: bool,
    /// A WOW64 process raises a second loader breakpoint from its 32-bit side.
    seen_wx86_bp: bool,
    wow64: bool,
    /// Where the debuggee is stopped: (thread that raised the event, thread shown and stepped,
    /// continue status). They differ after "pause", which arrives on a thread made for it.
    stopped: Option<(u32, u32, NTSTATUS)>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

impl Worker {
    fn launch(args: &StartArgs, shared: Arc<Mutex<Snapshot>>) -> Result<Worker, String> {
        let app = wide(&args.path);
        let mut cmd = wide(&format!("\"{}\" {}", args.path, args.cmdline));
        let dir = std::path::Path::new(&args.path).parent().map(|p| wide(&p.to_string_lossy()));
        // SAFETY: STARTUPINFOW is plain C data; all zeros is its documented starting state.
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        // SAFETY: PROCESS_INFORMATION is plain C data that CreateProcessW fills in.
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `app`, `cmd` and `dir` are NUL-terminated UTF-16 buffers that outlive the call, `cmd` is
        // mutable as the API requires, and `si` / `pi` are valid for the call.
        let ok = unsafe {
            CreateProcessW(
                app.as_ptr(),
                cmd.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DEBUG_ONLY_THIS_PROCESS | CONSOLE_FLAG,
                std::ptr::null(),
                dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(format!("CreateProcess failed: {}", std::io::Error::last_os_error()));
        }
        let mut user_bps = BTreeMap::new();
        for b in &args.breakpoints {
            user_bps.insert(*b, None);
        }
        Ok(Worker {
            shared,
            process: pi.hProcess,
            pid: pi.dwProcessId,
            main_tid: pi.dwThreadId,
            threads: HashMap::from([(pi.dwThreadId, pi.hThread)]),
            delta: 0,
            image_size_hint: args.image_size.max(0x1000),
            user_bps,
            temp_bps: BTreeMap::new(),
            rearm: None,
            removed: BTreeSet::new(),
            image_known: false,
            stepping: false,
            seen_system_bp: false,
            seen_wx86_bp: false,
            wow64: args.wow64,
            stopped: None,
        })
    }

    fn log(&self, s: impl Into<String>) {
        let mut sh = self.shared.lock().unwrap();
        if sh.log.len() < 2000 {
            sh.log.push(s.into());
        }
    }

    fn rt(&self, va: u64) -> u64 {
        (va as i64).wrapping_add(self.delta) as u64
    }

    fn to_static(&self, rt: u64) -> Option<u64> {
        let s = (rt as i64).wrapping_sub(self.delta) as u64;
        let base = self.shared.lock().unwrap().base;
        (rt >= base && rt < base.saturating_add(self.image_size_hint)).then_some(s)
    }

    fn read_mem(&self, rt: u64, len: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let mut n = 0usize;
        // SAFETY: `buf` has room for `len` bytes and `n` is a valid out-pointer. The remote address is only
        // read through the OS, which checks it.
        let ok = unsafe { ReadProcessMemory(self.process, rt as *const _, buf.as_mut_ptr() as *mut _, len, &mut n) };
        (ok != 0).then(|| {
            buf.truncate(n);
            buf
        })
    }

    fn write_byte(&self, rt: u64, b: u8) -> bool {
        let mut n = 0usize;
        // SAFETY: Writes one byte from a local variable; the OS checks the remote address.
        let ok = unsafe { WriteProcessMemory(self.process, rt as *const _, &b as *const u8 as *const _, 1, &mut n) };
        // SAFETY: Flushes the debuggee's instruction cache for one byte; no local memory is involved.
        unsafe { FlushInstructionCache(self.process, rt as *const _, 1) };
        ok != 0
    }

    /// The program's own byte under a breakpoint of ours at `va`, if we have one there.
    fn original(&self, va: u64) -> Option<u8> {
        self.user_bps.get(&va).copied().flatten().or_else(|| self.temp_bps.get(&va).copied())
    }

    /// Writes int3 at a static VA; returns the byte it covers. Where a breakpoint of ours is
    /// already, the byte comes from its record: read from memory, the int3 would be taken for the
    /// program's code and written back over it later.
    fn arm(&self, va: u64) -> Option<u8> {
        let rt = self.rt(va);
        let orig = match self.original(va) {
            Some(o) => o,
            None => *self.read_mem(rt, 1)?.first()?,
        };
        self.write_byte(rt, 0xcc).then_some(orig)
    }

    /// Plants a one-shot breakpoint: entry point, "run to", "step over".
    fn arm_temp(&mut self, va: u64) {
        match self.arm(va) {
            Some(b) => {
                self.temp_bps.insert(va, b);
            }
            None => self.log(format!("could not set breakpoint at {va:#x}")),
        }
    }

    fn arm_all(&mut self) {
        let keys: Vec<u64> = self.user_bps.iter().filter(|(_, o)| o.is_none()).map(|(k, _)| *k).collect();
        for k in keys {
            if let Some(b) = self.arm(k) {
                self.user_bps.insert(k, Some(b));
            } else {
                self.log(format!("could not set breakpoint at {k:#x}"));
            }
        }
    }

    fn context(&self, tid: u32) -> Option<Regs> {
        let h = *self.threads.get(&tid)?;
        if self.wow64 {
            // SAFETY: WOW64_CONTEXT is plain data; zero is valid before ContextFlags is set.
            let mut ctx: Box<WOW64_CONTEXT> = Box::new(unsafe { std::mem::zeroed() });
            ctx.ContextFlags = WOW64_CONTEXT_ALL;
            // SAFETY: `h` is the handle the debug events gave us for this thread and `ctx` is an owned WOW64_CONTEXT.
            return (unsafe { Wow64GetThreadContext(h, &mut *ctx) } != 0).then_some(Regs::X86(ctx));
        }
        // SAFETY: CONTEXT is plain data; zero is valid before ContextFlags is set. The Box keeps the 16-byte
        // alignment the type declares.
        let mut ctx: Box<CONTEXT> = Box::new(unsafe { std::mem::zeroed() });
        ctx.ContextFlags = CONTEXT_ALL_AMD64;
        // SAFETY: `h` is the handle the debug events gave us for this thread and `ctx` is an owned, aligned CONTEXT.
        (unsafe { GetThreadContext(h, &mut *ctx) } != 0).then_some(Regs::X64(ctx))
    }

    fn set_context(&self, tid: u32, regs: &Regs) -> bool {
        let Some(h) = self.threads.get(&tid) else { return false };
        match regs {
            // SAFETY: `h` is our handle to the thread and `c` is a CONTEXT read from it earlier.
            Regs::X64(c) => unsafe { SetThreadContext(*h, &**c) != 0 },
            // SAFETY: `h` is our handle to the thread and `c` is a WOW64_CONTEXT read from it earlier.
            Regs::X86(c) => unsafe { Wow64SetThreadContext(*h, &**c) != 0 },
        }
    }

    /// The static address of the instruction `tid` runs next.
    fn current_va(&self, tid: u32) -> Option<u64> {
        self.context(tid).map(|c| (c.pc() as i64).wrapping_sub(self.delta) as u64)
    }

    fn pause(&mut self, event_tid: u32, tid: u32, reason: String, status: NTSTATUS) {
        self.stopped = Some((event_tid, tid, status));
        let ctx = self.context(tid);
        let mut sh_regs = Vec::new();
        let mut stack = Vec::new();
        let mut pc_rt = 0;
        if let Some(c) = &ctx {
            pc_rt = c.pc();
            sh_regs = c.list();
            let w = c.word();
            if let Some(mem) = self.read_mem(c.sp(), 16 * w) {
                for (i, ch) in mem.chunks_exact(w).enumerate() {
                    let v = if w == 8 {
                        u64::from_le_bytes(ch.try_into().unwrap())
                    } else {
                        u64::from(u32::from_le_bytes(ch.try_into().unwrap()))
                    };
                    stack.push((c.sp() + (i * w) as u64, v));
                }
            }
        }
        let pc = self.to_static(pc_rt);
        let mut sh = self.shared.lock().unwrap();
        sh.state = "paused".into();
        sh.reason = reason;
        sh.pc_runtime = pc_rt;
        sh.pc = pc;
        sh.regs = sh_regs;
        sh.stack = stack;
        sh.breakpoints = self.user_bps.keys().copied().collect();
    }

    fn resume(&mut self, step: bool) {
        let Some((event_tid, tid, status)) = self.stopped.take() else { return };
        // A breakpoint planted on the current instruction but not hit yet is stepped off too.
        if step && self.rearm.is_none() {
            self.rearm = self.current_va(tid).filter(|va| self.original(*va).is_some());
        }
        // "Run to" the current instruction plants a one-shot where we step off: take it out again.
        if let Some((va, orig)) = self.rearm.and_then(|va| Some((va, self.original(va)?))) {
            self.write_byte(self.rt(va), orig);
        }
        let need_tf = step || self.rearm.is_some();
        if need_tf {
            if let Some(mut c) = self.context(tid) {
                c.set_trap_flag();
                self.set_context(tid, &c);
            }
        }
        self.stepping = step;
        {
            let mut sh = self.shared.lock().unwrap();
            sh.state = "running".into();
            sh.reason = String::new();
        }
        // SAFETY: Plain Win32 call with the ids of the event we are stopped at; no pointers.
        unsafe { ContinueDebugEvent(self.pid, event_tid, status) };
    }

    fn handle_cmd(&mut self, cmd: Cmd) -> bool {
        match cmd {
            Cmd::Read(va, len, reply) => {
                let r = self.read_mem(self.rt(va), len).ok_or_else(|| format!("cannot read {va:#x}"));
                let _ = reply.send(r);
            }
            Cmd::SetBp(va) => {
                // Before the process exists, `arm_all` plants it at the creation event.
                let orig = if self.image_known { self.arm(va) } else { None };
                self.removed.remove(&va);
                self.user_bps.insert(va, orig);
                self.shared.lock().unwrap().breakpoints = self.user_bps.keys().copied().collect();
            }
            Cmd::ClearBp(va) => {
                if let Some(Some(orig)) = self.user_bps.remove(&va) {
                    // A one-shot on the same address keeps the int3 planted.
                    if !self.temp_bps.contains_key(&va) {
                        self.write_byte(self.rt(va), orig);
                        self.removed.insert(va);
                    }
                }
                if self.rearm == Some(va) {
                    self.rearm = None;
                }
                self.shared.lock().unwrap().breakpoints = self.user_bps.keys().copied().collect();
            }
            Cmd::Pause => {
                if self.stopped.is_none() {
                    // SAFETY: `self.process` is the debuggee's handle from CreateProcessW; no pointers.
                    unsafe { DebugBreakProcess(self.process) };
                }
            }
            Cmd::Stop => {
                // SAFETY: `self.process` is the debuggee's handle from CreateProcessW; no pointers.
                unsafe { TerminateProcess(self.process, 1) };
                if self.stopped.is_some() {
                    self.resume(false);
                }
            }
            Cmd::Continue => self.resume(false),
            Cmd::StepInto => self.resume(true),
            Cmd::RunTo(va) => {
                if self.stopped.is_some() {
                    self.arm_temp(va);
                    self.resume(false);
                }
            }
            Cmd::StepOver => {
                // Over a call: one-shot breakpoint after it; otherwise a single step.
                let Some((_, tid, _)) = self.stopped else { return true };
                let pc = self.context(tid).map(|c| c.pc());
                let here = self.current_va(tid).and_then(|va| Some((va, self.original(va)?)));
                let call_next = pc.and_then(|pc| {
                    let mut bytes = self.read_mem(pc, 16)?;
                    // Read through our own int3, or a call under it would not be seen.
                    if let (Some(first), Some((_, orig))) = (bytes.first_mut(), here) {
                        *first = orig;
                    }
                    let mut d = iced_x86::Decoder::with_ip(if self.wow64 { 32 } else { 64 }, &bytes, pc, iced_x86::DecoderOptions::NONE);
                    let i = d.decode();
                    matches!(i.flow_control(), iced_x86::FlowControl::Call | iced_x86::FlowControl::IndirectCall)
                        .then(|| pc + i.len() as u64)
                });
                match call_next.and_then(|n| self.to_static(n).or(Some((n as i64).wrapping_sub(self.delta) as u64))) {
                    Some(next) => {
                        self.arm_temp(next);
                        self.rearm = self.rearm.or(here.map(|(va, _)| va));
                        self.resume(false);
                    }
                    None => self.resume(true),
                }
            }
        }
        true
    }

    fn run(&mut self, rx: Receiver<Cmd>, args: &StartArgs) {
        // SAFETY: DEBUG_EVENT is plain data that WaitForDebugEvent overwrites.
        let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };
        loop {
            if self.stopped.is_some() {
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(cmd) => {
                        self.handle_cmd(cmd);
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        // SAFETY: `self.process` is the debuggee's handle from CreateProcessW; no pointers.
                        unsafe { TerminateProcess(self.process, 1) };
                        self.resume(false);
                    }
                }
                continue;
            }
            while let Ok(cmd) = rx.try_recv() {
                self.handle_cmd(cmd);
            }
            // SAFETY: `ev` is a valid DEBUG_EVENT for the call to fill in.
            if unsafe { WaitForDebugEvent(&mut ev, 50) } == 0 {
                continue;
            }
            let tid = ev.dwThreadId;
            let mut status = DBG_CONTINUE;
            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    // SAFETY: The event code says the union holds CreateProcessInfo.
                    let info = unsafe { ev.u.CreateProcessInfo };
                    let base = info.lpBaseOfImage as u64;
                    self.delta = base as i64 - args.image_base as i64;
                    self.image_known = true;
                    if !info.hFile.is_null() {
                        // SAFETY: The debugger owns this file handle (Win32 debugging contract) and closes it once.
                        unsafe { CloseHandle(info.hFile) };
                    }
                    self.shared.lock().unwrap().base = base;
                    self.log(format!("Process {} started, image at {base:#x}", self.pid));
                    self.arm_all();
                    if args.break_on_entry && args.entry != 0 {
                        self.arm_temp(args.entry);
                    }
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    // SAFETY: The event code says the union holds CreateThread.
                    let info = unsafe { ev.u.CreateThread };
                    self.threads.insert(tid, info.hThread);
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    self.threads.remove(&tid);
                }
                LOAD_DLL_DEBUG_EVENT => {
                    // SAFETY: The event code says the union holds LoadDll.
                    let info = unsafe { ev.u.LoadDll };
                    if !info.hFile.is_null() {
                        // SAFETY: The debugger owns this file handle (Win32 debugging contract) and closes it once.
                        unsafe { CloseHandle(info.hFile) };
                    }
                    self.log(format!("DLL loaded at {:#x}", info.lpBaseOfDll as u64));
                }
                OUTPUT_DEBUG_STRING_EVENT => {
                    // SAFETY: The event code says the union holds DebugString.
                    let info = unsafe { ev.u.DebugString };
                    let len = (info.nDebugStringLength as usize).min(4096);
                    if let Some(b) = self.read_mem(info.lpDebugStringData as u64, if info.fUnicode != 0 { len * 2 } else { len }) {
                        let s = if info.fUnicode != 0 {
                            String::from_utf16_lossy(&b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())
                        } else {
                            String::from_utf8_lossy(&b).into_owned()
                        };
                        self.log(format!("debug: {}", s.trim_end_matches(['\0', '\n', '\r'])));
                    }
                }
                EXCEPTION_DEBUG_EVENT => {
                    // SAFETY: The event code says the union holds Exception.
                    let info = unsafe { ev.u.Exception };
                    let code = info.ExceptionRecord.ExceptionCode;
                    let addr = info.ExceptionRecord.ExceptionAddress as u64;
                    let first = info.dwFirstChance != 0;
                    if code == EXCEPTION_BREAKPOINT || code == WX86_BREAKPOINT {
                        let sva = (addr as i64).wrapping_sub(self.delta) as u64;
                        let temp = self.temp_bps.remove(&sva);
                        let user = self.user_bps.get(&sva).copied().flatten();
                        if let Some(orig) = temp.or(user) {
                            // Our int3: put the byte back and re-execute the instruction.
                            self.write_byte(addr, orig);
                            if let Some(mut c) = self.context(tid) {
                                c.set_pc(addr);
                                self.set_context(tid, &c);
                            }
                            if user.is_some() {
                                self.rearm = Some(sva);
                            }
                            let why = if user.is_some() {
                                "Breakpoint"
                            } else if sva == args.entry {
                                "Entry point"
                            } else {
                                "Reached"
                            };
                            self.pause(tid, tid, why.into(), DBG_CONTINUE);
                            continue;
                        }
                        if self.removed.contains(&sva) && self.read_mem(addr, 1).is_some_and(|b| b != [0xcc]) {
                            // Our int3, cleared while this event was on its way: run the real instruction.
                            if let Some(mut c) = self.context(tid) {
                                c.set_pc(addr);
                                self.set_context(tid, &c);
                            }
                        } else if !self.seen_system_bp && code == EXCEPTION_BREAKPOINT {
                            // The loader's initial breakpoint: keep going to the entry point.
                            self.seen_system_bp = true;
                        } else if self.wow64 && !self.seen_wx86_bp && code == WX86_BREAKPOINT {
                            // ... and the one the 32-bit loader raises inside the WOW64 process.
                            self.seen_wx86_bp = true;
                        } else {
                            let t = if self.threads.contains_key(&self.main_tid) { self.main_tid } else { tid };
                            self.pause(tid, t, "Paused".into(), DBG_CONTINUE);
                            continue;
                        }
                    } else if code == EXCEPTION_SINGLE_STEP || code == WX86_SINGLE_STEP {
                        if let Some(va) = self.rearm.take() {
                            if self.original(va).is_some() {
                                self.arm(va);
                            }
                        }
                        if self.stepping {
                            self.stepping = false;
                            self.pause(tid, tid, "Step".into(), DBG_CONTINUE);
                            continue;
                        }
                    } else {
                        let name = match code as u32 {
                            0xC000_0005 => "access violation",
                            0xC000_0094 => "integer divide by zero",
                            0xC000_001D => "illegal instruction",
                            0xC000_00FD => "stack overflow",
                            0xE06D_7363 => "C++ exception",
                            _ => "exception",
                        };
                        status = DBG_EXCEPTION_NOT_HANDLED;
                        if first {
                            let why = format!("{name} {:#010x} at {addr:#x} (first chance)", code as u32);
                            self.pause(tid, tid, why, DBG_EXCEPTION_NOT_HANDLED);
                            continue;
                        }
                        self.log(format!("{name} {:#010x} at {addr:#x} (second chance)", code as u32));
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    // SAFETY: The event code says the union holds ExitProcess.
                    let code = unsafe { ev.u.ExitProcess.dwExitCode };
                    // SAFETY: Plain Win32 call with the ids of the event we are stopped at; no pointers.
                    unsafe { ContinueDebugEvent(self.pid, tid, DBG_CONTINUE) };
                    let mut sh = self.shared.lock().unwrap();
                    sh.state = "exited".into();
                    sh.reason = format!("Process exited with code {code:#x}");
                    sh.exit_code = Some(code);
                    sh.pc = None;
                    drop(sh);
                    // SAFETY: The process handle from CreateProcessW is closed once; the worker returns right after.
                    unsafe { CloseHandle(self.process) };
                    return;
                }
                _ => {}
            }
            // SAFETY: Plain Win32 call with the ids of the event we are stopped at; no pointers.
            unsafe { ContinueDebugEvent(self.pid, tid, status) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_paused(d: &Debugger) -> Snapshot {
        for _ in 0..200 {
            let s = d.snapshot();
            if s.state == "paused" || s.state == "exited" {
                return s;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the debuggee did not stop");
    }

    /// Starts a system 32-bit console program, stops at its entry point, steps once and kills it.
    #[test]
    fn debugs_a_32_bit_program() {
        let path = r"C:\Windows\SysWOW64\ping.exe";
        let Ok(bytes) = std::fs::read(path) else { return };
        let bin = paranoia_core::Binary::load("ping.exe", bytes).unwrap();
        let info = bin.info();
        assert_eq!(info.arch, paranoia_core::Arch::X86);
        let size = info.sections.iter().map(|x| x.vaddr + x.vsize).max().unwrap_or(0).saturating_sub(info.image_base);
        let d = Debugger::start(StartArgs {
            path: path.into(),
            cmdline: "-n 1 127.0.0.1".into(),
            image_base: info.image_base,
            entry: info.entry,
            breakpoints: vec![],
            break_on_entry: true,
            image_size: size,
            wow64: true,
        })
        .unwrap();
        let s = wait_paused(&d);
        assert_eq!(s.state, "paused", "{s:?}");
        assert_eq!(s.pc, Some(info.entry), "stopped at {:#x}, entry {:#x}", s.pc_runtime, info.entry);
        let names: Vec<&str> = s.regs.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"eip") && names.contains(&"esp") && !names.contains(&"rip"), "{names:?}");
        assert_eq!(s.stack.len(), 16);
        assert_eq!(s.stack[1].0 - s.stack[0].0, 4, "32-bit stack slots are 4 bytes apart");
        assert_eq!(d.read(info.entry, 4).unwrap().len(), 4);
        d.command("step_into", None).unwrap();
        let s2 = wait_paused(&d);
        assert_eq!(s2.reason, "Step", "{s2:?}");
        assert_ne!(s2.pc_runtime, s.pc_runtime);
        d.command("stop", None).unwrap();
        for _ in 0..100 {
            if d.snapshot().state == "exited" {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the debuggee did not exit");
    }

    const PING: &str = r"C:\Windows\SysWOW64\ping.exe";

    fn ping(count: u32, image_base: u64, entry: u64, size: u64, breakpoints: Vec<u64>, break_on_entry: bool) -> Debugger {
        Debugger::start(StartArgs {
            path: PING.into(),
            cmdline: format!("-n {count} 127.0.0.1"),
            image_base,
            entry,
            breakpoints,
            break_on_entry,
            image_size: size,
            wow64: true,
        })
        .unwrap()
    }

    /// (preferred base, entry point, image size) of the program; `None` where it is missing.
    fn ping_image() -> Option<(u64, u64, u64)> {
        let bin = paranoia_core::Binary::load("ping.exe", std::fs::read(PING).ok()?).unwrap();
        let info = bin.info();
        let size = info.sections.iter().map(|x| x.vaddr + x.vsize).max().unwrap_or(0).saturating_sub(info.image_base);
        Some((info.image_base, info.entry, size))
    }

    fn command(d: &Debugger, name: &str, va: Option<u64>) -> Snapshot {
        d.command(name, va).unwrap();
        wait_paused(d)
    }

    /// Continues and requires that the program runs to its normal end without stopping again.
    fn finishes(d: &Debugger) {
        let end = command(d, "continue", None);
        assert_eq!((end.state.as_str(), end.exit_code), ("exited", Some(0)), "{end:?}");
    }

    /// The entry point and the three instructions run after it.
    fn first_steps(base: u64, entry: u64, size: u64) -> [u64; 4] {
        let d = ping(1, base, entry, size, vec![], true);
        let mut at = [wait_paused(&d).pc.expect("at the entry point"); 4];
        for slot in at.iter_mut().skip(1) {
            *slot = command(&d, "step_into", None).pc.expect("still in the image");
        }
        at
    }

    #[test]
    fn a_breakpoint_on_the_entry_point_stops_once() {
        let Some((base, entry, size)) = ping_image() else { return };
        let d = ping(1, base, entry, size, vec![entry], true);
        let s = wait_paused(&d);
        assert_eq!((s.reason.as_str(), s.pc), ("Breakpoint", Some(entry)), "{s:?}");
        finishes(&d);
    }

    #[test]
    fn run_to_an_address_with_a_breakpoint_stops_once() {
        let Some((base, entry, size)) = ping_image() else { return };
        let at = first_steps(base, entry, size);
        let d = ping(1, base, entry, size, vec![at[3]], true);
        wait_paused(&d);
        let s = command(&d, "run_to", Some(at[3]));
        assert_eq!((s.reason.as_str(), s.pc), ("Breakpoint", Some(at[3])), "{s:?}");
        assert_ne!(d.read(at[3], 1).unwrap(), [0xcc], "the code was not put back");
        finishes(&d);
    }

    /// The first "run to" stops at a breakpoint on the way, leaving its one-shot planted.
    #[test]
    fn run_to_again_after_stopping_on_the_way() {
        let Some((base, entry, size)) = ping_image() else { return };
        let at = first_steps(base, entry, size);
        let d = ping(1, base, entry, size, vec![at[1]], true);
        wait_paused(&d);
        let s = command(&d, "run_to", Some(at[3]));
        assert_eq!((s.reason.as_str(), s.pc), ("Breakpoint", Some(at[1])), "{s:?}");
        let s = command(&d, "run_to", Some(at[3]));
        assert_eq!((s.reason.as_str(), s.pc), ("Reached", Some(at[3])), "{s:?}");
        finishes(&d);
    }

    #[test]
    fn stepping_from_a_breakpoint_set_on_the_current_instruction() {
        let Some((base, entry, size)) = ping_image() else { return };
        let at = first_steps(base, entry, size);
        let d = ping(1, base, entry, size, vec![], true);
        wait_paused(&d);
        assert_eq!(command(&d, "step_into", None).pc, Some(at[1]));
        d.command("set_bp", Some(at[1])).unwrap();
        let s = command(&d, "step_into", None);
        assert_eq!((s.reason.as_str(), s.pc), ("Step", Some(at[2])), "{s:?}");
        finishes(&d);
    }

    /// A program loaded where its file asks to be has no address shift; its breakpoints must
    /// still be planted while it runs.
    #[test]
    fn breakpoints_change_while_the_program_runs() {
        let Some((base, entry, size)) = ping_image() else { return };
        // Windows picks one base per program and boot: learn it, then claim it as the preferred one.
        let loaded = {
            let d = ping(1, base, entry, size, vec![], true);
            wait_paused(&d).base
        };
        let entry = loaded + (entry - base);
        let d = ping(5, loaded, entry, size, vec![], true);
        // Step off the entry point first: it runs once, so a breakpoint put there later is never hit.
        wait_paused(&d);
        command(&d, "step_into", None);
        d.command("continue", None).unwrap();
        let pause = || {
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(d.snapshot().state, "running", "changing a breakpoint must not pause the program");
            let s = command(&d, "pause", None);
            assert_eq!(s.reason, "Paused", "{s:?}");
        };
        let planted = || d.read(entry, 1).unwrap() == [0xcc];
        pause();
        d.command("set_bp", Some(entry)).unwrap();
        assert!(planted());
        d.command("continue", None).unwrap();
        d.command("clear_bp", Some(entry)).unwrap();
        pause();
        assert!(!planted(), "a breakpoint cleared while running stayed in the code");
        d.command("continue", None).unwrap();
        d.command("set_bp", Some(entry)).unwrap();
        pause();
        assert!(planted(), "a breakpoint set while running was never planted");
        finishes(&d);
    }
}

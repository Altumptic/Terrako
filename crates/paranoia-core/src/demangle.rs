//! Symbol demangling for MSVC C++, Itanium C++ (GCC/Clang), Rust and Rattle helper suffixes.

use std::panic::{catch_unwind, AssertUnwindSafe};

/// Longest mangled name we hand to a third-party demangler. These crates (cpp_demangle,
/// msvc_demangler) can recurse in proportion to how deeply a name nests, and have had
/// stack-overflow / panic DoS reports on crafted symbols from untrusted PDB and `.pat` files.
/// A name this long is also useless to display, so we leave it as-is rather than attempt it.
const MAX_MANGLED: usize = 8192;

/// Stack a thread needs to demangle any accepted name. A 1 MB default stack is not enough for a crafted one
/// (nested expressions recurse once per two characters), so the engine and the CLI run on a thread this big.
pub const DEMANGLE_STACK: usize = 64 << 20;

/// Runs a demangler, turning a panic into `None` so one crafted symbol cannot abort the
/// analysis. `catch_unwind` does not catch a stack overflow; the length cap above is what
/// keeps recursion bounded, so both guards are needed.
fn guard<T>(f: impl FnOnce() -> Option<T>) -> Option<T> {
    catch_unwind(AssertUnwindSafe(f)).ok().flatten()
}

/// A short, readable form of `name`, or `None` when it isn't mangled.
pub fn demangle(name: &str) -> Option<String> {
    if name.len() > MAX_MANGLED {
        return None;
    }
    // Rattle's linker appends `.thunk` / `.shortcut` to helper symbols generated for a function.
    for (suffix, label) in [(".thunk", " [thunk]"), (".shortcut", " [shortcut]")] {
        if let Some(base) = name.strip_suffix(suffix) {
            if !base.is_empty() {
                let head = demangle_core(base).unwrap_or_else(|| base.to_string());
                return Some(format!("{head}{label}"));
            }
        }
    }
    demangle_core(name)
}

fn demangle_core(name: &str) -> Option<String> {
    let core = name.strip_prefix("__imp_").unwrap_or(name);
    // ELF symbol versions (`memcpy@@GLIBC_2.14`) are noise for display.
    let core = if core.starts_with('?') { core } else { core.split("@@").next().unwrap_or(core) };

    if core.starts_with('?') {
        let flags = msvc_demangler::DemangleFlags::NAME_ONLY;
        return guard(|| msvc_demangler::demangle(core, flags).ok().filter(|s| !s.is_empty()));
    }
    // Rust v0 (`_R`) and legacy (`_ZN...17h<hash>E`) symbols.
    if core.starts_with("_R") || (core.starts_with("_ZN") && core.ends_with('E') && core.contains("17h")) {
        if let Ok(d) = rustc_demangle::try_demangle(core) {
            return Some(format!("{d:#}"));
        }
    }
    // Itanium C++; Mach-O adds an extra leading underscore.
    let itanium = core.strip_prefix('_').filter(|s| s.starts_with("_Z")).unwrap_or(core);
    if itanium.starts_with("_Z") {
        return guard(|| {
            let sym = cpp_demangle::Symbol::new(itanium).ok()?;
            let opts = cpp_demangle::DemangleOptions::new().no_params().no_return_type();
            sym.demangle_with_options(&opts).ok()
        });
    }
    (core != name).then(|| core.to_string())
}

#[cfg(test)]
mod tests {
    use super::{demangle, DEMANGLE_STACK, MAX_MANGLED};

    #[test]
    fn msvc_itanium_rust() {
        assert_eq!(demangle("?foo@bar@@QEAAXH@Z").as_deref(), Some("bar::foo"));
        assert_eq!(demangle("_ZN3foo3barEv").as_deref(), Some("foo::bar"));
        assert_eq!(demangle("__ZN3foo3barEv").as_deref(), Some("foo::bar"));
        assert_eq!(demangle("_ZN4core3fmt5write17h0123456789abcdefE").as_deref(), Some("core::fmt::write"));
        assert_eq!(demangle("memcpy@@GLIBC_2.14").as_deref(), Some("memcpy"));
        assert_eq!(demangle("CreateFileW"), None);
    }

    #[test]
    fn rattle_helper_suffixes() {
        assert_eq!(demangle("app::main.thunk").as_deref(), Some("app::main [thunk]"));
        assert_eq!(demangle("app::worker.shortcut").as_deref(), Some("app::worker [shortcut]"));
        assert_eq!(demangle("_ZN3foo3barEv.thunk").as_deref(), Some("foo::bar [thunk]"));
        assert_eq!(demangle(".thunk"), None);
    }

    #[test]
    fn crafted_names_do_not_panic_or_hang() {
        assert_eq!(demangle(&format!("_Z{}", "N1a".repeat(10_000))), None);
        assert_eq!(demangle(&format!("?{}", "a@".repeat(10_000))), None);
        for depth in [16usize, 64, 256, 1024] {
            let itanium = format!("_Z{}1aE", "N".repeat(depth));
            let _ = demangle(&itanium);
            let msvc = format!("?f@{}@@QEAAXXZ", "a@".repeat(depth));
            let _ = demangle(&msvc);
        }
        for s in ["_Z####", "?@@@@@", "_RNvD", "_ZN17h", "__Z\u{0}\u{1}"] {
            let _ = demangle(s);
        }
    }

    #[test]
    fn deeply_nested_names_do_not_overflow_the_stack() {
        assert_eq!(demangle(&format!("_Z1f{}", "P".repeat(MAX_MANGLED))), None);
        // As deep as the length cap allows, on the stack the engine and the CLI run with.
        let run = || {
            let fill = |head: &str, unit: &str, tail: &str| {
                format!("{head}{}{tail}", unit.repeat((MAX_MANGLED - head.len() - tail.len()) / unit.len()))
            };
            for name in [
                fill("_Z1f", "P", "i"),
                fill("_Z1fI", "P", "iEvv"),
                fill("_Z1f", "1aI", "i"),
                fill("_Z1fIX", "ng", "Li1EEEvv"),
                fill("_ZN", "1a", "E"),
                fill("?f@@YAX", "PEA", "H@Z"),
                fill("?f@@YAX", "P6AX", "H@Z"),
                fill("?", "?$a@V", "b@@"),
                fill("?", "?0", "a@@"),
                fill("_R", "Nv", "C1a1b"),
                fill("_RIC1a", "R", "lE"),
            ] {
                let _ = demangle(&name);
            }
        };
        std::thread::Builder::new().stack_size(DEMANGLE_STACK).spawn(run).unwrap().join().unwrap();
    }
}

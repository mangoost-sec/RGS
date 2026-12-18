//! PCRE2 interpreter only: the high-level crate does not expose match contexts.
use pcre2_sys::*;
use std::{
    ffi::c_void,
    ptr::{NonNull, null_mut},
};

pub(crate) struct Pattern(NonNull<pcre2_code_8>);

// SAFETY: compiled code is immutable after publication (no JIT or custom
// allocators). Every caller supplies its own mutable match state.
unsafe impl Send for Pattern {}
unsafe impl Sync for Pattern {}

impl Pattern {
    pub fn compile(pattern: &str) -> Result<Self, String> {
        if pattern.trim().is_empty() {
            return Err("Regex is empty.".into());
        }
        if pattern.len() > 8192 {
            return Err("Regex exceeds 8 KiB".into());
        }
        // PCRE2 takes a bare body. Enforce the editor's '/' delimiter first,
        // even inside character classes. Each backslash escapes one byte.
        let mut bytes = pattern.bytes().enumerate();
        while let Some((offset, byte)) = bytes.next() {
            match byte {
                b'\\' => {
                    bytes.next();
                }
                b'/' => {
                    return Err(format!(
                        r"Unescaped '/' at byte {offset}; use '\/' for a literal slash."
                    ));
                }
                _ => {}
            }
        }
        let mut error = 0;
        let mut offset = 0;
        // SAFETY: PCRE2 reads exactly the supplied UTF-8 byte slice during
        // compilation and owns its copy. Both error outputs are writable.
        unsafe {
            let ctx = pcre2_compile_context_create_8(null_mut());
            if ctx.is_null() {
                return Err("Cannot allocate PCRE compile context".into());
            }
            // Legacy lookbehinds have fixed-length alternatives.
            pcre2_set_max_varlookbehind_8(ctx, 0);
            pcre2_set_parens_nest_limit_8(ctx, 128);
            let code = pcre2_compile_8(
                pattern.as_ptr(),
                pattern.len(),
                PCRE2_UTF | PCRE2_UCP | PCRE2_AUTO_CALLOUT | PCRE2_NEVER_BACKSLASH_C,
                &mut error,
                &mut offset,
                ctx,
            );
            pcre2_compile_context_free_8(ctx);
            NonNull::new(code).map(Self).ok_or_else(|| {
                let mut buf = [0; 256];
                let n = pcre2_get_error_message_8(error, buf.as_mut_ptr(), buf.len());
                if n < 0 {
                    return format!("PCRE error {error} at byte {offset}");
                }
                format!(
                    "PCRE at byte {offset}: {}",
                    String::from_utf8_lossy(&buf[..n as usize])
                )
            })
        }
    }
}
impl Drop for Pattern {
    fn drop(&mut self) {
        // SAFETY: sole owner of this compiled code.
        unsafe { pcre2_code_free_8(self.0.as_ptr()) }
    }
}

// Not included in pcre2-sys's generated bindings. The callout block is opaque.
unsafe extern "C" {
    fn pcre2_set_callout_8(
        ctx: *mut pcre2_match_context_8,
        callback: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32,
        data: *mut c_void,
    ) -> i32;
}

// PCRE2's native match limit restarts at each unanchored start position.
// Count automatic callouts across all positions and across the whole batch.
struct Budget {
    candidate: u32,
    batch: u32,
}
unsafe extern "C" fn tick(_: *mut c_void, data: *mut c_void) -> i32 {
    // SAFETY: installed only during synchronous matching with exclusive access.
    let budget = unsafe { &mut *data.cast::<Budget>() };
    if budget.candidate == 0 || budget.batch == 0 {
        return PCRE2_ERROR_CALLOUT;
    }
    budget.candidate -= 1;
    budget.batch -= 1;
    0
}

pub(crate) struct Matcher {
    ctx: *mut pcre2_match_context_8,
    data: *mut pcre2_match_data_8,
    budget: Budget,
}
impl Matcher {
    pub fn new() -> Result<Self, &'static str> {
        // SAFETY: default allocator; Drop accepts null for partial allocation.
        unsafe {
            let this = Self {
                ctx: pcre2_match_context_create_8(null_mut()),
                // Only a boolean result is needed. PCRE2 still tracks backreferences.
                data: pcre2_match_data_create_8(1, null_mut()),
                budget: Budget {
                    candidate: 0,
                    batch: 500_000_000,
                },
            };
            if this.ctx.is_null() || this.data.is_null() {
                return Err("Cannot allocate PCRE match state");
            }
            pcre2_set_match_limit_8(this.ctx, 100_000);
            pcre2_set_depth_limit_8(this.ctx, 10_000);
            pcre2_set_heap_limit_8(this.ctx, 4096); // KiB
            Ok(this)
        }
    }
    pub fn matches(&mut self, pattern: &Pattern, subject: &str) -> Result<bool, &'static str> {
        self.budget.candidate = 250_000;
        // SAFETY: refresh the callback pointer after any move. PCRE2 calls it
        // only inside match, never during cleanup. No captured spans escape.
        let result = unsafe {
            pcre2_set_callout_8(self.ctx, tick, (&raw mut self.budget).cast());
            pcre2_match_8(
                pattern.0.as_ptr(),
                subject.as_ptr(),
                subject.len(),
                0,
                0,
                self.data,
                self.ctx,
            )
        };
        match result {
            0.. => Ok(true), // zero means the capture vector was truncated
            PCRE2_ERROR_NOMATCH => Ok(false),
            PCRE2_ERROR_CALLOUT if self.budget.batch == 0 => {
                Err("PCRE batch limit exceeded; split input")
            }
            PCRE2_ERROR_MATCHLIMIT
            | PCRE2_ERROR_CALLOUT
            | PCRE2_ERROR_DEPTHLIMIT
            | PCRE2_ERROR_HEAPLIMIT => Err("PCRE match limit exceeded; simplify the pattern"),
            _ => Err("PCRE matching failed"),
        }
    }
}
impl Drop for Matcher {
    fn drop(&mut self) {
        // SAFETY: both handles are exclusively owned and nullable.
        unsafe {
            pcre2_match_data_free_8(self.data);
            pcre2_match_context_free_8(self.ctx);
        }
    }
}

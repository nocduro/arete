// `cargo bench --bench allocs`: heap allocations and arena bytes per case,
// with a fresh arena each time. Deterministic, so a plain diff of two runs'
// output shows what a change did.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use bumpalo::Bump;

struct Counting;

static ON: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ON.load(Relaxed) {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(l.size() as u64, Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if ON.load(Relaxed) {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(n.saturating_sub(l.size()) as u64, Relaxed);
        }
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn main() {
    // `cargo bench` passes `--bench`; there is nothing to filter on.
    println!(
        "{:<28} {:>9} {:>8} {:>11} {:>12}",
        "case", "input B", "heap", "heap B", "arena used"
    );
    for case in common::cases() {
        ALLOCS.store(0, Relaxed);
        BYTES.store(0, Relaxed);
        ON.store(true, Relaxed);
        let arena = Bump::new();
        (case.run)(&arena, &case.input);
        // Sum of the used part of every chunk; nothing reads the bytes.
        let used: usize = unsafe { arena.iter_allocated_chunks_raw() }
            .map(|(_, n)| n)
            .sum();
        drop(arena);
        ON.store(false, Relaxed);
        println!(
            "{:<28} {:>9} {:>8} {:>11} {:>12}",
            case.name,
            case.input.len(),
            ALLOCS.load(Relaxed),
            BYTES.load(Relaxed),
            used
        );
    }
}

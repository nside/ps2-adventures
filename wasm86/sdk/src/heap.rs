//! A fixed-size heap so programs can use the `alloc` crate (`Vec`, `Box`,
//! `String`) and dependencies that need it.
//!
//! ```ignore
//! extern crate alloc;
//!
//! #[global_allocator]
//! static HEAP: wasm86_sdk::heap::BumpHeap<8192> = wasm86_sdk::heap::BumpHeap::new();
//! ```

use core::alloc::{GlobalAlloc, Layout};
use core::cell::{Cell, UnsafeCell};
use core::ptr;

/// A bump allocator over an `N`-byte static arena.
///
/// Allocation is a pointer increment. Freed memory is reclaimed only when
/// every allocation has been freed, at which point the whole arena is
/// reused; growing the most recent allocation happens in place. This suits
/// long-lived allocations made at startup and short-lived temporaries that
/// are dropped before the next ones are made. Running out of space calls the
/// allocation error handler, which panics.
pub struct BumpHeap<const N: usize> {
    arena: UnsafeCell<[u8; N]>,
    next: Cell<usize>,
    live: Cell<usize>,
}

// SAFETY: DOS programs are single-threaded and the runtime never allocates
// from interrupt handlers.
unsafe impl<const N: usize> Sync for BumpHeap<N> {}

impl<const N: usize> BumpHeap<N> {
    /// An empty heap.
    pub const fn new() -> Self {
        BumpHeap { arena: UnsafeCell::new([0; N]), next: Cell::new(0), live: Cell::new(0) }
    }

    /// Bytes currently reserved, including space held by freed allocations
    /// that cannot be reclaimed yet.
    pub fn used(&self) -> usize {
        self.next.get()
    }

    fn base(&self) -> usize {
        self.arena.get() as usize
    }
}

impl<const N: usize> Default for BumpHeap<N> {
    fn default() -> Self {
        Self::new()
    }
}

unsafe impl<const N: usize> GlobalAlloc for BumpHeap<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = self.base();
        let start = (base + self.next.get()).next_multiple_of(layout.align()) - base;
        match start.checked_add(layout.size()) {
            Some(end) if end <= N => {
                self.next.set(end);
                self.live.set(self.live.get() + 1);
                (base + start) as *mut u8
            }
            _ => ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        let live = self.live.get() - 1;
        self.live.set(live);
        if live == 0 {
            self.next.set(0);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let start = ptr as usize - self.base();
        if start + layout.size() == self.next.get() && start + new_size <= N {
            self.next.set(start + new_size);
            return ptr;
        }
        // SAFETY: the caller guarantees `layout` describes `ptr` and `new_size` is valid for it.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: forwarded from the caller.
        let new_ptr = unsafe { self.alloc(new_layout) };
        if !new_ptr.is_null() {
            // SAFETY: both blocks are valid for the smaller size and do not overlap.
            unsafe {
                ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
        }
        new_ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_arena_when_empty_and_grows_in_place() {
        let heap = BumpHeap::<64>::new();
        unsafe {
            let a = heap.alloc(Layout::from_size_align(10, 1).unwrap());
            let b = heap.alloc(Layout::from_size_align(8, 8).unwrap());
            assert_eq!(b as usize % 8, 0);
            assert!(heap.alloc(Layout::from_size_align(64, 1).unwrap()).is_null());

            let b2 = heap.realloc(b, Layout::from_size_align(8, 8).unwrap(), 16);
            assert_eq!(b2, b);
            let used = heap.used();
            heap.dealloc(a, Layout::from_size_align(10, 1).unwrap());
            assert_eq!(heap.used(), used);
            heap.dealloc(b2, Layout::from_size_align(16, 8).unwrap());
            assert_eq!(heap.used(), 0);
        }
    }
}

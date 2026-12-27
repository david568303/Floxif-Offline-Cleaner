//! Dynamic E820 coalescing free-list heap allocator for 64-bit Legacy BIOS mode.
//!
//! Queries BIOS `INT 15h AX=E820h` on first allocation to claim up to 512 MiB of verified
//! usable extended RAM (16 MiB .. 3.5 GiB) so large Windows 10/11 WIM metadata trees (40-100 MiB)
//! decompress comfortably without running out of memory.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;

use crate::bios;

#[repr(C)]
struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

pub struct BiosAllocator {
    head: UnsafeCell<*mut FreeBlock>,
    total_bytes: UnsafeCell<usize>,
    initialized: UnsafeCell<bool>,
}

unsafe impl Sync for BiosAllocator {}

impl BiosAllocator {
    pub const fn new() -> Self {
        Self {
            head: UnsafeCell::new(null_mut()),
            total_bytes: UnsafeCell::new(0),
            initialized: UnsafeCell::new(false),
        }
    }

    unsafe fn ensure_init(&self) {
        if !*self.initialized.get() {
            let (heap_start, heap_size) = bios::detect_largest_usable_heap();
            let block = heap_start as *mut FreeBlock;
            (*block).size = heap_size;
            (*block).next = null_mut();
            *self.head.get() = block;
            *self.total_bytes.get() = heap_size;
            *self.initialized.get() = true;
        }
    }

    #[allow(dead_code)]
    pub fn heap_size_mb(&self) -> usize {
        unsafe {
            self.ensure_init();
            *self.total_bytes.get() / (1024 * 1024)
        }
    }
}

#[global_allocator]
pub static ALLOCATOR: BiosAllocator = BiosAllocator::new();

fn align_up(addr: usize, align: usize) -> usize {
    (addr + align - 1) & !(align - 1)
}

unsafe impl GlobalAlloc for BiosAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.ensure_init();
        let min_block = core::mem::size_of::<FreeBlock>();
        let align = layout.align().max(16);
        let req_size = layout.size().max(min_block);

        let mut prev: *mut FreeBlock = null_mut();
        let mut cur = *self.head.get();

        while !cur.is_null() {
            let block_start = cur as usize;
            let block_end = block_start + (*cur).size;

            let payload_start = align_up(block_start + 16, align);
            let payload_end = align_up(payload_start + req_size, 16);

            if payload_end <= block_end {
                let remaining = block_end - payload_end;
                let next_free = if remaining >= min_block + 16 {
                    let split = payload_end as *mut FreeBlock;
                    (*split).size = remaining;
                    (*split).next = (*cur).next;
                    split
                } else {
                    (*cur).next
                };

                if prev.is_null() {
                    *self.head.get() = next_free;
                } else {
                    (*prev).next = next_free;
                }

                let total_taken = if remaining >= min_block + 16 {
                    payload_end - block_start
                } else {
                    block_end - block_start
                };
                let meta_ptr = (payload_start - 16) as *mut usize;
                *meta_ptr = block_start;
                *meta_ptr.add(1) = total_taken;
                return payload_start as *mut u8;
            }

            prev = cur;
            cur = (*cur).next;
        }

        null_mut()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let meta_ptr = (ptr as usize - 16) as *const usize;
        let block_start = *meta_ptr;
        let block_size = *meta_ptr.add(1);
        let freed = block_start as *mut FreeBlock;
        (*freed).size = block_size;

        let mut prev: *mut FreeBlock = null_mut();
        let mut cur = *self.head.get();
        while !cur.is_null() && (cur as usize) < block_start {
            prev = cur;
            cur = (*cur).next;
        }

        (*freed).next = cur;
        if prev.is_null() {
            *self.head.get() = freed;
        } else {
            (*prev).next = freed;
        }

        if !cur.is_null() && block_start + (*freed).size == cur as usize {
            (*freed).size += (*cur).size;
            (*freed).next = (*cur).next;
        }

        if !prev.is_null() && (prev as usize) + (*prev).size == block_start {
            (*prev).size += (*freed).size;
            (*prev).next = (*freed).next;
        }
    }
}

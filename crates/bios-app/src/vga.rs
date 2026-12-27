//! 80x25 VGA Text Mode UI (`0xB8000`) with strict WASD / 4-Arrow + Enter navigation.
//!
//! Mirrors our UEFI UI look and feel in Legacy BIOS mode with zero external dependencies.

use alloc::string::String;
use core::arch::asm;

use crate::bios;

const VGA_BASE: usize = 0x000B_8000;
const VGA_COLS: usize = 80;
const VGA_ROWS: usize = 25;

// VGA color attributes (bg << 4 | fg)
const ATTR_NORMAL: u8 = 0x07; // LightGray on Black
const ATTR_CYAN: u8 = 0x0B; // LightCyan on Black
const ATTR_YELLOW: u8 = 0x0E; // Yellow on Black
const ATTR_GREEN: u8 = 0x0A; // LightGreen on Black
const ATTR_RED: u8 = 0x0C; // LightRed on Black
const ATTR_DIM: u8 = 0x08; // DarkGray on Black
const ATTR_HIGHLIGHT: u8 = 0x30; // Black on Cyan

static mut CURSOR_ROW: usize = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavKey {
    Up,
    Down,
    Left,
    Right,
    Enter,
}

/// Disables the blinking VGA hardware cursor.
pub fn hide_cursor() {
    unsafe {
        asm!("out dx, al", in("dx") 0x03D4u16, in("al") 0x0Au8, options(nomem, nostack));
        asm!("out dx, al", in("dx") 0x03D5u16, in("al") 0x20u8, options(nomem, nostack));
    }
}

pub fn clear_screen() {
    hide_cursor();
    unsafe {
        let vga = VGA_BASE as *mut u16;
        let blank = ((ATTR_NORMAL as u16) << 8) | (b' ' as u16);
        for i in 0..(VGA_COLS * VGA_ROWS) {
            core::ptr::write_volatile(vga.add(i), blank);
        }
        CURSOR_ROW = 0;
    }
}

fn scroll_if_needed() {
    unsafe {
        if CURSOR_ROW < VGA_ROWS {
            return;
        }
        let vga = VGA_BASE as *mut u16;
        for r in 1..VGA_ROWS {
            for c in 0..VGA_COLS {
                let val = core::ptr::read_volatile(vga.add(r * VGA_COLS + c));
                core::ptr::write_volatile(vga.add((r - 1) * VGA_COLS + c), val);
            }
        }
        let blank = ((ATTR_NORMAL as u16) << 8) | (b' ' as u16);
        for c in 0..VGA_COLS {
            core::ptr::write_volatile(vga.add((VGA_ROWS - 1) * VGA_COLS + c), blank);
        }
        CURSOR_ROW = VGA_ROWS - 1;
    }
}

fn write_row(text: &str, attr: u8, fill_row: bool) {
    scroll_if_needed();
    unsafe {
        let row = CURSOR_ROW;
        let vga = VGA_BASE as *mut u16;
        let bytes = text.as_bytes();
        for c in 0..VGA_COLS {
            let ch = if c < bytes.len() {
                let b = bytes[c];
                if (0x20..=0x7E).contains(&b) { b } else { b'?' }
            } else if fill_row {
                b' '
            } else {
                break;
            };
            let cell = ((attr as u16) << 8) | (ch as u16);
            core::ptr::write_volatile(vga.add(row * VGA_COLS + c), cell);
        }
        CURSOR_ROW += 1;
    }
}

pub fn print_banner() {
    clear_screen();
    write_row(
        "  WinRestore BIOS  |  Offline Recovery & Cleaner  |  WASD / Arrows + ENTER",
        ATTR_CYAN,
        true,
    );
    write_row(
        "--------------------------------------------------------------------------------",
        ATTR_DIM,
        true,
    );
}

pub fn print_section(title: &str) {
    let mut line = String::from("[ ");
    line.push_str(title);
    line.push_str(" ]");
    write_row(&line, ATTR_YELLOW, false);
}

pub fn print_ok(msg: &str) {
    let mut line = String::from("  [OK] ");
    line.push_str(msg);
    write_row(&line, ATTR_GREEN, false);
}

pub fn print_warn(msg: &str) {
    let mut line = String::from("  [WARN] ");
    line.push_str(msg);
    write_row(&line, ATTR_YELLOW, false);
}

pub fn print_err(msg: &str) {
    // Wrap long error messages cleanly across 78-char rows without heap allocation.
    write_wrapped("  [ERR] ", msg, ATTR_RED);
}

/// Zero-allocation error printer safe to call inside `#[panic_handler]` even after OOM.
pub fn print_raw_panic(msg: &str) {
    write_wrapped("  [PANIC] ", msg, ATTR_RED);
}

fn write_wrapped(prefix: &str, msg: &str, attr: u8) {
    let mut buf = [b' '; VGA_COLS];
    let pbytes = prefix.as_bytes();
    let plen = pbytes.len().min(16);
    buf[..plen].copy_from_slice(&pbytes[..plen]);
    let mut col = plen;

    for &b in msg.as_bytes() {
        if b == b'\n' || col >= VGA_COLS {
            let s = core::str::from_utf8(&buf[..col]).unwrap_or("");
            write_row(s, attr, false);
            buf.fill(b' ');
            buf[0] = b' ';
            buf[1] = b' ';
            col = 2;
            if b == b'\n' {
                continue;
            }
        }
        if b != b'\r' {
            buf[col] = if (0x20..=0x7E).contains(&b) { b } else { b'?' };
            col += 1;
        }
    }
    if col > 2 || msg.is_empty() {
        let s = core::str::from_utf8(&buf[..col]).unwrap_or("");
        write_row(s, attr, false);
    }
}

pub fn print_line(msg: &str) {
    let mut line = String::from("  ");
    line.push_str(msg);
    write_row(&line, ATTR_NORMAL, false);
}

/// Blocks until a WASD key, Arrow key, or Enter is pressed via BIOS `INT 16h`.
pub fn wait_for_nav_key() -> NavKey {
    loop {
        let (scancode, ascii) = bios::read_key();
        match scancode {
            0x48 => return NavKey::Up,
            0x50 => return NavKey::Down,
            0x4B => return NavKey::Left,
            0x4D => return NavKey::Right,
            _ => match ascii {
                b'w' | b'W' => return NavKey::Up,
                b's' | b'S' => return NavKey::Down,
                b'a' | b'A' => return NavKey::Left,
                b'd' | b'D' => return NavKey::Right,
                b'\r' | b'\n' => return NavKey::Enter,
                _ => {}
            },
        }
    }
}

/// Interactive highlighted menu navigated strictly with WASD / 4-Arrow keys + Enter.
pub fn select_menu(header_lines: &[String], prompt: &str, items: &[String]) -> usize {
    if items.is_empty() {
        return 0;
    }

    let mut selected = 0usize;
    loop {
        print_banner();
        for line in header_lines.iter().take(5) {
            print_line(line);
        }
        if !header_lines.is_empty() {
            write_row("", ATTR_NORMAL, false);
        }
        print_section(prompt);

        // Render up to 12 visible items with scrolling window if needed
        let max_visible = 12usize;
        let scroll = if selected >= max_visible {
            selected - max_visible + 1
        } else {
            0
        };
        for (idx, label) in items.iter().enumerate().skip(scroll).take(max_visible) {
            if idx == selected {
                let mut row = String::from("  > ");
                row.push_str(label);
                write_row(&row, ATTR_HIGHLIGHT, true);
            } else {
                let mut row = String::from("    ");
                row.push_str(label);
                write_row(&row, ATTR_NORMAL, false);
            }
        }

        match wait_for_nav_key() {
            NavKey::Up | NavKey::Left => {
                if selected == 0 {
                    selected = items.len() - 1;
                } else {
                    selected -= 1;
                }
            }
            NavKey::Down | NavKey::Right => {
                selected = (selected + 1) % items.len();
            }
            NavKey::Enter => return selected,
        }
    }
}

/// Updates a single fixed status row (row 23 & 24) in-place without scrolling the screen,
/// ideal for live audit progress bars.
pub fn update_status_bar(line1: &str, line2: &str) {
    write_fixed_row(23, line1, ATTR_CYAN);
    write_fixed_row(24, line2, ATTR_DIM);
}

fn write_fixed_row(row: usize, text: &str, attr: u8) {
    if row >= VGA_ROWS {
        return;
    }
    unsafe {
        let vga = VGA_BASE as *mut u16;
        let bytes = text.as_bytes();
        for c in 0..VGA_COLS {
            let ch = if c < bytes.len() {
                let b = bytes[c];
                if (0x20..=0x7E).contains(&b) { b } else { b'?' }
            } else {
                b' '
            };
            let cell = ((attr as u16) << 8) | (ch as u16);
            core::ptr::write_volatile(vga.add(row * VGA_COLS + c), cell);
        }
    }
}

pub fn wait_for_enter(message: &str) {
    write_row("", ATTR_NORMAL, false);
    let mut row = String::from("  > ");
    row.push_str(message);
    row.push_str(" [Press ENTER]");
    write_row(&row, ATTR_CYAN, false);
    while wait_for_nav_key() != NavKey::Enter {}
}

//! Minimal UEFI text-console UI with strict WASD / 4-Arrow + Enter navigation.
//!
//! No number or letter hotkeys are used anywhere: every selection is navigated with
//! `W/A/S/D` or the 4 Arrow keys and confirmed with `Enter`.

use alloc::string::String;
use core::fmt::Write;
use uefi::proto::console::text::{Color, Key, ScanCode};
use uefi::system;

/// Normalized navigation actions for all menus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavKey {
    Up,
    Down,
    Left,
    Right,
    Enter,
}

/// Clears the UEFI console and resets foreground/background colors.
pub fn clear_screen() {
    system::with_stdout(|stdout| {
        let _ = stdout.set_color(Color::LightGray, Color::Black);
        let _ = stdout.clear();
    });
}

/// Prints a highlighted banner header.
pub fn print_banner() {
    clear_screen();
    system::with_stdout(|stdout| {
        let _ = stdout.set_color(Color::LightCyan, Color::Black);
        let _ = writeln!(stdout, "  WinRestore EFI  |  Offline Recovery & Cleaner  |  WASD / Arrows + ENTER");
        let _ = stdout.set_color(Color::DarkGray, Color::Black);
        let _ = writeln!(stdout, "--------------------------------------------------------------------------");
        let _ = stdout.set_color(Color::LightGray, Color::Black);
    });
}

pub fn print_section(title: &str) {
    system::with_stdout(|stdout| {
        let _ = stdout.set_color(Color::Yellow, Color::Black);
        let _ = writeln!(stdout, "[ {} ]", title);
        let _ = stdout.set_color(Color::LightGray, Color::Black);
    });
}

pub fn print_ok(msg: &str) {
    system::with_stdout(|stdout| {
        let _ = stdout.set_color(Color::LightGreen, Color::Black);
        let _ = write!(stdout, "  [OK] ");
        let _ = stdout.set_color(Color::LightGray, Color::Black);
        let _ = writeln!(stdout, "{}", msg);
    });
}

pub fn print_warn(msg: &str) {
    system::with_stdout(|stdout| {
        let _ = stdout.set_color(Color::Yellow, Color::Black);
        let _ = write!(stdout, "  [WARN] ");
        let _ = stdout.set_color(Color::LightGray, Color::Black);
        let _ = writeln!(stdout, "{}", msg);
    });
}

pub fn print_err(msg: &str) {
    system::with_stdout(|stdout| {
        let _ = stdout.set_color(Color::LightRed, Color::Black);
        let _ = write!(stdout, "  [ERR] ");
        let _ = stdout.set_color(Color::LightGray, Color::Black);
        let _ = writeln!(stdout, "{}", msg);
    });
}

pub fn print_line(msg: &str) {
    system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "  {}", msg);
    });
}

/// Blocks until the user presses a WASD key, an Arrow key, or Enter.
pub fn wait_for_nav_key() -> NavKey {
    loop {
        let maybe_key = system::with_stdin(|stdin| stdin.read_key().ok().flatten());
        if let Some(key) = maybe_key {
            match key {
                Key::Special(ScanCode::UP) => return NavKey::Up,
                Key::Special(ScanCode::DOWN) => return NavKey::Down,
                Key::Special(ScanCode::LEFT) => return NavKey::Left,
                Key::Special(ScanCode::RIGHT) => return NavKey::Right,
                Key::Printable(ch) => {
                    let c = char::from(ch);
                    match c {
                        'w' | 'W' => return NavKey::Up,
                        's' | 'S' => return NavKey::Down,
                        'a' | 'A' => return NavKey::Left,
                        'd' | 'D' => return NavKey::Right,
                        '\r' | '\n' => return NavKey::Enter,
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        uefi::boot::stall(core::time::Duration::from_millis(10));
    }
}

/// Renders an interactive highlighted menu navigated strictly with WASD / Arrow Keys + Enter.
///
/// - `Up` / `W` or `Left` / `A` moves the cursor up (wrapping around).
/// - `Down` / `S` or `Right` / `D` moves the cursor down (wrapping around).
/// - `Enter` confirms the highlighted item and returns its 0-based index.
pub fn select_menu(header_lines: &[String], prompt: &str, items: &[String]) -> usize {
    if items.is_empty() {
        return 0;
    }

    let mut selected = 0usize;
    loop {
        print_banner();
        for line in header_lines {
            print_line(line);
        }
        if !header_lines.is_empty() {
            print_line("");
        }
        print_section(prompt);

        system::with_stdout(|stdout| {
            for (idx, label) in items.iter().enumerate() {
                if idx == selected {
                    let _ = stdout.set_color(Color::Black, Color::LightCyan);
                    let _ = writeln!(stdout, "  > {} ", label);
                    let _ = stdout.set_color(Color::LightGray, Color::Black);
                } else {
                    let _ = stdout.set_color(Color::LightGray, Color::Black);
                    let _ = writeln!(stdout, "    {}", label);
                }
            }
            let _ = stdout.set_color(Color::LightGray, Color::Black);
        });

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

/// Waits for Enter after showing a status/audit screen.
pub fn wait_for_enter(message: &str) {
    system::with_stdout(|stdout| {
        let _ = writeln!(stdout);
        let _ = stdout.set_color(Color::LightCyan, Color::Black);
        let _ = writeln!(stdout, "  > {} [Press ENTER]", message);
        let _ = stdout.set_color(Color::LightGray, Color::Black);
    });
    while wait_for_nav_key() != NavKey::Enter {}
}

// ============================================================================
// Hunt OS - Minimal Framebuffer Compositor (Bochs VBE 1024x768x32)
// Layers:
//   0: Desktop background
//   1: Tiled application / terminal / quick-settings surfaces
//   2: Non-overlayable top Kernel Status Bar + tamper-evident Cam/Mic badge
//   3: Hardware pointer cursor sprite overlay
// ============================================================================

use crate::drivers::framebuffer::Framebuffer;
use crate::gui::font::{ansi_code_to_rgb, glyph};
use crate::gui::trusted_input::TrustedInputState;
use crate::gui::wm::{QuickToggleId, Rect, TileLayout, KERNEL_BAR_H, SCREEN_H, SCREEN_W};
use crate::persona::PersonaManager;

const BG_DESKTOP: u32 = 0x000B_1018;
const BG_SURFACE: u32 = 0x0013_1A26;
const BG_BAR: u32 = 0x0007_0A10;
const BORDER_SUBTLE: u32 = 0x0026_3348;
const TEXT_MAIN: u32 = 0x00E2_E8F0;
const TEXT_MUTED: u32 = 0x008A_99B0;
const COL_GREEN: u32 = 0x0016_A34A;
const COL_RED: u32 = 0x00DC_2626;
const COL_AMBER: u32 = 0x00D9_7706;

/// 12x16 arrow pointer sprite (0=transparent, 1=black outline, 2=white fill)
#[rustfmt::skip]
static CURSOR_SPRITE: [[u8; 12]; 16] = [
    [1,0,0,0,0,0,0,0,0,0,0,0],
    [1,1,0,0,0,0,0,0,0,0,0,0],
    [1,2,1,0,0,0,0,0,0,0,0,0],
    [1,2,2,1,0,0,0,0,0,0,0,0],
    [1,2,2,2,1,0,0,0,0,0,0,0],
    [1,2,2,2,2,1,0,0,0,0,0,0],
    [1,2,2,2,2,2,1,0,0,0,0,0],
    [1,2,2,2,2,2,2,1,0,0,0,0],
    [1,2,2,2,2,2,2,2,1,0,0,0],
    [1,2,2,2,2,2,2,2,2,1,0,0],
    [1,2,2,2,2,2,1,1,1,1,1,0],
    [1,2,2,1,2,2,1,0,0,0,0,0],
    [1,2,1,0,1,2,2,1,0,0,0,0],
    [1,1,0,0,1,2,2,1,0,0,0,0],
    [1,0,0,0,0,1,2,2,1,0,0,0],
    [0,0,0,0,0,1,1,1,0,0,0,0],
];

pub struct Compositor<'a> {
    pub fb: &'a Framebuffer,
    pub frame_hash: u64,
    pub frame_count: u64,
}

impl<'a> Compositor<'a> {
    pub fn new(fb: &'a Framebuffer) -> Self {
        Self {
            fb,
            frame_hash: 0xCBF2_9CE4_8422_2325,
            frame_count: 0,
        }
    }

    #[inline]
    fn fold_hash(&mut self, v: u64) {
        self.frame_hash ^= v;
        self.frame_hash = self.frame_hash.wrapping_mul(0x0100_0000_01B3);
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        self.fb.draw_rect(x, y, w, h, color);
        self.fold_hash(((x as u64) << 32) ^ ((y as u64) << 16) ^ (color as u64));
    }

    fn draw_border(&mut self, r: Rect, color: u32) {
        self.fill_rect(r.x, r.y, r.w, 2, color);
        self.fill_rect(r.x, r.y + r.h.saturating_sub(2), r.w, 2, color);
        self.fill_rect(r.x, r.y, 2, r.h, color);
        self.fill_rect(r.x + r.w.saturating_sub(2), r.y, 2, r.h, color);
    }

    fn draw_char(&mut self, x: usize, y: usize, ch: u8, color: u32, scale: usize) {
        let g = glyph(ch);
        for col in 0..5 {
            let col_bits = g[col];
            for row in 0..7 {
                if (col_bits & (1 << row)) != 0 {
                    if scale == 1 {
                        self.fb.put_pixel(x + col, y + row, color);
                    } else {
                        self.fb.draw_rect(x + col * scale, y + row * scale, scale, scale, color);
                    }
                }
            }
        }
        self.fold_hash(((ch as u64) << 16) ^ (color as u64));
    }

    fn draw_text(&mut self, mut x: usize, y: usize, s: &str, color: u32, scale: usize, max_x: usize) {
        let step = 6 * scale;
        for &b in s.as_bytes() {
            if x + step > max_x {
                break;
            }
            self.draw_char(x, y, b, color, scale);
            x += step;
        }
    }

    /// Render ANSI-escaped multiline text block inside a window rectangle with tail auto-scroll
    fn draw_ansi_block(&mut self, r: Rect, text: &str, max_lines: usize) -> (usize, usize) {
        let mut x = r.x + 10;
        let mut y = r.y + 32;
        let max_x = r.x + r.w - 10;
        let max_y = r.y + r.h - 24;
        let mut color = TEXT_MAIN;
        let bytes = text.as_bytes();
        let total_lines = text.bytes().filter(|&b| b == b'\n').count();
        let skip_lines = total_lines.saturating_sub(max_lines.saturating_sub(2));
        let mut cur_line = 0usize;
        let mut i = 0usize;
        let mut line_count = 0usize;

        while i < bytes.len() && y < max_y && line_count < max_lines {
            if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                let mut code = 0u32;
                while i < bytes.len() && bytes[i] != b'm' {
                    if bytes[i].is_ascii_digit() {
                        code = code * 10 + (bytes[i] - b'0') as u32;
                    } else if bytes[i] == b';' {
                        code = 0; // Apply final SGR color parameter
                    }
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'm' {
                    i += 1;
                }
                color = ansi_code_to_rgb(code);
                continue;
            }

            let b = bytes[i];
            i += 1;
            if cur_line < skip_lines {
                if b == b'\n' {
                    cur_line += 1;
                }
                continue;
            }
            if b == b'\n' {
                x = r.x + 10;
                y += 12;
                line_count += 1;
                continue;
            }
            if x + 6 > max_x {
                x = r.x + 10;
                y += 12;
                line_count += 1;
                if y >= max_y || line_count >= max_lines {
                    break;
                }
            }
            self.draw_char(x, y, b, color, 1);
            x += 6;
        }
        (x, y)
    }

    fn draw_tile_chrome(&mut self, r: Rect, title: &str, focused: bool, accent: u32) {
        self.fill_rect(r.x, r.y, r.w, r.h, BG_SURFACE);
        self.fill_rect(r.x, r.y, r.w, 24, 0x001B_2434);
        self.draw_border(r, if focused { accent } else { BORDER_SUBTLE });
        self.draw_text(r.x + 10, r.y + 8, title, 0x00FF_FFFF, 1, r.x + r.w - 8);
    }

    fn draw_cursor(&mut self, cx: usize, cy: usize) {
        for (ry, row) in CURSOR_SPRITE.iter().enumerate() {
            for (rx, &px) in row.iter().enumerate() {
                if px == 1 {
                    self.fb.put_pixel(cx + rx, cy + ry, 0x0000_0000);
                } else if px == 2 {
                    self.fb.put_pixel(cx + rx, cy + ry, 0x00FF_FFFF);
                }
            }
        }
        self.fold_hash(((cx as u64) << 16) ^ (cy as u64));
    }

    /// Composite entire screen cleanly: wallpaper -> tiles -> kernel bar + privacy badge -> cursor
    pub fn render_desktop(
        &mut self,
        layout: &TileLayout,
        persona: &PersonaManager,
        input: &TrustedInputState,
        terminal_text: &str,
        active_cmd: &str,
        app_text: &str,
    ) {
        let p = persona.current();
        self.fill_rect(0, 0, SCREEN_W, SCREEN_H, BG_DESKTOP);

        // 1. Tile 0: Hunt Terminal Emulator (auto-scrolled + live input prompt + cursor)
        self.draw_tile_chrome(
            layout.terminal,
            "TERMINAL - hsh (pipes | jobs | hex | disasm | kmem | why)",
            true,
            p.accent_color,
        );
        let (_end_x, end_y) = self.draw_ansi_block(layout.terminal, terminal_text, 56);
        let prompt_y = end_y.min(layout.terminal.y + layout.terminal.h - 18);
        let px0 = layout.terminal.x + 10;
        self.draw_text(px0, prompt_y, "hunt@", 0x005A_F78E, 1, px0 + 40);
        let px1 = px0 + 30;
        self.draw_text(px1, prompt_y, p.name, p.accent_color, 1, px1 + 72);
        let px2 = px1 + p.name.len() * 6;
        self.draw_text(px2, prompt_y, "$ ", TEXT_MAIN, 1, px2 + 16);
        let px3 = px2 + 12;
        self.draw_text(px3, prompt_y, active_cmd, 0x00FF_FFFF, 1, layout.terminal.x + layout.terminal.w - 18);
        let caret_x = (px3 + active_cmd.len() * 6).min(layout.terminal.x + layout.terminal.w - 16);
        self.fill_rect(caret_x, prompt_y, 6, 9, p.accent_color);

        // 2. Tile 1: Quick-Settings Panel
        self.draw_tile_chrome(
            layout.quick_settings,
            "QUICK SETTINGS & PERSONA SWITCHER (Trusted Input)",
            false,
            p.accent_color,
        );
        let s = p.settings;
        for &(id, rect) in &layout.toggle_boxes {
            let (label, state_label, badge_col) = match id {
                QuickToggleId::Wifi => (
                    "Wi-Fi Radio",
                    if s.wifi_on { "ON" } else { "OFF" },
                    if s.wifi_on { COL_GREEN } else { TEXT_MUTED },
                ),
                QuickToggleId::Bluetooth => (
                    "Bluetooth",
                    if s.bluetooth_on { "ON" } else { "OFF" },
                    if s.bluetooth_on { COL_GREEN } else { TEXT_MUTED },
                ),
                QuickToggleId::Vpn => (
                    "WireGuard VPN",
                    if s.vpn_on { "UP (Noise)" } else { "DOWN (DROP)" },
                    if s.vpn_on { COL_GREEN } else { COL_RED },
                ),
                QuickToggleId::Tor => (
                    "Tor / Arti",
                    if s.tor_on { "ON (Isol)" } else { "OFF (DROP)" },
                    if s.tor_on { COL_GREEN } else { COL_RED },
                ),
                QuickToggleId::Persona => ("Persona", p.name, p.accent_color),
                QuickToggleId::Camera => ("Camera Sensor", "LOCKED OFF", COL_RED),
                QuickToggleId::Mic => ("Microphone", "LOCKED OFF", COL_RED),
            };
            self.fill_rect(rect.x, rect.y, rect.w, rect.h, 0x001D_2638);
            self.draw_border(rect, BORDER_SUBTLE);
            self.draw_text(rect.x + 12, rect.y + 13, label, TEXT_MAIN, 1, rect.x + 220);
            self.fill_rect(rect.x + rect.w - 110, rect.y + 6, 98, 22, badge_col);
            self.draw_text(
                rect.x + rect.w - 102,
                rect.y + 13,
                state_label,
                0x00FF_FFFF,
                1,
                rect.x + rect.w - 6,
            );
        }

        // 3. Tile 2: Limited-Capability Ring 3 App
        self.draw_tile_chrome(
            layout.limited_app,
            "APP TILE: hello_limited_app.happ (Ring 3 / libc-lite)",
            false,
            p.accent_color,
        );
        let _ = self.draw_ansi_block(layout.limited_app, app_text, 24);

        // 4. Non-Overlayable Top Kernel Bar + Tamper-Evident Hardware Privacy Indicator
        self.fill_rect(0, 0, SCREEN_W, KERNEL_BAR_H, BG_BAR);
        self.fill_rect(0, KERNEL_BAR_H - 2, SCREEN_W, 2, p.accent_color);
        self.draw_text(14, 10, "HUNT OS v0.1", 0x00FF_FFFF, 1, 140);

        let sas_col = if input.sas_armed { COL_AMBER } else { TEXT_MUTED };
        let sas_txt = if input.sas_armed {
            "[TRUSTED PATH: SAS ACTIVE]"
        } else {
            "[UNTRUSTED FOCUS]"
        };
        self.draw_text(140, 10, sas_txt, sas_col, 1, 360);

        self.draw_text(380, 10, "Persona:", TEXT_MUTED, 1, 450);
        self.draw_text(440, 10, p.name, p.accent_color, 1, 560);
        self.draw_text(
            560,
            10,
            if s.tor_on { "TOR:ON" } else { "TOR:OFF" },
            if s.tor_on { 0x005A_F78E } else { 0x00FF_5C57 },
            1,
            640,
        );
        self.draw_text(
            640,
            10,
            if s.vpn_on { "VPN:ON" } else { "VPN:OFF" },
            if s.vpn_on { 0x005A_F78E } else { 0x00FF_5C57 },
            1,
            730,
        );
        self.draw_text(745, 10, "CAM=OFF MIC=OFF", 0x005A_F78E, 1, 980);

        // Hardware tamper-evident perimeter corner block
        self.fb.draw_privacy_indicator(s.camera_on, s.mic_on);

        // 5. Top-most Pointer Sprite Layer
        self.draw_cursor(input.cursor_x, input.cursor_y);
        self.frame_count += 1;
    }
}

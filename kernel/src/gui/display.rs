// ============================================================================
// Hunt OS - Logical 640x480x16 Display Layer, Double Buffer, Damage Rects &
// Integer-Scaled GOP Blitter (0 `unsafe` tokens; enforced via page tables).
// Specs: docs/HUNTUI_SPEC.md
//   - Logical resolution: 640x480 (80x60 cells of 8x8), 4-bpp (16 colors)
//   - Stride: 512 bytes/row -> 8 scanlines = 4096 bytes = 1 exact x86_64 4KB page
//   - Kernel Trusted Bar: rows 0..24 (3 text rows = 3 exact 4KB pages, U=0)
//   - Ring 3 Surface: rows 24..480 (57 text rows = 57 pages, U=1)
//   - Front shadow buffer: 0x00A4_0000..0x00A7_C000 (U=0 Supervisor-Only)
//   - 30 fps cap (`MIN_FRAME_INTERVAL_MS = 33`)
// ============================================================================

use core::sync::atomic::{AtomicU8, Ordering};
use crate::drivers::framebuffer::Framebuffer;
use crate::gui::font::glyph8;

const ZERO_U8: AtomicU8 = AtomicU8::new(0);
static BOOT_FINGERPRINT_GRID: [AtomicU8; 16] = [ZERO_U8; 16];
static BOOT_DIGEST_SHORT: [AtomicU8; 4] = [ZERO_U8; 4];

/// Store 4x4 boot fingerprint colors (derived from kernel SHA-256) for Kernel Trusted Bar & Boot Screen.
pub fn store_boot_fingerprint(digest: &[u8; 32]) {
    for (idx, slot) in BOOT_FINGERPRINT_GRID.iter().enumerate() {
        let b0 = digest[idx * 2];
        let b1 = digest[idx * 2 + 1];
        let color = ((b0 ^ b1) % 14) + 1; // Hunt palette 1..14 (non-Obsidian)
        slot.store(color, Ordering::Release);
    }
    for (i, slot) in BOOT_DIGEST_SHORT.iter().enumerate() {
        slot.store(digest[i], Ordering::Release);
    }
}

pub fn get_boot_fingerprint_grid() -> [u8; 16] {
    let mut out = [1u8; 16];
    for (i, slot) in BOOT_FINGERPRINT_GRID.iter().enumerate() {
        let v = slot.load(Ordering::Acquire);
        out[i] = if v == 0 { ((i as u8) % 14) + 1 } else { v & 0x0F };
    }
    out
}

pub fn get_boot_digest_short() -> [u8; 4] {
    [
        BOOT_DIGEST_SHORT[0].load(Ordering::Acquire),
        BOOT_DIGEST_SHORT[1].load(Ordering::Acquire),
        BOOT_DIGEST_SHORT[2].load(Ordering::Acquire),
        BOOT_DIGEST_SHORT[3].load(Ordering::Acquire),
    ]
}

pub const LOGICAL_W: usize = 640;
pub const LOGICAL_H: usize = 480;
pub const LOGICAL_STRIDE: usize = 512; // 320 active 4-bpp bytes + 192 pad -> 512 * 8 = 4096 B/row
pub const SURFACE_BYTES: usize = LOGICAL_STRIDE * LOGICAL_H; // 245,760 B (60 x 4KB pages)
pub const TRUSTED_BAR_ROWS: usize = 3;
pub const TRUSTED_BAR_PX: usize = TRUSTED_BAR_ROWS * 8; // 24 px -> 3 exact 4KB pages

pub const BACK_SURFACE_PHYS: u64 = 0x00A0_0000; // Pages 0..3 U=0 (Trusted Bar), 3..60 U=1 (Ring 3)
pub const FRONT_SURFACE_PHYS: u64 = 0x00A4_0000; // Pages 64..124 U=0 (Supervisor-Only Front Buffer)

pub const FPS_CAP: u32 = 30;
pub const MIN_FRAME_INTERVAL_MS: u64 = 33;
pub const MAX_DAMAGE_RECTS: usize = 16;

/// Accessible 16-color Hunt Palette (`0..15`) matching `docs/HUNTUI_SPEC.md`.
pub static HUNT_PALETTE_RGB: [u32; 16] = [
    0x0007_0A10, //  0: Obsidian      (Letterbox / Trusted Bar BG)
    0x000E_141F, //  1: Midnight      (Primary Workspace / Tile BG)
    0x0018_2234, //  2: SlateSurface  (Titlebar / Button BG)
    0x0033_4155, //  3: SteelBorder   (Inactive Border)
    0x0094_A3B8, //  4: MutedAsh      (Secondary / Hint Text)
    0x00E2_E8F0, //  5: CloudText     (Primary Body Text)
    0x00F8_FAFC, //  6: PureSnow      (Titles / Cursor / Badge Text)
    0x00B9_1C1C, //  7: DeepCrimson   (Blocked / KillSwitch Badge BG)
    0x00FF_6B6B, //  8: AlertRed      (Errors / Locked FG)
    0x0015_803D, //  9: ForestGreen   (Tunnel UP / OK Badge BG)
    0x004A_DE80, // 10: MintGreen     (CAM=OFF MIC=OFF / Healthy FG)
    0x00B4_5309, // 11: DeepAmber     (SAS Armed Warning Pill BG)
    0x00FB_BF24, // 12: BrightAmber   (Caution / Ephemeral Accent)
    0x0043_38CA, // 13: DeepIndigo    (Anon-Tor Persona Badge BG)
    0x0038_BDF8, // 14: SkyCyan       (Active Focus Border / WireGuard)
    0x00C0_84FC, // 15: VioletGlow    (Capability Tag Highlight)
];

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl DamageRect {
    pub const fn full_client() -> Self {
        Self {
            x: 0,
            y: TRUSTED_BAR_PX as u16,
            w: LOGICAL_W as u16,
            h: (LOGICAL_H - TRUSTED_BAR_PX) as u16,
        }
    }

    pub const fn trusted_bar() -> Self {
        Self {
            x: 0,
            y: 0,
            w: LOGICAL_W as u16,
            h: TRUSTED_BAR_PX as u16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayViewport {
    pub gop_w: usize,
    pub gop_h: usize,
    pub scale: usize,
    pub view_w: usize,
    pub view_h: usize,
    pub pad_x: usize,
    pub pad_y: usize,
}

impl DisplayViewport {
    /// Compute centered integer scaling factor and letterbox offsets from native GOP dimensions.
    pub fn compute(gop_w: usize, gop_h: usize) -> Result<Self, &'static str> {
        if gop_w < LOGICAL_W || gop_h < LOGICAL_H {
            return Err("GOP framebuffer smaller than minimum 640x480 HuntUI logical size");
        }
        let sx = gop_w / LOGICAL_W;
        let sy = gop_h / LOGICAL_H;
        let scale = sx.min(sy).max(1);
        let view_w = LOGICAL_W * scale;
        let view_h = LOGICAL_H * scale;
        let pad_x = (gop_w - view_w) / 2;
        let pad_y = (gop_h - view_h) / 2;
        Ok(Self {
            gop_w,
            gop_h,
            scale,
            view_w,
            view_h,
            pad_x,
            pad_y,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentOutcome {
    Presented { pixels_updated: usize },
    Capped30Fps,
}

pub struct DisplayController {
    pub viewport: DisplayViewport,
    pub last_present_ms: u64,
    pub frames_presented: u64,
    pub frames_throttled_30fps: u64,
    pub letterbox_cleared: bool,
}

impl DisplayController {
    pub fn new(gop_w: usize, gop_h: usize) -> Result<Self, &'static str> {
        let viewport = DisplayViewport::compute(gop_w, gop_h)?;
        Ok(Self {
            viewport,
            last_present_ms: 0,
            frames_presented: 0,
            frames_throttled_30fps: 0,
            letterbox_cleared: false,
        })
    }

    /// Clear outer letterbox/pillarbox margins cleanly to Obsidian (`#070A10`).
    pub fn clear_letterbox(&mut self, fb: &Framebuffer) {
        if fb.base == 0 {
            return;
        }
        let bg = HUNT_PALETTE_RGB[0];
        let vp = self.viewport;
        if vp.pad_y > 0 {
            fb.draw_rect(0, 0, vp.gop_w, vp.pad_y, bg);
            let bot_y = vp.pad_y + vp.view_h;
            if bot_y < vp.gop_h {
                fb.draw_rect(0, bot_y, vp.gop_w, vp.gop_h - bot_y, bg);
            }
        }
        if vp.pad_x > 0 {
            fb.draw_rect(0, vp.pad_y, vp.pad_x, vp.view_h, bg);
            let right_x = vp.pad_x + vp.view_w;
            if right_x < vp.gop_w {
                fb.draw_rect(right_x, vp.pad_y, vp.gop_w - right_x, vp.view_h, bg);
            }
        }
        self.letterbox_cleared = true;
    }

    /// Commit damaged rectangles from Double Buffer (`back` -> `front`) with integer-scaled
    /// blit onto physical GOP framebuffer, strictly enforcing 30 fps cap when `enforce_fps_cap` is true.
    pub fn present_damage(
        &mut self,
        fb: &Framebuffer,
        back: &[u8],
        front: &mut [u8],
        rects: &[DamageRect],
        min_allowed_y: usize,
        now_ms: u64,
        enforce_fps_cap: bool,
        force_full: bool,
    ) -> PresentOutcome {
        if enforce_fps_cap
            && self.frames_presented > 0
            && now_ms.saturating_sub(self.last_present_ms) < MIN_FRAME_INTERVAL_MS
        {
            self.frames_throttled_30fps += 1;
            return PresentOutcome::Capped30Fps;
        }

        if !self.letterbox_cleared {
            self.clear_letterbox(fb);
        }

        let vp = self.viewport;
        let mut pixels_updated = 0usize;

        for rect in rects.iter().take(MAX_DAMAGE_RECTS) {
            let x0 = (rect.x as usize).min(LOGICAL_W);
            let y0 = (rect.y as usize).max(min_allowed_y).min(LOGICAL_H);
            let x1 = (rect.x as usize + rect.w as usize).min(LOGICAL_W);
            let y1 = (rect.y as usize + rect.h as usize).min(LOGICAL_H);
            if x0 >= x1 || y0 >= y1 {
                continue;
            }

            let bx0 = x0 >> 1;
            let bx1 = (x1 + 1) >> 1;

            for ly in y0..y1 {
                let row_off = ly * LOGICAL_STRIDE;
                if row_off + bx1 > back.len() || row_off + bx1 > front.len() {
                    break;
                }
                for bx in bx0..bx1 {
                    let b_new = back[row_off + bx];
                    if !force_full && b_new == front[row_off + bx] {
                        continue;
                    }
                    front[row_off + bx] = b_new;

                    let px_even = bx << 1;
                    let c0 = HUNT_PALETTE_RGB[(b_new & 0x0F) as usize];
                    let c1 = HUNT_PALETTE_RGB[((b_new >> 4) & 0x0F) as usize];

                    if fb.base != 0 {
                        let gx0 = vp.pad_x + px_even * vp.scale;
                        let gy = vp.pad_y + ly * vp.scale;
                        if vp.scale == 1 {
                            fb.put_pixel(gx0, gy, c0);
                            if px_even + 1 < LOGICAL_W {
                                fb.put_pixel(gx0 + 1, gy, c1);
                            }
                        } else {
                            fb.draw_rect(gx0, gy, vp.scale, vp.scale, c0);
                            if px_even + 1 < LOGICAL_W {
                                fb.draw_rect(gx0 + vp.scale, gy, vp.scale, vp.scale, c1);
                            }
                        }
                    }
                    pixels_updated += 2;
                }
            }
        }

        self.last_present_ms = now_ms;
        self.frames_presented += 1;
        PresentOutcome::Presented { pixels_updated }
    }
}

/// Write a single pixel (`0..15`) into a 4-bpp logical `640x480x16` buffer (stride 512).
#[inline]
pub fn put_pixel_4bpp(buf: &mut [u8], x: usize, y: usize, color_idx: u8) {
    if x >= LOGICAL_W || y >= LOGICAL_H {
        return;
    }
    let idx = y * LOGICAL_STRIDE + (x >> 1);
    if idx >= buf.len() {
        return;
    }
    let c = color_idx & 0x0F;
    if (x & 1) == 0 {
        buf[idx] = (buf[idx] & 0xF0) | c;
    } else {
        buf[idx] = (buf[idx] & 0x0F) | (c << 4);
    }
}

/// Fill rectangle (`color_idx` in `0..15`) inside 4-bpp logical surface.
pub fn fill_rect_4bpp(buf: &mut [u8], x: usize, y: usize, w: usize, h: usize, color_idx: u8) {
    let x1 = (x + w).min(LOGICAL_W);
    let y1 = (y + h).min(LOGICAL_H);
    for row in y..y1 {
        for col in x..x1 {
            put_pixel_4bpp(buf, col, row, color_idx);
        }
    }
}

/// Draw crisp 8x8 Hunt bitmap text into 4-bpp logical surface.
pub fn draw_text_4bpp(buf: &mut [u8], mut x: usize, y: usize, text: &str, fg: u8, bg: Option<u8>, max_x: usize) {
    for &b in text.as_bytes() {
        if x + 8 > max_x {
            break;
        }
        let g = glyph8(b);
        for (row, &bits) in g.iter().enumerate() {
            for col in 0..8usize {
                if (bits & (0x80 >> col)) != 0 {
                    put_pixel_4bpp(buf, x + col, y + row, fg);
                } else if let Some(bcol) = bg {
                    put_pixel_4bpp(buf, x + col, y + row, bcol);
                }
            }
        }
        x += 8;
    }
}

/// Draw a crisp 4x4 color-grid icon (`16x16` logical pixels when `cell_px = 4`) from `[u8; 16]`.
pub fn draw_fingerprint_grid_4bpp(
    buf: &mut [u8],
    x0: usize,
    y0: usize,
    cell_px: usize,
    grid: &[u8; 16],
) {
    let total = cell_px * 4;
    if x0 > 0 && y0 > 0 {
        fill_rect_4bpp(buf, x0 - 1, y0 - 1, total + 2, total + 2, 3); // SteelBorder frame
    }
    for r in 0..4usize {
        for c in 0..4usize {
            let color = grid[r * 4 + c] & 0x0F;
            fill_rect_4bpp(buf, x0 + c * cell_px, y0 + r * cell_px, cell_px, cell_px, color);
        }
    }
}

fn format_cap_count_label(count: usize, buf: &mut [u8; 8]) -> &str {
    buf[..5].copy_from_slice(b"CAPS:");
    let c = count.min(99);
    let len = if c >= 10 {
        buf[5] = b'0' + (c / 10) as u8;
        buf[6] = b'0' + (c % 10) as u8;
        7
    } else {
        buf[5] = b'0' + c as u8;
        6
    };
    core::str::from_utf8(&buf[..len]).unwrap_or("CAPS:0")
}

/// Stamp the Kernel-Owned Trusted Bar strictly into rows `[0..TRUSTED_BAR_PX)` of the logical surface.
/// Contains: 4x4 boot fingerprint grid, SAS indicator, Persona, Tor/VPN lights, Kill-Switch state,
/// focused app capability count, and hardware Cam/Mic privacy lights.
pub fn draw_trusted_bar_logical(
    back: &mut [u8],
    persona_name: &str,
    tor_on: bool,
    vpn_on: bool,
    sas_armed: bool,
    cam_on: bool,
    mic_on: bool,
    killswitch_strict: bool,
    focused_cap_count: usize,
) {
    fill_rect_4bpp(back, 0, 0, LOGICAL_W, TRUSTED_BAR_PX - 2, 0); // Obsidian BG
    fill_rect_4bpp(back, 0, TRUSTED_BAR_PX - 2, LOGICAL_W, 2, 14); // SkyCyan divider

    // 1. 4x4 Kernel Boot Fingerprint Grid (`x = 4..20, y = 3..19`)
    let grid = get_boot_fingerprint_grid();
    draw_fingerprint_grid_4bpp(back, 4, 3, 4, &grid);

    // 2. Identity & SAS Attention Status (`x = 24..100`)
    draw_text_4bpp(back, 24, 6, "HUNT", 6, Some(0), 58);
    let (sas_s, sas_fg) = if sas_armed { ("[SAS]", 12) } else { ("[LCK]", 4) };
    draw_text_4bpp(back, 60, 6, sas_s, sas_fg, Some(0), 102);

    // 3. Active Persona (`x = 106..182`)
    fill_rect_4bpp(back, 106, 3, 76, 16, 13);
    draw_text_4bpp(back, 108, 7, persona_name, 6, Some(13), 180);

    // 4. Tor & VPN Status Lights (`x = 186..304`)
    fill_rect_4bpp(back, 186, 6, 6, 10, if tor_on { 10 } else { 8 });
    draw_text_4bpp(back, 194, 7, "TOR", if tor_on { 10 } else { 8 }, Some(0), 220);

    fill_rect_4bpp(back, 224, 6, 6, 10, if vpn_on { 10 } else { 8 });
    draw_text_4bpp(back, 232, 7, "VPN", if vpn_on { 10 } else { 8 }, Some(0), 260);

    // 5. Kernel Kill-Switch State (`x = 266..334`)
    let (ks_txt, ks_bg) = if !killswitch_strict {
        ("KS:OFF", 11)
    } else if !tor_on && !vpn_on {
        ("KS:BLK", 7)
    } else {
        ("KS:ARM", 9)
    };
    fill_rect_4bpp(back, 266, 3, 56, 16, ks_bg);
    draw_text_4bpp(back, 270, 7, ks_txt, 6, Some(ks_bg), 320);

    // 6. Focused App Capability Count (`x = 328..396`)
    let mut cap_buf = [0u8; 8];
    let cap_lbl = format_cap_count_label(focused_cap_count, &mut cap_buf);
    fill_rect_4bpp(back, 328, 3, 62, 16, 2);
    draw_text_4bpp(back, 332, 7, cap_lbl, 15, Some(2), 388);

    // 7. Hardware Camera & Mic Lights (`x = 396..636`)
    let cam_bg = if cam_on { 7 } else { 9 };
    let cam_pip = if cam_on { 8 } else { 10 };
    fill_rect_4bpp(back, 396, 3, 114, 16, cam_bg);
    fill_rect_4bpp(back, 400, 6, 6, 10, cam_pip);
    draw_text_4bpp(
        back,
        410,
        7,
        if cam_on { "CAM:LIVE!" } else { "CAM:OFF  " },
        6,
        Some(cam_bg),
        508,
    );

    let mic_bg = if mic_on { 7 } else { 9 };
    let mic_pip = if mic_on { 8 } else { 10 };
    fill_rect_4bpp(back, 514, 3, 120, 16, mic_bg);
    fill_rect_4bpp(back, 518, 6, 6, 10, mic_pip);
    draw_text_4bpp(
        back,
        528,
        7,
        if mic_on { "MIC:LIVE!" } else { "MIC:OFF  " },
        6,
        Some(mic_bg),
        632,
    );
}

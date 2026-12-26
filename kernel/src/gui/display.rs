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

use crate::drivers::framebuffer::Framebuffer;
use crate::gui::font::glyph8;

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

/// Stamp the Kernel-Owned Trusted Bar strictly into rows `[0..TRUSTED_BAR_PX)` of the logical surface.
pub fn draw_trusted_bar_logical(
    back: &mut [u8],
    persona_name: &str,
    tor_on: bool,
    vpn_on: bool,
    sas_armed: bool,
    cam_on: bool,
    mic_on: bool,
) {
    fill_rect_4bpp(back, 0, 0, LOGICAL_W, TRUSTED_BAR_PX - 2, 0); // Obsidian BG
    fill_rect_4bpp(back, 0, TRUSTED_BAR_PX - 2, LOGICAL_W, 2, 14); // SkyCyan divider
    draw_text_4bpp(back, 8, 4, "HUNT OS", 6, Some(0), 72);
    let (sas_s, sas_fg) = if sas_armed { ("[SAS:ON]", 12) } else { ("[SAS:OFF]", 4) };
    draw_text_4bpp(back, 80, 4, sas_s, sas_fg, Some(0), 160);
    draw_text_4bpp(back, 168, 4, persona_name, 14, Some(0), 280);
    draw_text_4bpp(
        back,
        288,
        4,
        if tor_on { "TOR:ON" } else { "TOR:OFF" },
        if tor_on { 10 } else { 8 },
        Some(0),
        352,
    );
    draw_text_4bpp(
        back,
        360,
        4,
        if vpn_on { "VPN:ON" } else { "VPN:OFF" },
        if vpn_on { 10 } else { 8 },
        Some(0),
        424,
    );
    let cam_bg = if cam_on || mic_on { 7 } else { 9 };
    fill_rect_4bpp(back, 440, 2, 192, 18, cam_bg);
    draw_text_4bpp(
        back,
        448,
        6,
        if cam_on || mic_on { "CAM/MIC:ACTIVE!" } else { "CAM=OFF MIC=OFF" },
        6,
        Some(cam_bg),
        628,
    );
}

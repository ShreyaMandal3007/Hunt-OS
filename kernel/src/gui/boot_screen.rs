// ============================================================================
// Hunt OS - New-Style 640x480x16 HuntUI Staged Boot Screen
// Renders each kernel initialization stage live on the integer-scaled GOP
// surface using the 16-color Hunt palette, double-line box frames, `8x8` font,
// progress bar, and the 4x4 tamper-evident boot fingerprint grid.
// Zero heap allocations, zero `unsafe`.
// ============================================================================

use crate::drivers::framebuffer::Framebuffer;
use crate::gui::display::{
    draw_fingerprint_grid_4bpp, draw_text_4bpp, fill_rect_4bpp, get_boot_digest_short,
    get_boot_fingerprint_grid, DamageRect, DisplayController, LOGICAL_H, LOGICAL_W,
};
use crate::gui::font::{box_idx, glyph8_by_idx};
use crate::serial_print;
use crate::syscall::with_display_surfaces;

pub const BOOT_STAGE_COUNT: usize = 7;

pub const BOOT_STAGE_NAMES: [&str; BOOT_STAGE_COUNT] = [
    "1/7 Crypto & Kernel SHA-256 Digest",
    "2/7 CPU GDT / TSS / IDT / APIC Timer",
    "3/7 Capability Engine Isolation",
    "4/7 Drivers: PCI / USB Firewall / PS2",
    "5/7 HuntUI Ring 3 Desktop & Shell",
    "6/7 Crypto Audit & Encrypted VFS/LFS",
    "7/7 Network Tor / WireGuard & Hardening",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootStageStatus {
    Pending,
    Running,
    Done,
    Failed,
}

impl BootStageStatus {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Pending => "[WAIT]",
            Self::Running => "[LOAD]",
            Self::Done => "[ OK ]",
            Self::Failed => "[FAIL]",
        }
    }

    pub const fn color_idx(self) -> u8 {
        match self {
            Self::Pending => 4,  // MutedAsh
            Self::Running => 12, // BrightAmber
            Self::Done => 10,    // MintGreen
            Self::Failed => 8,   // AlertRed
        }
    }
}

pub struct BootScreen {
    fb: Framebuffer,
    disp: Option<DisplayController>,
    pub statuses: [BootStageStatus; BOOT_STAGE_COUNT],
}

impl BootScreen {
    pub fn init() -> Self {
        let fb = Framebuffer::init_bochs_vbe(1024, 768)
            .unwrap_or_else(|_| Framebuffer::new(0, 0, 0, 0, 0));
        let disp = if fb.base != 0 {
            DisplayController::new(fb.width, fb.height).ok()
        } else {
            None
        };
        let mut bs = Self {
            fb,
            disp,
            statuses: [BootStageStatus::Pending; BOOT_STAGE_COUNT],
        };
        bs.render_full();
        bs
    }

    fn draw_box_4bpp(buf: &mut [u8], col0: usize, row0: usize, w: usize, h: usize, fg: u8, bg: u8) {
        let (tl, tr, bl, br, hz, vt) = (
            box_idx::TL_DOUBLE,
            box_idx::TR_DOUBLE,
            box_idx::BL_DOUBLE,
            box_idx::BR_DOUBLE,
            box_idx::H_DOUBLE,
            box_idx::V_DOUBLE,
        );
        let col1 = col0 + w - 1;
        let row1 = row0 + h - 1;
        let draw_glyph = |b: &mut [u8], cx: usize, cy: usize, code: u8| {
            let bits_rows = glyph8_by_idx(code);
            let px0 = cx * 8;
            let py0 = cy * 8;
            for (dy, &bits) in bits_rows.iter().enumerate() {
                for dx in 0..8usize {
                    let col = if (bits & (0x80 >> dx)) != 0 { fg } else { bg };
                    crate::gui::display::put_pixel_4bpp(b, px0 + dx, py0 + dy, col);
                }
            }
        };
        draw_glyph(buf, col0, row0, tl);
        draw_glyph(buf, col1, row0, tr);
        draw_glyph(buf, col0, row1, bl);
        draw_glyph(buf, col1, row1, br);
        for c in (col0 + 1)..col1 {
            draw_glyph(buf, c, row0, hz);
            draw_glyph(buf, c, row1, hz);
        }
        for r in (row0 + 1)..row1 {
            draw_glyph(buf, col0, r, vt);
            draw_glyph(buf, col1, r, vt);
        }
    }

    fn draw_stage_row(buf: &mut [u8], stage_idx: usize, st: BootStageStatus) {
        let y = 148 + stage_idx * 30;
        fill_rect_4bpp(buf, 36, y, 568, 22, 2); // SlateSurface row strip
        fill_rect_4bpp(buf, 40, y + 7, 6, 8, st.color_idx());
        draw_text_4bpp(buf, 54, y + 7, st.tag(), st.color_idx(), Some(2), 112);
        draw_text_4bpp(
            buf,
            120,
            y + 7,
            BOOT_STAGE_NAMES[stage_idx],
            if st == BootStageStatus::Pending { 4 } else { 5 },
            Some(2),
            596,
        );
    }

    fn draw_progress_bar(buf: &mut [u8], statuses: &[BootStageStatus; BOOT_STAGE_COUNT]) {
        let done_cnt = statuses.iter().filter(|&&s| s == BootStageStatus::Done).count();
        fill_rect_4bpp(buf, 36, 384, 568, 20, 0);
        let fill_w = (done_cnt * 564) / BOOT_STAGE_COUNT;
        if fill_w > 0 {
            fill_rect_4bpp(buf, 38, 386, fill_w, 16, 14); // SkyCyan bar
        }
    }

    pub fn render_full(&mut self) {
        let Some(ref mut disp) = self.disp else {
            return;
        };
        let fb = &self.fb;
        let statuses = self.statuses;
        with_display_surfaces(true, |back, front, _| {
            fill_rect_4bpp(back, 0, 0, LOGICAL_W, LOGICAL_H, 1); // Midnight canvas
            Self::draw_box_4bpp(back, 1, 3, 78, 56, 14, 1); // Double SkyCyan frame inside client area
            fill_rect_4bpp(back, 16, 32, 608, 92, 0); // Header banner Obsidian

            // 4x4 Boot Fingerprint Grid (`24x24` px) + SHA-256 summary
            let grid = get_boot_fingerprint_grid();
            draw_fingerprint_grid_4bpp(back, 36, 48, 6, &grid);

            draw_text_4bpp(back, 76, 48, "HUNT OS  //  CAPABILITY PRIVACY KERNEL", 6, Some(0), 600);
            let d = get_boot_digest_short();
            let mut hex_msg = [0u8; 24];
            hex_msg[..10].copy_from_slice(b"BOOT-SHA: ");
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for (i, &b) in d.iter().enumerate() {
                hex_msg[10 + i * 2] = HEX[(b >> 4) as usize];
                hex_msg[10 + i * 2 + 1] = HEX[(b & 0xF) as usize];
            }
            hex_msg[18..24].copy_from_slice(b"..    ");
            let hs = core::str::from_utf8(&hex_msg[..20]).unwrap_or("BOOT-SHA: ...");
            draw_text_4bpp(back, 76, 68, hs, 14, Some(0), 420);
            draw_text_4bpp(back, 76, 88, "640x480x16 HuntUI Staged Boot", 4, Some(0), 600);

            for (idx, &st) in statuses.iter().enumerate() {
                Self::draw_stage_row(back, idx, st);
            }
            Self::draw_progress_bar(back, &statuses);

            let _ = disp.present_damage(
                fb,
                back,
                front,
                &[DamageRect { x: 0, y: 0, w: LOGICAL_W as u16, h: LOGICAL_H as u16 }],
                0,
                1,
                false,
                true,
            );
        });
    }

    pub fn update_stage(&mut self, stage_idx: usize, status: BootStageStatus) {
        if stage_idx >= BOOT_STAGE_COUNT {
            return;
        }
        self.statuses[stage_idx] = status;
        let _ = serial_print("[BOOT-SCREEN] Stage ");
        let msg = BOOT_STAGE_NAMES[stage_idx];
        let _ = serial_print(msg);
        let _ = serial_print(" -> ");
        let _ = serial_print(status.tag());
        let _ = serial_print("\n");

        let Some(ref mut disp) = self.disp else {
            return;
        };
        let fb = &self.fb;
        let statuses = self.statuses;
        let y = 148 + stage_idx * 30;
        with_display_surfaces(false, |back, front, _| {
            if stage_idx == 0 {
                // Refresh 4x4 grid & SHA digest once Stage 0 computes kernel digest
                let grid = get_boot_fingerprint_grid();
                draw_fingerprint_grid_4bpp(back, 36, 48, 6, &grid);
            let _ = disp.present_damage(
                    fb,
                    back,
                    front,
                    &[DamageRect { x: 32, y: 44, w: 32, h: 32 }],
                    0,
                    2 + stage_idx as u64,
                    false,
                    false,
                );
            }
            Self::draw_stage_row(back, stage_idx, status);
            Self::draw_progress_bar(back, &statuses);
            let _ = disp.present_damage(
                fb,
                back,
                front,
                &[
                    DamageRect { x: 36, y: y as u16, w: 568, h: 22 },
                    DamageRect { x: 36, y: 384, w: 568, h: 20 },
                ],
                0,
                3 + stage_idx as u64,
                false,
                false,
            );
        });
    }
}

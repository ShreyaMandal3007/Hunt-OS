// ============================================================================
// Hunt OS - 80x60 16-Color Text-Cell Renderer, Box-Drawing, Scroll & Cursor Blink
// Pure safe `no_std` module (0 heap allocations, 0 `unsafe`), shared by both
// Ring 3 `compositor_svc` and kernel verification suites.
// ============================================================================

use super::font::{box_idx, glyph8_by_idx, glyph_index};

pub const TEXT_COLS: usize = 80;
pub const TEXT_ROWS: usize = 60;
pub const CELL_COUNT: usize = TEXT_COLS * TEXT_ROWS;
pub const TEXT_BAR_ROWS: usize = 3; // Rows 0..2 reserved for Kernel Trusted Bar

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextCell {
    pub code: u8,
    pub attr: u8, // high nibble = bg (0..15), low nibble = fg (0..15)
}

impl TextCell {
    pub const fn new(code: u8, fg: u8, bg: u8) -> Self {
        Self {
            code,
            attr: ((bg & 0x0F) << 4) | (fg & 0x0F),
        }
    }

    #[inline]
    pub const fn fg(self) -> u8 {
        self.attr & 0x0F
    }

    #[inline]
    pub const fn bg(self) -> u8 {
        (self.attr >> 4) & 0x0F
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorState {
    pub col: usize,
    pub row: usize,
    pub visible: bool,
    pub blink_on: bool,
    pub blink_period_frames: u16,
    pub frame_ticks: u16,
    prev_rendered: Option<(usize, usize, bool)>,
}

impl CursorState {
    pub const fn new() -> Self {
        Self {
            col: 0,
            row: TEXT_BAR_ROWS,
            visible: true,
            blink_on: true,
            blink_period_frames: 15, // 0.5s blink toggle at 30 fps cap
            frame_ticks: 0,
            prev_rendered: None,
        }
    }

    /// Advance 1 frame; toggles `blink_on` every `blink_period_frames`. Returns `true` if phase toggled.
    pub fn tick_blink(&mut self) -> bool {
        if !self.visible || self.blink_period_frames == 0 {
            return false;
        }
        self.frame_ticks = self.frame_ticks.saturating_add(1);
        if self.frame_ticks >= self.blink_period_frames {
            self.frame_ticks = 0;
            self.blink_on = !self.blink_on;
            return true;
        }
        false
    }

    pub fn set_blink(&mut self, visible: bool, blink_on: bool) {
        self.visible = visible;
        self.blink_on = blink_on;
    }

    pub fn move_to(&mut self, col: usize, row: usize) {
        self.col = col.min(TEXT_COLS - 1);
        self.row = row.clamp(TEXT_BAR_ROWS, TEXT_ROWS - 1);
    }
}

pub struct TextCellSurface {
    pub cells: [TextCell; CELL_COUNT],
    dirty: [bool; CELL_COUNT],
    pub cursor: CursorState,
}

impl TextCellSurface {
    pub const fn new() -> Self {
        Self {
            cells: [TextCell::new(0, 5, 1); CELL_COUNT],
            dirty: [true; CELL_COUNT],
            cursor: CursorState::new(),
        }
    }

    #[inline]
    fn idx(col: usize, row: usize) -> usize {
        row * TEXT_COLS + col
    }

    pub fn clear_client(&mut self, fg: u8, bg: u8) {
        let blank = TextCell::new(0, fg, bg);
        for r in TEXT_BAR_ROWS..TEXT_ROWS {
            for c in 0..TEXT_COLS {
                let i = Self::idx(c, r);
                if self.cells[i] != blank {
                    self.cells[i] = blank;
                    self.dirty[i] = true;
                }
            }
        }
    }

    pub fn mark_all_client_dirty(&mut self) {
        for r in TEXT_BAR_ROWS..TEXT_ROWS {
            for c in 0..TEXT_COLS {
                self.dirty[Self::idx(c, r)] = true;
            }
        }
    }

    pub fn set_cell_idx(&mut self, col: usize, row: usize, code: u8, fg: u8, bg: u8) {
        if col >= TEXT_COLS || row < TEXT_BAR_ROWS || row >= TEXT_ROWS {
            return;
        }
        let cell = TextCell::new(code, fg, bg);
        let i = Self::idx(col, row);
        if self.cells[i] != cell {
            self.cells[i] = cell;
            self.dirty[i] = true;
        }
    }

    pub fn set_cell(&mut self, col: usize, row: usize, ch: char, fg: u8, bg: u8) {
        self.set_cell_idx(col, row, glyph_index(ch), fg, bg);
    }

    pub fn put_str(&mut self, mut col: usize, row: usize, s: &str, fg: u8, bg: u8) {
        if row < TEXT_BAR_ROWS || row >= TEXT_ROWS {
            return;
        }
        for ch in s.chars() {
            if col >= TEXT_COLS {
                break;
            }
            self.set_cell(col, row, ch, fg, bg);
            col += 1;
        }
    }

    /// Render a single or double box-drawing frame using Hunt OS `HUNT_BOX_8X8` glyphs.
    pub fn draw_box(
        &mut self,
        col0: usize,
        row0: usize,
        w: usize,
        h: usize,
        double: bool,
        fg: u8,
        bg: u8,
    ) {
        if w < 2 || h < 2 || col0 + w > TEXT_COLS || row0 < TEXT_BAR_ROWS || row0 + h > TEXT_ROWS {
            return;
        }
        let (tl, tr, bl, br, hz, vt) = if double {
            (
                box_idx::TL_DOUBLE,
                box_idx::TR_DOUBLE,
                box_idx::BL_DOUBLE,
                box_idx::BR_DOUBLE,
                box_idx::H_DOUBLE,
                box_idx::V_DOUBLE,
            )
        } else {
            (
                box_idx::TL_SINGLE,
                box_idx::TR_SINGLE,
                box_idx::BL_SINGLE,
                box_idx::BR_SINGLE,
                box_idx::H_SINGLE,
                box_idx::V_SINGLE,
            )
        };
        let col1 = col0 + w - 1;
        let row1 = row0 + h - 1;
        self.set_cell_idx(col0, row0, tl, fg, bg);
        self.set_cell_idx(col1, row0, tr, fg, bg);
        self.set_cell_idx(col0, row1, bl, fg, bg);
        self.set_cell_idx(col1, row1, br, fg, bg);
        for c in (col0 + 1)..col1 {
            self.set_cell_idx(c, row0, hz, fg, bg);
            self.set_cell_idx(c, row1, hz, fg, bg);
        }
        for r in (row0 + 1)..row1 {
            self.set_cell_idx(col0, r, vt, fg, bg);
            self.set_cell_idx(col1, r, vt, fg, bg);
        }
    }

    /// Scroll rectangle `[col0..col1) x [top_row..bot_row)` upward by `lines` rows.
    pub fn scroll_up(
        &mut self,
        top_row: usize,
        bot_row: usize,
        col0: usize,
        col1: usize,
        lines: usize,
        fill_fg: u8,
        fill_bg: u8,
    ) {
        let top = top_row.max(TEXT_BAR_ROWS);
        let bot = bot_row.min(TEXT_ROWS);
        let c1 = col1.min(TEXT_COLS);
        if top >= bot || col0 >= c1 || lines == 0 {
            return;
        }
        let blank = TextCell::new(0, fill_fg, fill_bg);
        let shift = lines.min(bot - top);
        for r in top..(bot - shift) {
            let src_r = r + shift;
            for c in col0..c1 {
                let dst_i = Self::idx(c, r);
                let src_val = self.cells[Self::idx(c, src_r)];
                if self.cells[dst_i] != src_val {
                    self.cells[dst_i] = src_val;
                    self.dirty[dst_i] = true;
                }
            }
        }
        for r in (bot - shift)..bot {
            for c in col0..c1 {
                let dst_i = Self::idx(c, r);
                if self.cells[dst_i] != blank {
                    self.cells[dst_i] = blank;
                    self.dirty[dst_i] = true;
                }
            }
        }
    }

    /// Flush dirty 8x8 cells + cursor blink cell into logical 640x480x16 buffer (`min_y_px = 24`).
    /// Returns bounding dirty pixel rectangle `(x, y, w, h)` if any cell updated.
    pub fn flush_to_4bpp(
        &mut self,
        mut write_px: impl FnMut(usize, usize, u8),
        min_y_px: usize,
    ) -> Option<(u16, u16, u16, u16)> {
        // Ensure previous and current cursor cells are re-rendered whenever blink/pos changes
        let cur_cursor = (self.cursor.col, self.cursor.row, self.cursor.visible && self.cursor.blink_on);
        if self.cursor.prev_rendered != Some(cur_cursor) {
            if let Some((pc, pr, _)) = self.cursor.prev_rendered {
                if pc < TEXT_COLS && pr >= TEXT_BAR_ROWS && pr < TEXT_ROWS {
                    self.dirty[Self::idx(pc, pr)] = true;
                }
            }
            if cur_cursor.0 < TEXT_COLS && cur_cursor.1 >= TEXT_BAR_ROWS && cur_cursor.1 < TEXT_ROWS {
                self.dirty[Self::idx(cur_cursor.0, cur_cursor.1)] = true;
            }
            self.cursor.prev_rendered = Some(cur_cursor);
        }

        let mut min_px_x = usize::MAX;
        let mut min_px_y = usize::MAX;
        let mut max_px_x = 0usize;
        let mut max_px_y = 0usize;
        let mut any = false;

        for row in TEXT_BAR_ROWS..TEXT_ROWS {
            let py0 = row * 8;
            if py0 < min_y_px {
                continue;
            }
            for col in 0..TEXT_COLS {
                let i = Self::idx(col, row);
                if !self.dirty[i] {
                    continue;
                }
                self.dirty[i] = false;
                let cell = self.cells[i];
                let cursor_here =
                    cur_cursor.2 && col == cur_cursor.0 && row == cur_cursor.1;
                let (fg, bg) = if cursor_here {
                    // Inverted solid high-contrast cursor cell (Obsidian on SkyCyan/PureSnow)
                    (0u8, 14u8)
                } else {
                    (cell.fg(), cell.bg())
                };

                let px0 = col * 8;
                let bits_rows = glyph8_by_idx(cell.code);
                for (dy, &bits) in bits_rows.iter().enumerate() {
                    let y = py0 + dy;
                    for dx in 0..8usize {
                        let color = if (bits & (0x80 >> dx)) != 0 { fg } else { bg };
                        write_px(px0 + dx, y, color);
                    }
                }

                any = true;
                min_px_x = min_px_x.min(px0);
                min_px_y = min_px_y.min(py0);
                max_px_x = max_px_x.max(px0 + 8);
                max_px_y = max_px_y.max(py0 + 8);
            }
        }

        if any {
            Some((
                min_px_x as u16,
                min_px_y as u16,
                (max_px_x - min_px_x) as u16,
                (max_px_y - min_px_y) as u16,
            ))
        } else {
            None
        }
    }
}

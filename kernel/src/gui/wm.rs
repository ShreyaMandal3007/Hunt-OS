// ============================================================================
// Hunt OS - Master-Stack Tiling Window Manager (80x60 Cell Grid & GOP Hitboxes)
// Invariant: Tiled windows are non-overlapping, stay strictly inside the
// compositor client area (rows 3..59), and never touch the Top Trusted Bar.
// ============================================================================

pub const SCREEN_W: usize = 1024;
pub const SCREEN_H: usize = 768;
pub const KERNEL_BAR_H: usize = 32; // Exact multiple of 4KB scanline pages (32 * 4096B = 128 KiB)
const GAP: usize = 10;

pub const GRID_COLS: usize = 80;
pub const GRID_ROWS: usize = 60;
pub const GRID_CLIENT_TOP: usize = 3; // Rows 0..2 reserved for Kernel Trusted Bar
pub const GRID_FKEY_ROW: usize = 59;  // Row 59 reserved for F-key strip

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    pub fn contains(&self, px: usize, py: usize) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    pub fn overlaps(&self, other: &Rect) -> bool {
        self.x < other.x + other.w
            && self.x + self.w > other.x
            && self.y < other.y + other.h
            && self.y + self.h > other.y
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellRect {
    pub col: u8,
    pub row: u8,
    pub w: u8,
    pub h: u8,
}

impl CellRect {
    pub const fn contains_cell(&self, c: usize, r: usize) -> bool {
        c >= self.col as usize
            && c < (self.col as usize + self.w as usize)
            && r >= self.row as usize
            && r < (self.row as usize + self.h as usize)
    }

    pub const fn overlaps(&self, other: &Self) -> bool {
        (self.col as usize) < (other.col as usize + other.w as usize)
            && (self.col as usize + self.w as usize) > (other.col as usize)
            && (self.row as usize) < (other.row as usize + other.h as usize)
            && (self.row as usize + self.h as usize) > (other.row as usize)
    }

    pub const fn center_cell(&self) -> (usize, usize) {
        (
            self.col as usize + (self.w as usize) / 2,
            self.row as usize + (self.h as usize) / 2,
        )
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneId {
    Terminal = 0,
    QuickSettings = 1,
    AppTile = 2,
}

impl PaneId {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::QuickSettings,
            2 => Self::AppTile,
            _ => Self::Terminal,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmLayoutMode {
    MasterLeft = 0,
    MasterRight = 1,
}

impl WmLayoutMode {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::MasterRight,
            _ => Self::MasterLeft,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusDir {
    Left,
    Right,
    Up,
    Down,
}

/// Map active persona index (0=Anon-Tor, 1=Work-WG, 2=Research) to Hunt 16-color frame index.
pub const fn persona_palette_color(persona_idx: u8) -> u8 {
    match persona_idx {
        0 => 15, // VioletGlow (Anon-Tor)
        1 => 14, // SkyCyan (Work-WG)
        _ => 12, // BrightAmber (Research)
    }
}

/// Stateful Tiling Window Manager operating strictly on the `80x60` logical cell grid.
/// Maintained by the kernel supervisor and synced into Ring 3 compositor snapshots on start/restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GridWmState {
    pub focused: PaneId,
    pub layout_mode: WmLayoutMode,
    pub panes: [CellRect; 3],
    pub scroll_offsets: [u16; 3],
    pub restart_count: u32,
}

impl GridWmState {
    pub const fn compute_panes_const(mode: WmLayoutMode) -> [CellRect; 3] {
        match mode {
            WmLayoutMode::MasterLeft => [
                CellRect { col: 1, row: 4, w: 48, h: 54 },  // Terminal (master left)
                CellRect { col: 50, row: 4, w: 29, h: 28 }, // QuickSettings (top right)
                CellRect { col: 50, row: 33, w: 29, h: 25 },// AppTile (bottom right)
            ],
            WmLayoutMode::MasterRight => [
                CellRect { col: 31, row: 4, w: 48, h: 54 }, // Terminal (master right)
                CellRect { col: 1, row: 4, w: 29, h: 28 },  // QuickSettings (top left)
                CellRect { col: 1, row: 33, w: 29, h: 25 }, // AppTile (bottom left)
            ],
        }
    }

    pub const fn new() -> Self {
        Self {
            focused: PaneId::Terminal,
            layout_mode: WmLayoutMode::MasterLeft,
            panes: Self::compute_panes_const(WmLayoutMode::MasterLeft),
            scroll_offsets: [0; 3],
            restart_count: 0,
        }
    }

    pub fn validate_geometry(panes: &[CellRect; 3]) -> Result<(), &'static str> {
        for (i, r) in panes.iter().enumerate() {
            if r.w < 4 || r.h < 4 {
                return Err("Grid WM tile smaller than minimum box size");
            }
            if (r.col as usize + r.w as usize) > GRID_COLS {
                return Err("Grid WM tile exceeds 80 columns");
            }
            if (r.row as usize) < GRID_CLIENT_TOP
                || (r.row as usize + r.h as usize) > GRID_FKEY_ROW
            {
                return Err("Grid WM tile violates Trusted Bar or F-key strip");
            }
            for j in (i + 1)..panes.len() {
                if r.overlaps(&panes[j]) {
                    return Err("Grid WM tiles overlap on 80x60 grid");
                }
            }
        }
        Ok(())
    }

    pub fn compute_panes(mode: WmLayoutMode) -> Result<[CellRect; 3], &'static str> {
        let panes = Self::compute_panes_const(mode);
        Self::validate_geometry(&panes)?;
        Ok(panes)
    }

    pub fn set_layout(&mut self, mode: WmLayoutMode) -> Result<(), &'static str> {
        let panes = Self::compute_panes(mode)?;
        self.layout_mode = mode;
        self.panes = panes;
        Ok(())
    }

    pub fn toggle_layout(&mut self) -> Result<WmLayoutMode, &'static str> {
        let next = match self.layout_mode {
            WmLayoutMode::MasterLeft => WmLayoutMode::MasterRight,
            WmLayoutMode::MasterRight => WmLayoutMode::MasterLeft,
        };
        self.set_layout(next)?;
        Ok(next)
    }

    pub fn focus_next(&mut self) -> PaneId {
        self.focused = match self.focused {
            PaneId::Terminal => PaneId::QuickSettings,
            PaneId::QuickSettings => PaneId::AppTile,
            PaneId::AppTile => PaneId::Terminal,
        };
        self.focused
    }

    pub fn focus_prev(&mut self) -> PaneId {
        self.focused = match self.focused {
            PaneId::Terminal => PaneId::AppTile,
            PaneId::QuickSettings => PaneId::Terminal,
            PaneId::AppTile => PaneId::QuickSettings,
        };
        self.focused
    }

    pub fn focus_dir(&mut self, dir: FocusDir) -> PaneId {
        let next = match (self.layout_mode, self.focused, dir) {
            (WmLayoutMode::MasterLeft, PaneId::Terminal, FocusDir::Right) => PaneId::QuickSettings,
            (WmLayoutMode::MasterLeft, PaneId::QuickSettings, FocusDir::Left) => PaneId::Terminal,
            (WmLayoutMode::MasterLeft, PaneId::AppTile, FocusDir::Left) => PaneId::Terminal,
            (WmLayoutMode::MasterRight, PaneId::Terminal, FocusDir::Left) => PaneId::QuickSettings,
            (WmLayoutMode::MasterRight, PaneId::QuickSettings, FocusDir::Right) => PaneId::Terminal,
            (WmLayoutMode::MasterRight, PaneId::AppTile, FocusDir::Right) => PaneId::Terminal,
            (_, PaneId::QuickSettings, FocusDir::Down) => PaneId::AppTile,
            (_, PaneId::AppTile, FocusDir::Up) => PaneId::QuickSettings,
            _ => self.focused,
        };
        self.focused = next;
        next
    }

    pub fn pane_at_cell(&self, col: usize, row: usize) -> Option<PaneId> {
        if row < GRID_CLIENT_TOP || row >= GRID_FKEY_ROW || col >= GRID_COLS {
            return None;
        }
        for (idx, rect) in self.panes.iter().enumerate() {
            if rect.contains_cell(col, row) {
                return Some(PaneId::from_u8(idx as u8));
            }
        }
        None
    }

    /// Map logical `640x480` pixel coordinates to `80x60` cell and update mouse focus.
    pub fn focus_at_logical_px(&mut self, lx: usize, ly: usize) -> Option<PaneId> {
        let pane = self.pane_at_cell(lx / 8, ly / 8)?;
        self.focused = pane;
        Some(pane)
    }

    /// Apply scroll wheel delta to a specific pane (`wheel > 0` scrolls down, `wheel < 0` scrolls up).
    pub fn scroll_pane(&mut self, pane: PaneId, wheel_delta: i8) -> u16 {
        let idx = pane as usize;
        if wheel_delta > 0 {
            self.scroll_offsets[idx] = self.scroll_offsets[idx].saturating_add(wheel_delta as u16);
        } else if wheel_delta < 0 {
            self.scroll_offsets[idx] =
                self.scroll_offsets[idx].saturating_sub((-wheel_delta) as u16);
        }
        self.scroll_offsets[idx]
    }

    /// Scroll the pane currently under logical `(lx, ly)` using the mouse wheel delta.
    pub fn scroll_at_logical_px(
        &mut self,
        lx: usize,
        ly: usize,
        wheel_delta: i8,
    ) -> Option<(PaneId, u16)> {
        let pane = self.pane_at_cell(lx / 8, ly / 8)?;
        let off = self.scroll_pane(pane, wheel_delta);
        Some((pane, off))
    }

    /// Capture a supervisor state digest to verify layout & focus restoration across restarts.
    pub fn layout_state_digest(&self) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        let parts = [
            self.focused as u64,
            self.layout_mode as u64,
            self.panes[0].col as u64,
            self.panes[1].col as u64,
            self.panes[2].col as u64,
            self.scroll_offsets[0] as u64,
            self.scroll_offsets[1] as u64,
            self.scroll_offsets[2] as u64,
        ];
        for v in parts {
            h ^= v;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        h
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickToggleId {
    Wifi,
    Bluetooth,
    Vpn,
    Tor,
    Persona,
    Camera,
    Mic,
}

#[derive(Debug, Clone, Copy)]
pub struct TileLayout {
    pub terminal: Rect,
    pub quick_settings: Rect,
    pub limited_app: Rect,
    pub toggle_boxes: [(QuickToggleId, Rect); 7],
}

impl TileLayout {
    pub fn master_stack() -> Result<Self, &'static str> {
        let usable_y = KERNEL_BAR_H + GAP;
        let usable_h = SCREEN_H - usable_y - GAP; // 768 - 40 - 10 = 718
        let master_w = 604;
        let right_x = GAP + master_w + GAP; // 624
        let right_w = SCREEN_W - right_x - GAP; // 390
        let top_right_h = 350;
        let bot_right_y = usable_y + top_right_h + GAP;
        let bot_right_h = usable_h - top_right_h - GAP;

        let terminal = Rect {
            x: GAP,
            y: usable_y,
            w: master_w,
            h: usable_h,
        };
        let quick_settings = Rect {
            x: right_x,
            y: usable_y,
            w: right_w,
            h: top_right_h,
        };
        let limited_app = Rect {
            x: right_x,
            y: bot_right_y,
            w: right_w,
            h: bot_right_h,
        };

        if terminal.overlaps(&quick_settings)
            || terminal.overlaps(&limited_app)
            || quick_settings.overlaps(&limited_app)
        {
            return Err("Tiling WM geometry violation: tiled windows overlap!");
        }
        if terminal.y < KERNEL_BAR_H || quick_settings.y < KERNEL_BAR_H || limited_app.y < KERNEL_BAR_H {
            return Err("Tiling WM security violation: window overlaps kernel bar!");
        }

        let btn_x = right_x + 16;
        let btn_w = right_w - 32;
        let btn_h = 34;
        let start_y = usable_y + 34;

        let toggle_boxes = [
            (QuickToggleId::Wifi, Rect { x: btn_x, y: start_y, w: btn_w, h: btn_h }),
            (QuickToggleId::Bluetooth, Rect { x: btn_x, y: start_y + 42, w: btn_w, h: btn_h }),
            (QuickToggleId::Vpn, Rect { x: btn_x, y: start_y + 84, w: btn_w, h: btn_h }),
            (QuickToggleId::Tor, Rect { x: btn_x, y: start_y + 126, w: btn_w, h: btn_h }),
            (QuickToggleId::Persona, Rect { x: btn_x, y: start_y + 168, w: btn_w, h: btn_h }),
            (QuickToggleId::Camera, Rect { x: btn_x, y: start_y + 210, w: btn_w, h: btn_h }),
            (QuickToggleId::Mic, Rect { x: btn_x, y: start_y + 252, w: btn_w, h: btn_h }),
        ];

        Ok(Self {
            terminal,
            quick_settings,
            limited_app,
            toggle_boxes,
        })
    }

    pub fn hit_test_toggle(&self, px: usize, py: usize) -> Option<QuickToggleId> {
        for &(id, rect) in &self.toggle_boxes {
            if rect.contains(px, py) {
                return Some(id);
            }
        }
        None
    }
}

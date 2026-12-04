// ============================================================================
// Hunt OS - Master-Stack Tiling Window Manager & Quick-Settings Hitboxes
// Invariant: Tiled windows are non-overlapping and strictly below KERNEL_BAR_H.
// ============================================================================

pub const SCREEN_W: usize = 1024;
pub const SCREEN_H: usize = 768;
pub const KERNEL_BAR_H: usize = 30;
const GAP: usize = 10;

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

        // Geometric non-overlap & non-overlayable top kernel bar verification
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

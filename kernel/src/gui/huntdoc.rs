// ============================================================================
// Hunt OS - HuntDoc Plain-Text Interactive Document Engine (`no_std`)
//
// Features:
//   - Plain-text markup with inline commands:
//       [link: target | label]
//       [button: id | label]
//       [toggle: id | on/off | label]
//       [tree: open/closed | title | nested-body...]
//       [sprite: name | alt]
//       [color: fg[/bg] | nested-body...]
//       [blink: nested-body...]
//       [run: cmd | label]
//   - Hard limits: MAX_DOC_BYTES=4096, MAX_NESTING=8, MAX_LINKS=32, MAX_NODES=128
//   - Pure safe `#![no_std]`: zero `alloc`, zero `unsafe`, tiny stack, panic-free
//   - Scrolled 16-color TextCellSurface renderer (viewport-clipped, blink-aware)
//   - Canonical round-trip formatter (`parse -> format -> parse` equivalence)
//   - Owner CNode capability gating for `[run: cmd]` macro execution
// ============================================================================

use super::font::{box_idx, glyph_index};
use super::text_cell::{TextCellSurface, TEXT_BAR_ROWS, TEXT_COLS, TEXT_ROWS};

pub const MAX_DOC_BYTES: usize = 4096;
pub const MAX_NESTING: usize = 8;
pub const MAX_LINKS: usize = 32;
pub const MAX_NODES: usize = 128;
pub const MAX_TEXT_STORAGE: usize = 4096;
pub const MAX_RENDER_LINES: usize = 256;
pub const MAX_WIDGETS: usize = 64;
const NONE_NODE: u16 = u16::MAX;

pub mod cap_rights {
    pub const READ: u8 = 0x01;
    pub const WRITE: u8 = 0x02;
    pub const EXECUTE: u8 = 0x04;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuntDocError {
    TooLarge,
    InvalidUtf8,
    InvalidControlChar,
    UnclosedCommand,
    UnexpectedCloseBracket,
    DanglingEscape,
    InvalidEscape,
    EmptyCommand,
    UnknownCommand,
    MalformedArgs,
    InvalidColor,
    InvalidState,
    UnknownSprite,
    NestedCommandNotAllowed,
    MaxNestingExceeded,
    MaxLinksExceeded,
    MaxNodesExceeded,
    StorageExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpriteKind {
    Shield,
    Lock,
    Onion,
    CamOff,
    MicOff,
    Dot,
    Arrow,
    Block,
}

impl SpriteKind {
    pub fn from_name(name: &str) -> Result<Self, HuntDocError> {
        match name {
            "shield" => Ok(Self::Shield),
            "lock" => Ok(Self::Lock),
            "onion" => Ok(Self::Onion),
            "cam-off" => Ok(Self::CamOff),
            "mic-off" => Ok(Self::MicOff),
            "dot" => Ok(Self::Dot),
            "arrow" => Ok(Self::Arrow),
            "block" => Ok(Self::Block),
            _ => Err(HuntDocError::UnknownSprite),
        }
    }

    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Shield => "shield",
            Self::Lock => "lock",
            Self::Onion => "onion",
            Self::CamOff => "cam-off",
            Self::MicOff => "mic-off",
            Self::Dot => "dot",
            Self::Arrow => "arrow",
            Self::Block => "block",
        }
    }

    /// Map sprite to Hunt OS original `8x8` glyph index (no TempleOS glyphs).
    pub const fn glyph_code(self) -> u8 {
        match self {
            Self::Shield => box_idx::SOLID_BLOCK,
            Self::Lock => b'#' - 0x20,
            Self::Onion => box_idx::DOT_PIP,
            Self::CamOff => b'X' - 0x20,
            Self::MicOff => b'!' - 0x20,
            Self::Dot => box_idx::DOT_PIP,
            Self::Arrow => box_idx::ARROW_RIGHT,
            Self::Block => box_idx::SHADE_DARK,
        }
    }

    pub const fn default_fg(self) -> u8 {
        match self {
            Self::Shield => 14, // SkyCyan
            Self::Lock => 10,   // MintGreen
            Self::Onion => 15,  // VioletGlow
            Self::CamOff => 8,  // AlertRed
            Self::MicOff => 8,  // AlertRed
            Self::Dot => 10,    // MintGreen
            Self::Arrow => 12,  // BrightAmber
            Self::Block => 14,  // SkyCyan
        }
    }
}

pub fn color_name_to_idx(name: &str) -> Result<u8, HuntDocError> {
    match name {
        "0" | "obsidian" => Ok(0),
        "1" | "midnight" => Ok(1),
        "2" | "slate" => Ok(2),
        "3" | "steel" => Ok(3),
        "4" | "ash" => Ok(4),
        "5" | "cloud" => Ok(5),
        "6" | "snow" => Ok(6),
        "7" | "crimson" => Ok(7),
        "8" | "red" => Ok(8),
        "9" | "green" => Ok(9),
        "10" | "mint" => Ok(10),
        "11" | "amber" => Ok(11),
        "12" | "gold" => Ok(12),
        "13" | "indigo" => Ok(13),
        "14" | "cyan" => Ok(14),
        "15" | "violet" => Ok(15),
        _ => Err(HuntDocError::InvalidColor),
    }
}

pub const fn color_idx_to_name(idx: u8) -> &'static str {
    match idx & 0x0F {
        0 => "obsidian",
        1 => "midnight",
        2 => "slate",
        3 => "steel",
        4 => "ash",
        5 => "cloud",
        6 => "snow",
        7 => "crimson",
        8 => "red",
        9 => "green",
        10 => "mint",
        11 => "amber",
        12 => "gold",
        13 => "indigo",
        14 => "cyan",
        _ => "violet",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub off: u16,
    pub len: u16,
}

impl Span {
    pub const EMPTY: Self = Self { off: 0, len: 0 };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuntNodeKind {
    Empty,
    Text(Span),
    Link {
        target: Span,
        label: Span,
    },
    Button {
        id: Span,
        label: Span,
    },
    Toggle {
        id: Span,
        on: bool,
        label: Span,
    },
    Tree {
        expanded: bool,
        title: Span,
        first_child: u16,
    },
    Sprite {
        kind: SpriteKind,
        alt: Span,
    },
    Color {
        fg: u8,
        bg: Option<u8>,
        first_child: u16,
    },
    Blink {
        first_child: u16,
    },
    RunMacro {
        cmd: Span,
        label: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HuntNode {
    pub kind: HuntNodeKind,
    pub next_sibling: u16,
}

impl HuntNode {
    pub const EMPTY: Self = Self {
        kind: HuntNodeKind::Empty,
        next_sibling: NONE_NODE,
    };
}

pub struct HuntDocument {
    pub nodes: [HuntNode; MAX_NODES],
    pub node_count: u16,
    pub root_first: u16,
    pub link_count: u16,
    pub max_depth_seen: u8,
    pub storage: [u8; MAX_TEXT_STORAGE],
    pub storage_len: u16,
}

impl HuntDocument {
    pub const fn new() -> Self {
        Self {
            nodes: [HuntNode::EMPTY; MAX_NODES],
            node_count: 0,
            root_first: NONE_NODE,
            link_count: 0,
            max_depth_seen: 0,
            storage: [0u8; MAX_TEXT_STORAGE],
            storage_len: 0,
        }
    }

    pub fn reset(&mut self) {
        self.node_count = 0;
        self.root_first = NONE_NODE;
        self.link_count = 0;
        self.max_depth_seen = 0;
        self.storage_len = 0;
    }

    pub fn parse_bytes(raw: &[u8]) -> Result<Self, HuntDocError> {
        let mut doc = Self::new();
        Self::parse_bytes_into(raw, &mut doc)?;
        Ok(doc)
    }

    pub fn parse_bytes_into(raw: &[u8], doc: &mut Self) -> Result<(), HuntDocError> {
        if raw.len() > MAX_DOC_BYTES {
            return Err(HuntDocError::TooLarge);
        }
        let s = core::str::from_utf8(raw).map_err(|_| HuntDocError::InvalidUtf8)?;
        Self::parse_into(s, doc)
    }

    pub fn parse(input: &str) -> Result<Self, HuntDocError> {
        let mut doc = Self::new();
        Self::parse_into(input, &mut doc)?;
        Ok(doc)
    }

    pub fn parse_into(input: &str, doc: &mut Self) -> Result<(), HuntDocError> {
        let raw = input.as_bytes();
        if raw.len() > MAX_DOC_BYTES {
            return Err(HuntDocError::TooLarge);
        }
        for &b in raw {
            if (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t') || b == 0x7F {
                return Err(HuntDocError::InvalidControlChar);
            }
        }

        doc.reset();
        let mut p = Parser {
            bytes: raw,
            pos: 0,
            doc,
        };
        let first = p.parse_sequence(0, false)?;
        doc.root_first = first;
        Ok(())
    }

    pub fn span_str(&self, sp: Span) -> &str {
        let start = sp.off as usize;
        let end = start.saturating_add(sp.len as usize);
        if end > self.storage_len as usize || end > self.storage.len() {
            return "";
        }
        core::str::from_utf8(&self.storage[start..end]).unwrap_or("")
    }

    fn push_byte_arena(&mut self, b: u8) -> Result<(), HuntDocError> {
        let cur = self.storage_len as usize;
        if cur >= MAX_TEXT_STORAGE {
            return Err(HuntDocError::StorageExhausted);
        }
        self.storage[cur] = b;
        self.storage_len += 1;
        Ok(())
    }

    fn push_str_arena(&mut self, bytes: &[u8]) -> Result<Span, HuntDocError> {
        let cur = self.storage_len as usize;
        let end = cur.checked_add(bytes.len()).ok_or(HuntDocError::StorageExhausted)?;
        if end > MAX_TEXT_STORAGE {
            return Err(HuntDocError::StorageExhausted);
        }
        self.storage[cur..end].copy_from_slice(bytes);
        self.storage_len = end as u16;
        Ok(Span {
            off: cur as u16,
            len: bytes.len() as u16,
        })
    }

    fn alloc_node(&mut self, kind: HuntNodeKind) -> Result<u16, HuntDocError> {
        let idx = self.node_count as usize;
        if idx >= MAX_NODES {
            return Err(HuntDocError::MaxNodesExceeded);
        }
        self.nodes[idx] = HuntNode {
            kind,
            next_sibling: NONE_NODE,
        };
        self.node_count += 1;
        Ok(idx as u16)
    }

    /// Flip interactive `[toggle: ...]` or `[tree: ...]` widget state cleanly.
    pub fn activate_widget(&mut self, node_idx: u16) -> Result<bool, HuntDocError> {
        let idx = node_idx as usize;
        if idx >= self.node_count as usize {
            return Err(HuntDocError::MalformedArgs);
        }
        match &mut self.nodes[idx].kind {
            HuntNodeKind::Toggle { on, .. } => {
                *on = !*on;
                Ok(*on)
            }
            HuntNodeKind::Tree { expanded, .. } => {
                *expanded = !*expanded;
                Ok(*expanded)
            }
            _ => Err(HuntDocError::MalformedArgs),
        }
    }

    /// Canonical round-trip formatter into caller-provided buffer.
    pub fn format<'a>(&self, out: &'a mut [u8]) -> Result<&'a str, HuntDocError> {
        let mut w = BufWriter { buf: out, len: 0 };
        self.write_sequence(self.root_first, 0, &mut w)?;
        core::str::from_utf8(&w.buf[..w.len]).map_err(|_| HuntDocError::InvalidUtf8)
    }

    /// Render parsed HuntDoc into a scrolled viewport on `TextCellSurface`.
    pub fn render_to_cells(
        &self,
        surface: &mut TextCellSurface,
        vp: &HuntDocViewport,
    ) -> HuntDocRenderStats {
        let width = vp.width.min(TEXT_COLS.saturating_sub(vp.col0)).max(1);
        let row0 = vp.row0.max(TEXT_BAR_ROWS).min(TEXT_ROWS - 1);
        let height = vp.height.min(TEXT_ROWS.saturating_sub(row0)).max(1);

        let mut engine = LayoutEngine::new(self, vp, width, row0, height);
        engine.clear_viewport(surface);
        engine.walk_sequence(self.root_first, 0, StyleAttr::default(), 0, surface);
        engine.finalize_scroll_indicator(surface);
        engine.stats
    }

    fn write_sequence(
        &self,
        head: u16,
        depth: usize,
        w: &mut BufWriter<'_>,
    ) -> Result<(), HuntDocError> {
        if depth > MAX_NESTING {
            return Err(HuntDocError::MaxNestingExceeded);
        }
        let mut cur = head;
        let mut guard = 0usize;
        while cur != NONE_NODE && guard < MAX_NODES {
            guard += 1;
            let idx = cur as usize;
            if idx >= self.node_count as usize {
                return Err(HuntDocError::MalformedArgs);
            }
            let node = self.nodes[idx];
            match node.kind {
                HuntNodeKind::Empty => {}
                HuntNodeKind::Text(sp) => {
                    w.push_escaped(self.span_str(sp), false)?;
                }
                HuntNodeKind::Link { target, label } => {
                    w.push_str("[link: ")?;
                    w.push_escaped(self.span_str(target), true)?;
                    w.push_str(" | ")?;
                    w.push_escaped(self.span_str(label), true)?;
                    w.push_str("]")?;
                }
                HuntNodeKind::Button { id, label } => {
                    w.push_str("[button: ")?;
                    w.push_escaped(self.span_str(id), true)?;
                    w.push_str(" | ")?;
                    w.push_escaped(self.span_str(label), true)?;
                    w.push_str("]")?;
                }
                HuntNodeKind::Toggle { id, on, label } => {
                    w.push_str("[toggle: ")?;
                    w.push_escaped(self.span_str(id), true)?;
                    w.push_str(if on { " | on | " } else { " | off | " })?;
                    w.push_escaped(self.span_str(label), true)?;
                    w.push_str("]")?;
                }
                HuntNodeKind::Tree {
                    expanded,
                    title,
                    first_child,
                } => {
                    w.push_str("[tree: ")?;
                    w.push_str(if expanded { "open | " } else { "closed | " })?;
                    w.push_escaped(self.span_str(title), true)?;
                    w.push_str(" | ")?;
                    self.write_sequence(first_child, depth + 1, w)?;
                    w.push_str("]")?;
                }
                HuntNodeKind::Sprite { kind, alt } => {
                    w.push_str("[sprite: ")?;
                    w.push_str(kind.canonical_name())?;
                    let alts = self.span_str(alt);
                    if !alts.is_empty() {
                        w.push_str(" | ")?;
                        w.push_escaped(alts, true)?;
                    }
                    w.push_str("]")?;
                }
                HuntNodeKind::Color { fg, bg, first_child } => {
                    w.push_str("[color: ")?;
                    w.push_str(color_idx_to_name(fg))?;
                    if let Some(b) = bg {
                        w.push_str("/")?;
                        w.push_str(color_idx_to_name(b))?;
                    }
                    w.push_str(" | ")?;
                    self.write_sequence(first_child, depth + 1, w)?;
                    w.push_str("]")?;
                }
                HuntNodeKind::Blink { first_child } => {
                    w.push_str("[blink: ")?;
                    self.write_sequence(first_child, depth + 1, w)?;
                    w.push_str("]")?;
                }
                HuntNodeKind::RunMacro { cmd, label } => {
                    w.push_str("[run: ")?;
                    w.push_escaped(self.span_str(cmd), true)?;
                    w.push_str(" | ")?;
                    w.push_escaped(self.span_str(label), true)?;
                    w.push_str("]")?;
                }
            }
            cur = node.next_sibling;
        }
        Ok(())
    }

    /// Structural & semantic equivalence check useful in round-trip tests.
    pub fn structural_eq(&self, other: &Self) -> bool {
        self.seq_eq(self.root_first, other, other.root_first, 0)
    }

    fn seq_eq(&self, mut a: u16, other: &Self, mut b: u16, depth: usize) -> bool {
        if depth > MAX_NESTING {
            return false;
        }
        let mut guard = 0usize;
        while a != NONE_NODE && b != NONE_NODE && guard < MAX_NODES {
            guard += 1;
            let (na, nb) = match (
                self.nodes.get(a as usize),
                other.nodes.get(b as usize),
            ) {
                (Some(x), Some(y)) => (x, y),
                _ => return false,
            };
            let ok = match (na.kind, nb.kind) {
                (HuntNodeKind::Text(sa), HuntNodeKind::Text(sb)) => {
                    self.span_str(sa) == other.span_str(sb)
                }
                (
                    HuntNodeKind::Link { target: ta, label: la },
                    HuntNodeKind::Link { target: tb, label: lb },
                ) => {
                    self.span_str(ta) == other.span_str(tb)
                        && self.span_str(la) == other.span_str(lb)
                }
                (
                    HuntNodeKind::Button { id: ia, label: la },
                    HuntNodeKind::Button { id: ib, label: lb },
                ) => {
                    self.span_str(ia) == other.span_str(ib)
                        && self.span_str(la) == other.span_str(lb)
                }
                (
                    HuntNodeKind::Toggle { id: ia, on: oa, label: la },
                    HuntNodeKind::Toggle { id: ib, on: ob, label: lb },
                ) => {
                    oa == ob
                        && self.span_str(ia) == other.span_str(ib)
                        && self.span_str(la) == other.span_str(lb)
                }
                (
                    HuntNodeKind::Tree { expanded: ea, title: ta, first_child: ca },
                    HuntNodeKind::Tree { expanded: eb, title: tb, first_child: cb },
                ) => {
                    ea == eb
                        && self.span_str(ta) == other.span_str(tb)
                        && self.seq_eq(ca, other, cb, depth + 1)
                }
                (
                    HuntNodeKind::Sprite { kind: ka, alt: aa },
                    HuntNodeKind::Sprite { kind: kb, alt: ab },
                ) => ka == kb && self.span_str(aa) == other.span_str(ab),
                (
                    HuntNodeKind::Color { fg: fa, bg: bga, first_child: ca },
                    HuntNodeKind::Color { fg: fb, bg: bgb, first_child: cb },
                ) => fa == fb && bga == bgb && self.seq_eq(ca, other, cb, depth + 1),
                (
                    HuntNodeKind::Blink { first_child: ca },
                    HuntNodeKind::Blink { first_child: cb },
                ) => self.seq_eq(ca, other, cb, depth + 1),
                (
                    HuntNodeKind::RunMacro { cmd: ca, label: la },
                    HuntNodeKind::RunMacro { cmd: cb, label: lb },
                ) => {
                    self.span_str(ca) == other.span_str(cb)
                        && self.span_str(la) == other.span_str(lb)
                }
                (HuntNodeKind::Empty, HuntNodeKind::Empty) => true,
                _ => false,
            };
            if !ok {
                return false;
            }
            a = na.next_sibling;
            b = nb.next_sibling;
        }
        a == NONE_NODE && b == NONE_NODE
    }
}

struct BufWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> BufWriter<'a> {
    fn push_str(&mut self, s: &str) -> Result<(), HuntDocError> {
        let b = s.as_bytes();
        let end = self.len.checked_add(b.len()).ok_or(HuntDocError::StorageExhausted)?;
        if end > self.buf.len() {
            return Err(HuntDocError::StorageExhausted);
        }
        self.buf[self.len..end].copy_from_slice(b);
        self.len = end;
        Ok(())
    }

    fn push_byte(&mut self, ch: u8) -> Result<(), HuntDocError> {
        if self.len >= self.buf.len() {
            return Err(HuntDocError::StorageExhausted);
        }
        self.buf[self.len] = ch;
        self.len += 1;
        Ok(())
    }

    fn push_escaped(&mut self, s: &str, inside_arg: bool) -> Result<(), HuntDocError> {
        for &b in s.as_bytes() {
            if b == b'\\' || b == b'[' || b == b']' || (inside_arg && b == b'|') {
                self.push_byte(b'\\')?;
            }
            self.push_byte(b)?;
        }
        Ok(())
    }
}

struct Parser<'a, 'b> {
    bytes: &'a [u8],
    pos: usize,
    doc: &'b mut HuntDocument,
}

impl<'a, 'b> Parser<'a, 'b> {
    fn append_node(&mut self, first: &mut u16, tail: &mut u16, node_idx: u16) {
        if *first == NONE_NODE {
            *first = node_idx;
            *tail = node_idx;
        } else if let Some(prev) = self.doc.nodes.get_mut(*tail as usize) {
            prev.next_sibling = node_idx;
            *tail = node_idx;
        }
    }

    fn parse_sequence(&mut self, depth: usize, stop_at_close: bool) -> Result<u16, HuntDocError> {
        if (depth as u8) > self.doc.max_depth_seen {
            self.doc.max_depth_seen = depth as u8;
        }
        let mut first = NONE_NODE;
        let mut tail = NONE_NODE;

        while self.pos < self.bytes.len() {
            let t_start = self.doc.storage_len;
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'[' || b == b']' {
                    break;
                }
                if b == b'\\' {
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        return Err(HuntDocError::DanglingEscape);
                    }
                    let esc = self.bytes[self.pos];
                    if !matches!(esc, b'\\' | b'[' | b']' | b'|') {
                        return Err(HuntDocError::InvalidEscape);
                    }
                    self.doc.push_byte_arena(esc)?;
                    self.pos += 1;
                } else {
                    self.doc.push_byte_arena(b)?;
                    self.pos += 1;
                }
            }

            let t_len = self.doc.storage_len - t_start;
            if t_len > 0 {
                let sp = Span {
                    off: t_start,
                    len: t_len,
                };
                let id = self.doc.alloc_node(HuntNodeKind::Text(sp))?;
                self.append_node(&mut first, &mut tail, id);
            }

            if self.pos >= self.bytes.len() {
                if stop_at_close {
                    return Err(HuntDocError::UnclosedCommand);
                }
                break;
            }

            let delim = self.bytes[self.pos];
            if delim == b']' {
                if stop_at_close {
                    self.pos += 1;
                    return Ok(first);
                }
                return Err(HuntDocError::UnexpectedCloseBracket);
            }

            if delim == b'[' {
                self.pos += 1;
                let child_depth = depth + 1;
                if child_depth > MAX_NESTING {
                    return Err(HuntDocError::MaxNestingExceeded);
                }
                if (child_depth as u8) > self.doc.max_depth_seen {
                    self.doc.max_depth_seen = child_depth as u8;
                }
                let node_id = self.parse_command(child_depth)?;
                self.append_node(&mut first, &mut tail, node_id);
            }
        }

        if stop_at_close {
            return Err(HuntDocError::UnclosedCommand);
        }
        Ok(first)
    }

    fn parse_command(&mut self, depth: usize) -> Result<u16, HuntDocError> {
        let tag_start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b':' {
                break;
            }
            if b == b']' {
                if self.pos == tag_start {
                    return Err(HuntDocError::EmptyCommand);
                }
                return Err(HuntDocError::UnknownCommand);
            }
            if b == b'[' {
                return Err(HuntDocError::NestedCommandNotAllowed);
            }
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
            return Err(HuntDocError::UnclosedCommand);
        }
        let tag_raw = core::str::from_utf8(&self.bytes[tag_start..self.pos])
            .map_err(|_| HuntDocError::InvalidUtf8)?
            .trim();
        self.pos += 1;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b' ' {
            self.pos += 1;
        }

        match tag_raw {
            "link" => {
                if self.doc.link_count as usize >= MAX_LINKS {
                    return Err(HuntDocError::MaxLinksExceeded);
                }
                let (target, lbl_opt) = self.read_two_spans(true)?;
                let label = lbl_opt.unwrap_or(target);
                self.doc.link_count += 1;
                self.doc.alloc_node(HuntNodeKind::Link { target, label })
            }
            "button" => {
                let (id, lbl_opt) = self.read_two_spans(true)?;
                let label = lbl_opt.unwrap_or(id);
                self.doc.alloc_node(HuntNodeKind::Button { id, label })
            }
            "toggle" => {
                let mut arg0 = [0u8; 256];
                let mut arg1 = [0u8; 64];
                let mut arg2 = [0u8; 256];
                let n0 = self.read_field_into(&mut arg0, true)?;
                let id_s = core::str::from_utf8(&arg0[..n0])
                    .map_err(|_| HuntDocError::InvalidUtf8)?
                    .trim();
                if id_s.is_empty() {
                    return Err(HuntDocError::MalformedArgs);
                }
                let id = self.doc.push_str_arena(id_s.as_bytes())?;

                let (n1, has_third) = self.read_field_delim(&mut arg1)?;
                let state_s = core::str::from_utf8(&arg1[..n1])
                    .map_err(|_| HuntDocError::InvalidUtf8)?
                    .trim();
                let on = match state_s {
                    "on" | "1" | "true" => true,
                    "off" | "0" | "false" => false,
                    _ => return Err(HuntDocError::InvalidState),
                };

                let label = if has_third {
                    let (n2, more) = self.read_field_delim(&mut arg2)?;
                    if more {
                        return Err(HuntDocError::MalformedArgs);
                    }
                    let ls = core::str::from_utf8(&arg2[..n2])
                        .map_err(|_| HuntDocError::InvalidUtf8)?
                        .trim();
                    if ls.is_empty() {
                        return Err(HuntDocError::MalformedArgs);
                    }
                    self.doc.push_str_arena(ls.as_bytes())?
                } else {
                    id
                };
                self.doc.alloc_node(HuntNodeKind::Toggle { id, on, label })
            }
            "sprite" => {
                let mut sbuf = [0u8; 64];
                let (ns, has_alt) = self.read_field_delim(&mut sbuf)?;
                let sname = core::str::from_utf8(&sbuf[..ns])
                    .map_err(|_| HuntDocError::InvalidUtf8)?
                    .trim();
                let kind = SpriteKind::from_name(sname)?;
                let alt = if has_alt {
                    let mut abuf = [0u8; 256];
                    let (na, more) = self.read_field_delim(&mut abuf)?;
                    if more {
                        return Err(HuntDocError::MalformedArgs);
                    }
                    let alts = core::str::from_utf8(&abuf[..na])
                        .map_err(|_| HuntDocError::InvalidUtf8)?
                        .trim();
                    self.doc.push_str_arena(alts.as_bytes())?
                } else {
                    Span::EMPTY
                };
                self.doc.alloc_node(HuntNodeKind::Sprite { kind, alt })
            }
            "run" => {
                let (cmd, lbl_opt) = self.read_two_spans(true)?;
                let label = lbl_opt.unwrap_or(cmd);
                self.doc.alloc_node(HuntNodeKind::RunMacro { cmd, label })
            }
            "color" => {
                let mut spec_buf = [0u8; 64];
                let n = self.read_field_into(&mut spec_buf, true)?;
                let spec = core::str::from_utf8(&spec_buf[..n])
                    .map_err(|_| HuntDocError::InvalidUtf8)?
                    .trim();
                let (fg, bg) = if let Some((f, b)) = spec.split_once('/') {
                    (
                        color_name_to_idx(f.trim())?,
                        Some(color_name_to_idx(b.trim())?),
                    )
                } else {
                    (color_name_to_idx(spec)?, None)
                };
                let first_child = self.parse_sequence(depth, true)?;
                self.doc.alloc_node(HuntNodeKind::Color {
                    fg,
                    bg,
                    first_child,
                })
            }
            "blink" => {
                let first_child = self.parse_sequence(depth, true)?;
                self.doc.alloc_node(HuntNodeKind::Blink { first_child })
            }
            "tree" => {
                let mut st_buf = [0u8; 32];
                let sn = self.read_field_into(&mut st_buf, true)?;
                let state_s = core::str::from_utf8(&st_buf[..sn])
                    .map_err(|_| HuntDocError::InvalidUtf8)?
                    .trim();
                let expanded = match state_s {
                    "open" | "1" | "true" => true,
                    "closed" | "0" | "false" => false,
                    _ => return Err(HuntDocError::InvalidState),
                };

                let mut title_buf = [0u8; 256];
                let tn = self.read_field_into(&mut title_buf, true)?;
                let title_s = core::str::from_utf8(&title_buf[..tn])
                    .map_err(|_| HuntDocError::InvalidUtf8)?
                    .trim();
                if title_s.is_empty() {
                    return Err(HuntDocError::MalformedArgs);
                }
                let title = self.doc.push_str_arena(title_s.as_bytes())?;
                let first_child = self.parse_sequence(depth, true)?;
                self.doc.alloc_node(HuntNodeKind::Tree {
                    expanded,
                    title,
                    first_child,
                })
            }
            _ => Err(HuntDocError::UnknownCommand),
        }
    }

    fn read_field_delim(&mut self, buf: &mut [u8]) -> Result<(usize, bool), HuntDocError> {
        let mut out = 0usize;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'|' {
                self.pos += 1;
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b' ' {
                    self.pos += 1;
                }
                return Ok((out, true));
            }
            if b == b']' {
                self.pos += 1;
                return Ok((out, false));
            }
            if b == b'[' {
                return Err(HuntDocError::NestedCommandNotAllowed);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(HuntDocError::DanglingEscape);
                }
                let esc = self.bytes[self.pos];
                if !matches!(esc, b'\\' | b'[' | b']' | b'|') {
                    return Err(HuntDocError::InvalidEscape);
                }
                if out >= buf.len() {
                    return Err(HuntDocError::MalformedArgs);
                }
                buf[out] = esc;
                out += 1;
                self.pos += 1;
            } else {
                if out >= buf.len() {
                    return Err(HuntDocError::MalformedArgs);
                }
                buf[out] = b;
                out += 1;
                self.pos += 1;
            }
        }
        Err(HuntDocError::UnclosedCommand)
    }

    fn read_field_into(&mut self, buf: &mut [u8], require_pipe: bool) -> Result<usize, HuntDocError> {
        let (n, saw_pipe) = self.read_field_delim(buf)?;
        if require_pipe && !saw_pipe {
            return Err(HuntDocError::MalformedArgs);
        }
        Ok(n)
    }

    fn read_two_spans(&mut self, require_nonempty_second: bool) -> Result<(Span, Option<Span>), HuntDocError> {
        let mut b0 = [0u8; 512];
        let (n0, has_pipe) = self.read_field_delim(&mut b0)?;
        let s0 = core::str::from_utf8(&b0[..n0])
            .map_err(|_| HuntDocError::InvalidUtf8)?
            .trim();
        if s0.is_empty() {
            return Err(HuntDocError::MalformedArgs);
        }
        let sp0 = self.doc.push_str_arena(s0.as_bytes())?;
        if !has_pipe {
            return Ok((sp0, None));
        }
        let mut b1 = [0u8; 512];
        let (n1, more) = self.read_field_delim(&mut b1)?;
        if more {
            return Err(HuntDocError::MalformedArgs);
        }
        let s1 = core::str::from_utf8(&b1[..n1])
            .map_err(|_| HuntDocError::InvalidUtf8)?
            .trim();
        if require_nonempty_second && s1.is_empty() {
            return Err(HuntDocError::MalformedArgs);
        }
        let sp1 = self.doc.push_str_arena(s1.as_bytes())?;
        Ok((sp0, Some(sp1)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HuntDocViewport {
    pub col0: usize,
    pub row0: usize,
    pub width: usize,
    pub height: usize,
    pub scroll_row: usize,
    pub blink_phase: bool,
    pub default_fg: u8,
    pub default_bg: u8,
}

impl HuntDocViewport {
    pub const fn new(
        col0: usize,
        row0: usize,
        width: usize,
        height: usize,
        scroll_row: usize,
        blink_phase: bool,
    ) -> Self {
        Self {
            col0,
            row0,
            width,
            height,
            scroll_row,
            blink_phase,
            default_fg: 5, // CloudText
            default_bg: 1, // Midnight
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractiveKind {
    Link,
    Button,
    Toggle,
    Tree,
    RunMacro,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InteractiveWidget {
    pub kind: InteractiveKind,
    pub node_idx: u16,
    pub doc_line: u16,
    pub col_start: u8,
    pub col_end: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HuntDocRenderStats {
    pub total_lines: usize,
    pub max_scroll: usize,
    pub rendered_rows: usize,
    pub link_count: usize,
    pub macro_count: usize,
    pub widget_count: usize,
    pub widgets: [InteractiveWidget; MAX_WIDGETS],
    pub frame_hash: u64,
}

impl HuntDocRenderStats {
    pub const fn empty() -> Self {
        Self {
            total_lines: 0,
            max_scroll: 0,
            rendered_rows: 0,
            link_count: 0,
            macro_count: 0,
            widget_count: 0,
            widgets: [InteractiveWidget {
                kind: InteractiveKind::Link,
                node_idx: NONE_NODE,
                doc_line: 0,
                col_start: 0,
                col_end: 0,
            }; MAX_WIDGETS],
            frame_hash: 0xCBF2_9CE4_8422_2325,
        }
    }

    /// Hit-test a grid cell `(col, row)` on the `80x60` screen against clickable HuntDoc widgets.
    pub fn hit_test_cell(
        &self,
        col: usize,
        row: usize,
        vp: &HuntDocViewport,
    ) -> Option<&InteractiveWidget> {
        if col < vp.col0
            || col >= vp.col0.saturating_add(vp.width)
            || row < vp.row0
            || row >= vp.row0.saturating_add(vp.height)
        {
            return None;
        }
        let rel_col = col - vp.col0;
        let doc_line = vp.scroll_row.saturating_add(row - vp.row0);
        for i in 0..self.widget_count.min(MAX_WIDGETS) {
            let w = &self.widgets[i];
            if w.doc_line as usize == doc_line
                && rel_col >= w.col_start as usize
                && rel_col < w.col_end as usize
            {
                return Some(w);
            }
        }
        None
    }

    /// Hit-test logical `640x480` pointer pixel coordinates against clickable HuntDoc widgets.
    pub fn hit_test_logical_px(
        &self,
        lx: usize,
        ly: usize,
        vp: &HuntDocViewport,
    ) -> Option<&InteractiveWidget> {
        self.hit_test_cell(lx / 8, ly / 8, vp)
    }
}

#[derive(Clone, Copy)]
struct StyleAttr {
    fg: u8,
    bg: u8,
    blink: bool,
    has_color: bool,
}

impl Default for StyleAttr {
    fn default() -> Self {
        Self {
            fg: 5,
            bg: 1,
            blink: false,
            has_color: false,
        }
    }
}

struct LayoutEngine<'a> {
    doc: &'a HuntDocument,
    vp: &'a HuntDocViewport,
    width: usize,
    row0: usize,
    height: usize,
    cur_line: usize,
    cur_col: usize,
    stats: HuntDocRenderStats,
}

impl<'a> LayoutEngine<'a> {
    fn new(
        doc: &'a HuntDocument,
        vp: &'a HuntDocViewport,
        width: usize,
        row0: usize,
        height: usize,
    ) -> Self {
        Self {
            doc,
            vp,
            width,
            row0,
            height,
            cur_line: 0,
            cur_col: 0,
            stats: HuntDocRenderStats::empty(),
        }
    }

    fn clear_viewport(&self, surface: &mut TextCellSurface) {
        for r in 0..self.height {
            let screen_r = self.row0 + r;
            if screen_r < TEXT_BAR_ROWS || screen_r >= TEXT_ROWS {
                continue;
            }
            for c in 0..self.width {
                let screen_c = self.vp.col0 + c;
                if screen_c >= TEXT_COLS {
                    break;
                }
                surface.set_cell_idx(screen_c, screen_r, 0, self.vp.default_fg, self.vp.default_bg);
            }
        }
    }

    fn effective_colors(&self, st: StyleAttr, def_fg: u8, def_bg: u8) -> (u8, u8) {
        let fg = if st.has_color { st.fg } else { def_fg };
        let bg = if st.has_color { st.bg } else { def_bg };
        if st.blink && !self.vp.blink_phase {
            (bg, bg)
        } else {
            (fg, bg)
        }
    }

    fn newline(&mut self, indent: usize) {
        if self.cur_line < MAX_RENDER_LINES {
            self.cur_line += 1;
        }
        self.cur_col = indent.min(self.width.saturating_sub(1));
    }

    fn put_code_at_cursor(
        &mut self,
        surface: &mut TextCellSurface,
        code: u8,
        fg: u8,
        bg: u8,
        indent: usize,
    ) {
        if self.cur_line >= MAX_RENDER_LINES {
            return;
        }
        if self.cur_col >= self.width {
            self.newline(indent);
            if self.cur_line >= MAX_RENDER_LINES {
                return;
            }
        }
        if self.cur_line >= self.vp.scroll_row
            && self.cur_line < self.vp.scroll_row.saturating_add(self.height)
        {
            let vrow = self.cur_line - self.vp.scroll_row;
            let screen_r = self.row0 + vrow;
            let screen_c = self.vp.col0 + self.cur_col;
            if screen_r >= TEXT_BAR_ROWS && screen_r < TEXT_ROWS && screen_c < TEXT_COLS {
                surface.set_cell_idx(screen_c, screen_r, code, fg, bg);
            }
        }
        self.cur_col += 1;
        self.stats.total_lines = self.stats.total_lines.max(self.cur_line + 1);
    }

    fn write_text(
        &mut self,
        surface: &mut TextCellSurface,
        s: &str,
        fg: u8,
        bg: u8,
        indent: usize,
    ) {
        if self.cur_col == 0 && indent > 0 {
            for _ in 0..indent.min(self.width.saturating_sub(1)) {
                self.put_code_at_cursor(surface, 0, fg, bg, indent);
            }
        }
        for ch in s.chars() {
            if self.cur_line >= MAX_RENDER_LINES {
                break;
            }
            if ch == '\n' {
                self.newline(0);
                if indent > 0 {
                    for _ in 0..indent.min(self.width.saturating_sub(1)) {
                        self.put_code_at_cursor(surface, 0, fg, bg, indent);
                    }
                }
                continue;
            }
            if ch == '\r' {
                continue;
            }
            if ch == '\t' {
                for _ in 0..4 {
                    self.put_code_at_cursor(surface, 0, fg, bg, indent);
                }
                continue;
            }
            self.put_code_at_cursor(surface, glyph_index(ch), fg, bg, indent);
        }
    }

    fn record_widget(
        &mut self,
        kind: InteractiveKind,
        node_idx: u16,
        line: usize,
        c0: usize,
        c1: usize,
    ) {
        if self.stats.widget_count < MAX_WIDGETS {
            self.stats.widgets[self.stats.widget_count] = InteractiveWidget {
                kind,
                node_idx,
                doc_line: line.min(u16::MAX as usize) as u16,
                col_start: c0.min(255) as u8,
                col_end: c1.min(255) as u8,
            };
            self.stats.widget_count += 1;
        }
    }

    fn walk_sequence(
        &mut self,
        head: u16,
        depth: usize,
        attr: StyleAttr,
        indent: usize,
        surface: &mut TextCellSurface,
    ) {
        if depth > MAX_NESTING {
            return;
        }
        let mut cur = head;
        let mut guard = 0usize;
        while cur != NONE_NODE && guard < MAX_NODES && self.cur_line < MAX_RENDER_LINES {
            guard += 1;
            let idx = cur as usize;
            let Some(&node) = self.doc.nodes.get(idx) else {
                break;
            };
            match node.kind {
                HuntNodeKind::Empty => {}
                HuntNodeKind::Text(sp) => {
                    let (fg, bg) =
                        self.effective_colors(attr, self.vp.default_fg, self.vp.default_bg);
                    self.write_text(surface, self.doc.span_str(sp), fg, bg, indent);
                }
                HuntNodeKind::Link { label, .. } => {
                    self.stats.link_count += 1;
                    let line0 = self.cur_line;
                    let c0 = self.cur_col;
                    let (fg, bg) = self.effective_colors(attr, 14, self.vp.default_bg);
                    self.write_text(surface, "[", fg, bg, indent);
                    self.write_text(surface, self.doc.span_str(label), fg, bg, indent);
                    self.write_text(surface, "]", fg, bg, indent);
                    self.record_widget(InteractiveKind::Link, cur, line0, c0, self.cur_col);
                }
                HuntNodeKind::Button { label, .. } => {
                    let line0 = self.cur_line;
                    let c0 = self.cur_col;
                    let (fg, bg) = self.effective_colors(attr, 6, 2);
                    let icon_fg = if attr.blink && !self.vp.blink_phase { bg } else { 14 };
                    self.write_text(surface, "[", fg, bg, indent);
                    self.put_code_at_cursor(surface, box_idx::SOLID_BLOCK, icon_fg, bg, indent);
                    self.write_text(surface, " ", fg, bg, indent);
                    self.write_text(surface, self.doc.span_str(label), fg, bg, indent);
                    self.write_text(surface, "]", fg, bg, indent);
                    self.record_widget(InteractiveKind::Button, cur, line0, c0, self.cur_col);
                }
                HuntNodeKind::Toggle { on, label, .. } => {
                    let line0 = self.cur_line;
                    let c0 = self.cur_col;
                    let def_fg = if on { 10 } else { 4 };
                    let (fg, bg) = self.effective_colors(attr, def_fg, 2);
                    self.write_text(surface, "[", fg, bg, indent);
                    self.put_code_at_cursor(
                        surface,
                        if on { box_idx::DOT_PIP } else { glyph_index('o') },
                        fg,
                        bg,
                        indent,
                    );
                    self.write_text(
                        surface,
                        if on { " ON " } else { " OFF " },
                        fg,
                        bg,
                        indent,
                    );
                    self.write_text(surface, self.doc.span_str(label), fg, bg, indent);
                    self.write_text(surface, "]", fg, bg, indent);
                    self.record_widget(InteractiveKind::Toggle, cur, line0, c0, self.cur_col);
                }
                HuntNodeKind::Sprite { kind, alt } => {
                    let (fg, bg) =
                        self.effective_colors(attr, kind.default_fg(), self.vp.default_bg);
                    self.put_code_at_cursor(surface, kind.glyph_code(), fg, bg, indent);
                    let alts = self.doc.span_str(alt);
                    if !alts.is_empty() {
                        self.write_text(surface, " ", fg, bg, indent);
                        self.write_text(surface, alts, fg, bg, indent);
                    }
                }
                HuntNodeKind::RunMacro { label, .. } => {
                    self.stats.macro_count += 1;
                    let line0 = self.cur_line;
                    let c0 = self.cur_col;
                    let (fg, bg) = self.effective_colors(attr, 12, 2);
                    let arrow_fg = if attr.blink && !self.vp.blink_phase { bg } else { 15 };
                    self.write_text(surface, "[", fg, bg, indent);
                    self.put_code_at_cursor(surface, box_idx::ARROW_RIGHT, arrow_fg, bg, indent);
                    self.write_text(surface, " ", fg, bg, indent);
                    self.write_text(surface, self.doc.span_str(label), fg, bg, indent);
                    self.write_text(surface, "]", fg, bg, indent);
                    self.record_widget(InteractiveKind::RunMacro, cur, line0, c0, self.cur_col);
                }
                HuntNodeKind::Color { fg, bg, first_child } => {
                    let next_attr = StyleAttr {
                        fg,
                        bg: bg.unwrap_or(if attr.has_color {
                            attr.bg
                        } else {
                            self.vp.default_bg
                        }),
                        blink: attr.blink,
                        has_color: true,
                    };
                    self.walk_sequence(first_child, depth + 1, next_attr, indent, surface);
                }
                HuntNodeKind::Blink { first_child } => {
                    let next_attr = StyleAttr { blink: true, ..attr };
                    self.walk_sequence(first_child, depth + 1, next_attr, indent, surface);
                }
                HuntNodeKind::Tree {
                    expanded,
                    title,
                    first_child,
                } => {
                    if self.cur_col > indent {
                        self.newline(indent);
                    }
                    let line0 = self.cur_line;
                    let c0 = self.cur_col;
                    let (fg, bg) = self.effective_colors(attr, 14, self.vp.default_bg);
                    self.write_text(surface, if expanded { "v " } else { "> " }, fg, bg, indent);
                    self.write_text(surface, self.doc.span_str(title), fg, bg, indent);
                    self.record_widget(InteractiveKind::Tree, cur, line0, c0, self.cur_col);
                    if expanded {
                        let child_indent = (indent + 2).min(self.width.saturating_sub(2));
                        self.newline(child_indent);
                        self.walk_sequence(first_child, depth + 1, attr, child_indent, surface);
                    }
                }
            }
            cur = node.next_sibling;
        }
    }

    fn finalize_scroll_indicator(&mut self, surface: &mut TextCellSurface) {
        if self.stats.total_lines == 0 && self.doc.node_count > 0 {
            self.stats.total_lines = 1;
        }
        self.stats.max_scroll = self.stats.total_lines.saturating_sub(self.height);
        self.stats.rendered_rows = self
            .stats
            .total_lines
            .saturating_sub(self.vp.scroll_row)
            .min(self.height);

        if self.stats.total_lines > self.height && self.width >= 4 {
            let sb_col = self.vp.col0 + self.width - 1;
            let thumb_r = (self.vp.scroll_row.min(self.stats.max_scroll) * (self.height - 1))
                / self.stats.max_scroll.max(1);
            for r in 0..self.height {
                let sr = self.row0 + r;
                if sr >= TEXT_BAR_ROWS && sr < TEXT_ROWS && sb_col < TEXT_COLS {
                    let code = if r == thumb_r {
                        box_idx::SOLID_BLOCK
                    } else {
                        box_idx::SHADE_LIGHT
                    };
                    let fg = if r == thumb_r { 14 } else { 3 };
                    surface.set_cell_idx(sb_col, sr, code, fg, self.vp.default_bg);
                }
            }
        }

        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for r in 0..self.height {
            let sr = self.row0 + r;
            if sr < TEXT_BAR_ROWS || sr >= TEXT_ROWS {
                continue;
            }
            for c in 0..self.width {
                let sc = self.vp.col0 + c;
                if sc >= TEXT_COLS {
                    break;
                }
                let cell = surface.cells[sr * TEXT_COLS + sc];
                h ^= ((cell.code as u64) << 8) | (cell.attr as u64);
                h = h.wrapping_mul(0x0100_0000_01B3);
            }
        }
        self.stats.frame_hash = h;
    }
}

// ============================================================================
// Document Owner Capability Gate for `[run: cmd]` Macros
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HuntCapSummary {
    pub file_rights: u8,
    pub endpoint_rights: u8,
    pub network_rights: u8,
    pub ioport_rights: u8,
    pub tcb_rights: u8,
    pub active_slots: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroDenyReason {
    MissingEndpointExecute,
    MissingInspectRight,
    MissingFileReadRight,
    MissingNetworkRight,
    MissingPersonaRight,
    MissingHardwareIoRight,
    UnsupportedCommand,
}

pub fn authorize_macro_for_owner(
    owner: &HuntCapSummary,
    cmd_line: &str,
) -> Result<(), MacroDenyReason> {
    let trimmed = cmd_line.trim();
    if trimmed.is_empty() {
        return Err(MacroDenyReason::UnsupportedCommand);
    }
    if trimmed.contains(';') || trimmed.contains("&&") || trimmed.contains('`') || trimmed.contains('$') {
        return Err(MacroDenyReason::UnsupportedCommand);
    }
    let cmd = match trimmed.find(char::is_whitespace) {
        Some(idx) => &trimmed[..idx],
        None => trimmed,
    };

    if (owner.endpoint_rights & cap_rights::EXECUTE) == 0 {
        return Err(MacroDenyReason::MissingEndpointExecute);
    }

    match cmd {
        "help" | "echo" => Ok(()),
        "why" | "kmem" => {
            if (owner.endpoint_rights & cap_rights::READ) != 0 {
                Ok(())
            } else {
                Err(MacroDenyReason::MissingInspectRight)
            }
        }
        "hex" | "disasm" => {
            if (owner.file_rights & cap_rights::READ) != 0 {
                Ok(())
            } else {
                Err(MacroDenyReason::MissingFileReadRight)
            }
        }
        "tor" | "vpn" => {
            let need = cap_rights::READ | cap_rights::WRITE;
            if (owner.network_rights & need) == need {
                Ok(())
            } else {
                Err(MacroDenyReason::MissingNetworkRight)
            }
        }
        "persona" => {
            let need_ep = cap_rights::WRITE | cap_rights::EXECUTE;
            if (owner.tcb_rights & cap_rights::WRITE) != 0
                || (owner.endpoint_rights & need_ep) == need_ep
            {
                Ok(())
            } else {
                Err(MacroDenyReason::MissingPersonaRight)
            }
        }
        "camera" | "mic" | "ioport" => {
            let need = cap_rights::READ | cap_rights::WRITE;
            if (owner.ioport_rights & need) == need {
                Ok(())
            } else {
                Err(MacroDenyReason::MissingHardwareIoRight)
            }
        }
        _ => Err(MacroDenyReason::UnsupportedCommand),
    }
}

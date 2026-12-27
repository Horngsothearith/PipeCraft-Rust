use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, Margin, Pos2, Rect, RichText,
    Rounding, Sense, Shadow, Stroke, TextStyle, Vec2,
};

/// Adaptive color palette supporting crisp Studio Light and sleek Midnight Dark modes.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub dark: bool,

    // Top Header Bar (Midnight Indigo in both themes for signature brand identity)
    pub header_bg: Color32,
    pub header_surface: Color32,
    pub header_divider: Color32,
    pub header_text: Color32,
    pub header_muted: Color32,

    // Brand Accents
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_border: Color32,
    pub sky: Color32,
    pub sky_text: Color32,

    // Surfaces & Borders
    pub panel_bg: Color32,
    pub surface_alt: Color32,
    pub canvas_bg: Color32,
    pub canvas_dot: Color32,
    pub track_bg: Color32,
    pub card_bg: Color32,
    pub node_bg: Color32,
    pub active_card_bg: Color32,
    pub hover_row_bg: Color32,
    pub table_header_bg: Color32,
    pub line: Color32,
    pub line_strong: Color32,

    // Typography
    pub ink: Color32,
    pub muted: Color32,
    pub subtle: Color32,

    // Semantic Status
    pub red: Color32,
    pub red_soft_bg: Color32,
    pub red_border: Color32,
    pub red_fg: Color32,
    pub gold: Color32,
    pub gold_soft_bg: Color32,
    pub green_bg: Color32,
    pub green_fg: Color32,
    pub amber_bg: Color32,
    pub amber_fg: Color32,
    pub reject_ink: Color32,
    pub lookup_ink: Color32,
}

impl Palette {
    pub fn for_mode(dark: bool) -> Self {
        if dark {
            Self::dark()
        } else {
            Self::light()
        }
    }

    pub fn light() -> Self {
        Self {
            dark: false,
            header_bg: Color32::from_rgb(0x0F, 0x17, 0x2A),
            header_surface: Color32::from_rgb(0x1E, 0x29, 0x3B),
            header_divider: Color32::from_rgb(0x2B, 0x3B, 0x55),
            header_text: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            header_muted: Color32::from_rgb(0x94, 0xA3, 0xB8),

            accent: Color32::from_rgb(0x25, 0x63, 0xEB),
            accent_soft: Color32::from_rgb(0xE8, 0xF0, 0xFE),
            accent_border: Color32::from_rgb(0x93, 0xC5, 0xFD),
            sky: Color32::from_rgb(0x38, 0xBD, 0xF8),
            sky_text: Color32::from_rgb(0x0B, 0x1E, 0x3D),

            panel_bg: Color32::WHITE,
            surface_alt: Color32::from_rgb(0xF8, 0xFA, 0xFC),
            canvas_bg: Color32::from_rgb(0xF4, 0xF7, 0xFB),
            canvas_dot: Color32::from_rgb(0xD3, 0xDE, 0xE8),
            track_bg: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            card_bg: Color32::from_rgb(0xFA, 0xFC, 0xFE),
            node_bg: Color32::WHITE,
            active_card_bg: Color32::from_rgb(0xF0, 0xF6, 0xFF),
            hover_row_bg: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            table_header_bg: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            line: Color32::from_rgb(0xE2, 0xE8, 0xF0),
            line_strong: Color32::from_rgb(0xCB, 0xD5, 0xE1),

            ink: Color32::from_rgb(0x1E, 0x29, 0x3B),
            muted: Color32::from_rgb(0x5A, 0x6D, 0x80),
            subtle: Color32::from_rgb(0x88, 0x99, 0xAA),

            red: Color32::from_rgb(0xC2, 0x30, 0x35),
            red_soft_bg: Color32::from_rgb(0xFE, 0xF2, 0xF2),
            red_border: Color32::from_rgb(0xFC, 0xA5, 0xA5),
            red_fg: Color32::from_rgb(0xB9, 0x1C, 0x1C),
            gold: Color32::from_rgb(0xB4, 0x69, 0x0E),
            gold_soft_bg: Color32::from_rgb(0xFF, 0xF7, 0xE0),
            green_bg: Color32::from_rgb(0xDC, 0xFC, 0xE7),
            green_fg: Color32::from_rgb(0x0F, 0x76, 0x6E),
            amber_bg: Color32::from_rgb(0xFE, 0xF3, 0xC7),
            amber_fg: Color32::from_rgb(0x9A, 0x5B, 0x08),
            reject_ink: Color32::from_rgb(0xC2, 0x5E, 0x16),
            lookup_ink: Color32::from_rgb(0x72, 0x53, 0xAB),
        }
    }

    pub fn dark() -> Self {
        Self {
            dark: true,
            header_bg: Color32::from_rgb(0x09, 0x0E, 0x1A),
            header_surface: Color32::from_rgb(0x16, 0x20, 0x33),
            header_divider: Color32::from_rgb(0x28, 0x35, 0x4D),
            header_text: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            header_muted: Color32::from_rgb(0x94, 0xA3, 0xB8),

            accent: Color32::from_rgb(0x3B, 0x82, 0xF6),
            accent_soft: Color32::from_rgb(0x17, 0x25, 0x44),
            accent_border: Color32::from_rgb(0x3B, 0x82, 0xF6),
            sky: Color32::from_rgb(0x38, 0xBD, 0xF8),
            sky_text: Color32::from_rgb(0x08, 0x1A, 0x33),

            panel_bg: Color32::from_rgb(0x11, 0x18, 0x27),
            surface_alt: Color32::from_rgb(0x16, 0x20, 0x32),
            canvas_bg: Color32::from_rgb(0x0B, 0x11, 0x20),
            canvas_dot: Color32::from_rgb(0x25, 0x32, 0x47),
            track_bg: Color32::from_rgb(0x1A, 0x24, 0x36),
            card_bg: Color32::from_rgb(0x17, 0x21, 0x33),
            node_bg: Color32::from_rgb(0x18, 0x22, 0x34),
            active_card_bg: Color32::from_rgb(0x1B, 0x2A, 0x46),
            hover_row_bg: Color32::from_rgb(0x1E, 0x29, 0x3B),
            table_header_bg: Color32::from_rgb(0x1A, 0x24, 0x36),
            line: Color32::from_rgb(0x26, 0x33, 0x49),
            line_strong: Color32::from_rgb(0x36, 0x45, 0x5E),

            ink: Color32::from_rgb(0xE8, 0xEF, 0xF7),
            muted: Color32::from_rgb(0x94, 0xA3, 0xB8),
            subtle: Color32::from_rgb(0x64, 0x74, 0x8B),

            red: Color32::from_rgb(0xF8, 0x71, 0x71),
            red_soft_bg: Color32::from_rgb(0x35, 0x16, 0x1C),
            red_border: Color32::from_rgb(0x99, 0x1B, 0x1B),
            red_fg: Color32::from_rgb(0xFC, 0xA5, 0xA5),
            gold: Color32::from_rgb(0xFB, 0xBF, 0x24),
            gold_soft_bg: Color32::from_rgb(0x33, 0x27, 0x12),
            green_bg: Color32::from_rgb(0x10, 0x31, 0x27),
            green_fg: Color32::from_rgb(0x4A, 0xDE, 0x80),
            amber_bg: Color32::from_rgb(0x36, 0x26, 0x11),
            amber_fg: Color32::from_rgb(0xFB, 0xBF, 0x24),
            reject_ink: Color32::from_rgb(0xFB, 0x92, 0x3C),
            lookup_ink: Color32::from_rgb(0xA7, 0x8B, 0xFA),
        }
    }

    pub fn family_colors(&self, family: &str) -> (Color32, Color32) {
        if self.dark {
            match family {
                "Sources" => (
                    Color32::from_rgb(0x16, 0x2C, 0x4D),
                    Color32::from_rgb(0x60, 0xA5, 0xFA),
                ),
                "Prepare" => (
                    Color32::from_rgb(0x10, 0x32, 0x2B),
                    Color32::from_rgb(0x34, 0xD3, 0x99),
                ),
                "Transform" => (
                    Color32::from_rgb(0x35, 0x27, 0x12),
                    Color32::from_rgb(0xFB, 0xBF, 0x24),
                ),
                "Combine" => (
                    Color32::from_rgb(0x28, 0x1E, 0x44),
                    Color32::from_rgb(0xA7, 0x8B, 0xFA),
                ),
                "Output" => (
                    Color32::from_rgb(0x3A, 0x1D, 0x1A),
                    Color32::from_rgb(0xFB, 0x71, 0x85),
                ),
                _ => (
                    Color32::from_rgb(0x1E, 0x29, 0x3B),
                    Color32::from_rgb(0x94, 0xA3, 0xB8),
                ),
            }
        } else {
            match family {
                "Sources" => (
                    Color32::from_rgb(0xE0, 0xEE, 0xFE),
                    Color32::from_rgb(0x1D, 0x5B, 0xB8),
                ),
                "Prepare" => (
                    Color32::from_rgb(0xD9, 0xF5, 0xEC),
                    Color32::from_rgb(0x08, 0x77, 0x62),
                ),
                "Transform" => (
                    Color32::from_rgb(0xFE, 0xF1, 0xD6),
                    Color32::from_rgb(0x97, 0x5F, 0x0B),
                ),
                "Combine" => (
                    Color32::from_rgb(0xED, 0xE9, 0xFE),
                    Color32::from_rgb(0x6D, 0x3D, 0xB5),
                ),
                "Output" => (
                    Color32::from_rgb(0xFD, 0xE7, 0xE2),
                    Color32::from_rgb(0xB4, 0x41, 0x2A),
                ),
                _ => (
                    Color32::from_rgb(0xEE, 0xF2, 0xF6),
                    Color32::from_rgb(0x33, 0x4E, 0x68),
                ),
            }
        }
    }

    pub fn primary_button(&self, label: &str) -> egui::Button<'static> {
        egui::Button::new(RichText::new(label.to_string()).color(Color32::WHITE).strong())
            .fill(self.accent)
            .stroke(Stroke::new(1.0_f32, self.accent))
            .rounding(Rounding::same(6.0))
    }

    pub fn secondary_button(&self, label: &str) -> egui::Button<'static> {
        egui::Button::new(RichText::new(label.to_string()).color(self.ink).strong())
            .fill(self.card_bg)
            .stroke(Stroke::new(1.0_f32, self.line_strong))
            .rounding(Rounding::same(6.0))
    }

    pub fn ghost_button(&self, label: &str, color: Color32) -> egui::Button<'static> {
        egui::Button::new(RichText::new(label.to_string()).color(color).size(12.5))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .rounding(Rounding::same(6.0))
    }

    pub fn danger_button(&self, label: &str) -> egui::Button<'static> {
        egui::Button::new(RichText::new(label.to_string()).color(self.red_fg).strong())
            .fill(self.red_soft_bg)
            .stroke(Stroke::new(1.0_f32, self.red_border))
            .rounding(Rounding::same(6.0))
    }

    pub fn header_button(&self, label: &str) -> egui::Button<'static> {
        egui::Button::new(
            RichText::new(label.to_string())
                .color(self.header_text)
                .size(13.0),
        )
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(6.0))
    }

    pub fn header_pill_button(&self, label: &str, dot: Option<Color32>) -> egui::Button<'static> {
        let text = match dot {
            Some(_) => format!("●  {}", label),
            None => label.to_string(),
        };
        let rt = match dot {
            Some(c) => RichText::new(text).color(c).size(12.5).strong(),
            None => RichText::new(text).color(self.header_text).size(12.5),
        };
        egui::Button::new(rt)
            .fill(self.header_surface)
            .stroke(Stroke::new(1.0_f32, self.header_divider))
            .rounding(Rounding::same(6.0))
    }

    pub fn card_frame(&self) -> egui::Frame {
        egui::Frame::none()
            .fill(self.card_bg)
            .stroke(Stroke::new(1.0_f32, self.line))
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::same(12.0))
    }

    pub fn error_callout(&self, ui: &mut egui::Ui, text: &str) {
        egui::Frame::none()
            .fill(self.red_soft_bg)
            .stroke(Stroke::new(1.0_f32, self.red_border))
            .rounding(Rounding::same(7.0))
            .inner_margin(Margin::symmetric(10.0, 8.0))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("!").size(13.0).strong().color(self.red));
                    ui.label(RichText::new(text).size(12.0).color(self.red_fg));
                });
            });
    }

    pub fn section_heading(&self, ui: &mut egui::Ui, label: &str, count: Option<usize>) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(label).size(10.5).strong().color(self.muted));
            if let Some(n) = count {
                ui.label(RichText::new(format!("· {}", n)).size(10.5).color(self.subtle));
            }
        });
    }
}

/// Validate that `bytes` at `face_index` is a well-formed TrueType/OpenType outline font
/// (single font or TTC collection) supported by `epaint` / `ab_glyph`, rejecting
/// truncated files, bitmap-only (`CBDT`/`sbix`), and `CFF2`-only fonts.
pub fn is_valid_outline_font(bytes: &[u8], face_index: u32) -> bool {
    fn is_sfnt_magic(magic: &[u8]) -> bool {
        magic == [0x00, 0x01, 0x00, 0x00] || magic == b"true" || magic == b"OTTO"
    }

    if bytes.len() < 12 {
        return false;
    }

    let magic = &bytes[0..4];
    let face_offset: usize = if magic == b"ttcf" {
        let num_fonts = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if face_index >= num_fonts {
            return false;
        }
        let Some(entry_off) = (face_index as usize)
            .checked_mul(4)
            .and_then(|o| 12usize.checked_add(o))
        else {
            return false;
        };
        let Some(entry_end) = entry_off.checked_add(4) else {
            return false;
        };
        if entry_end > bytes.len() {
            return false;
        }
        let off = u32::from_be_bytes([
            bytes[entry_off],
            bytes[entry_off + 1],
            bytes[entry_off + 2],
            bytes[entry_off + 3],
        ]) as usize;
        let Some(hdr_end) = off.checked_add(12) else {
            return false;
        };
        if hdr_end > bytes.len() || !is_sfnt_magic(&bytes[off..off + 4]) {
            return false;
        }
        off
    } else if is_sfnt_magic(magic) {
        if face_index != 0 {
            return false;
        }
        0
    } else {
        return false;
    };

    let num_tables = u16::from_be_bytes([bytes[face_offset + 4], bytes[face_offset + 5]]) as usize;
    if num_tables == 0 {
        return false;
    }
    let Some(dir_start) = face_offset.checked_add(12) else {
        return false;
    };
    let Some(dir_end) = num_tables
        .checked_mul(16)
        .and_then(|n| dir_start.checked_add(n))
    else {
        return false;
    };
    if dir_end > bytes.len() {
        return false;
    }

    let mut has_cmap = false;
    let mut has_head = false;
    let mut has_hhea = false;
    let mut has_maxp = false;
    let mut has_glyf = false;
    let mut has_loca = false;
    let mut has_cff = false;

    for i in 0..num_tables {
        let rec = dir_start + i * 16;
        let tag = &bytes[rec..rec + 4];
        let tbl_off = u32::from_be_bytes([
            bytes[rec + 8],
            bytes[rec + 9],
            bytes[rec + 10],
            bytes[rec + 11],
        ]) as usize;
        let tbl_len = u32::from_be_bytes([
            bytes[rec + 12],
            bytes[rec + 13],
            bytes[rec + 14],
            bytes[rec + 15],
        ]) as usize;
        let Some(tbl_end) = tbl_off.checked_add(tbl_len) else {
            return false;
        };
        if tbl_end > bytes.len() {
            return false;
        }

        if tbl_len > 0 {
            match tag {
                b"cmap" => has_cmap = true,
                b"head" => has_head = true,
                b"hhea" => has_hhea = true,
                b"maxp" => has_maxp = true,
                b"glyf" => has_glyf = true,
                b"loca" => has_loca = true,
                b"CFF " => has_cff = true,
                _ => {}
            }
        }
    }

    has_cmap && has_head && has_hhea && has_maxp && ((has_glyf && has_loca) || has_cff)
}

#[allow(dead_code)]
fn load_first_valid_font(candidates: &[(std::path::PathBuf, u32)]) -> Option<(Vec<u8>, u32)> {
    for (path, index) in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            if is_valid_outline_font(&bytes, *index) {
                return Some((bytes, *index));
            }
        }
    }
    None
}

#[allow(dead_code)]
fn register_font(fonts: &mut FontDefinitions, key: &str, bytes: Vec<u8>, index: u32) {
    let mut data = FontData::from_owned(bytes);
    data.index = index;
    fonts.font_data.insert(key.into(), data.into());
}

#[allow(dead_code)]
fn insert_before_emoji(list: &mut Vec<String>, key: String) {
    if list.iter().any(|k| k == &key) {
        return;
    }
    if let Some(pos) = list
        .iter()
        .position(|k| k == "NotoEmoji-Regular" || k == "emoji-icon-font")
    {
        list.insert(pos, key);
    } else {
        list.push(key);
    }
}

/// Build platform-appropriate `FontDefinitions` with validated Unicode fallback chains
/// covering Latin, Symbols, Thai/Khmer/Lao, Indic, CJK, Arabic/Hebrew, and Emoji.
pub fn build_font_definitions() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();

    #[cfg(windows)]
    {
        let fonts_dir = std::env::var_os("WINDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
            .join("Fonts");

        if let Some((bytes, idx)) = load_first_valid_font(&[(fonts_dir.join("consola.ttf"), 0)]) {
            register_font(&mut fonts, "consolas", bytes, idx);
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "consolas".into());
        }

        if let Some((bytes, idx)) = load_first_valid_font(&[
            (fonts_dir.join("segoeui.ttf"), 0),
            (fonts_dir.join("arial.ttf"), 0),
        ]) {
            register_font(&mut fonts, "segoe_ui", bytes, idx);
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "segoe_ui".into());
            insert_before_emoji(
                fonts.families.entry(FontFamily::Monospace).or_default(),
                "segoe_ui".into(),
            );
        }

        let fallbacks: &[(&str, &[(&str, u32)])] = &[
            ("segoe_sym", &[("seguisym.ttf", 0)]),
            (
                "leelawadee_ui",
                &[("LeelawUI.ttf", 0), ("KhmerUI.ttf", 0), ("tahoma.ttf", 0)],
            ),
            ("nirmala_ui", &[("Nirmala.ttf", 0), ("Nirmala.ttc", 0)]),
            ("ms_yahei", &[("msyh.ttc", 0), ("simsun.ttc", 0)]),
            ("yu_gothic", &[("YuGothR.ttc", 0), ("msgothic.ttc", 0)]),
            ("malgun_gothic", &[("malgun.ttf", 0)]),
            ("ms_jhenghei", &[("msjh.ttc", 0)]),
            ("segoe_emoji", &[("seguiemj.ttf", 0)]),
        ];

        for (key, candidates) in fallbacks {
            let paths: Vec<(std::path::PathBuf, u32)> = candidates
                .iter()
                .map(|(file, idx)| (fonts_dir.join(file), *idx))
                .collect();
            if let Some((bytes, idx)) = load_first_valid_font(&paths) {
                register_font(&mut fonts, key, bytes, idx);
                insert_before_emoji(
                    fonts.families.entry(FontFamily::Proportional).or_default(),
                    (*key).into(),
                );
                insert_before_emoji(
                    fonts.families.entry(FontFamily::Monospace).or_default(),
                    (*key).into(),
                );
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let sys_fonts = std::path::PathBuf::from("/System/Library/Fonts");

        if let Some((bytes, idx)) = load_first_valid_font(&[(sys_fonts.join("Menlo.ttc"), 0)]) {
            register_font(&mut fonts, "menlo", bytes, idx);
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "menlo".into());
        }

        if let Some((bytes, idx)) = load_first_valid_font(&[(sys_fonts.join("SFNS.ttf"), 0)]) {
            register_font(&mut fonts, "sf_ns", bytes, idx);
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "sf_ns".into());
            insert_before_emoji(
                fonts.families.entry(FontFamily::Monospace).or_default(),
                "sf_ns".into(),
            );
        }

        let fallbacks: &[(&str, &[(&str, u32)])] = &[
            ("arial_unicode", &[("Supplemental/Arial Unicode.ttf", 0)]),
            ("pingfang", &[("PingFang.ttc", 0)]),
            ("hiragino_sans_gb", &[("Hiragino Sans GB.ttc", 0)]),
            ("apple_sd_gothic_neo", &[("AppleSDGothicNeo.ttc", 0)]),
            ("kohinoor", &[("Kohinoor.ttc", 0)]),
            ("thonburi", &[("Thonburi.ttc", 0)]),
            (
                "khmer_sangam_mn",
                &[
                    ("Khmer Sangam MN.ttf", 0),
                    ("Supplemental/Khmer Sangam MN.ttf", 0),
                ],
            ),
        ];

        for (key, candidates) in fallbacks {
            let paths: Vec<(std::path::PathBuf, u32)> = candidates
                .iter()
                .map(|(rel, idx)| (sys_fonts.join(rel), *idx))
                .collect();
            if let Some((bytes, idx)) = load_first_valid_font(&paths) {
                register_font(&mut fonts, key, bytes, idx);
                insert_before_emoji(
                    fonts.families.entry(FontFamily::Proportional).or_default(),
                    (*key).into(),
                );
                insert_before_emoji(
                    fonts.families.entry(FontFamily::Monospace).or_default(),
                    (*key).into(),
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some((bytes, idx)) = load_first_valid_font(&[
            (
                std::path::PathBuf::from("/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf"),
                0,
            ),
            (
                std::path::PathBuf::from("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
                0,
            ),
        ]) {
            register_font(&mut fonts, "linux_mono", bytes, idx);
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "linux_mono".into());
        }

        if let Some((bytes, idx)) = load_first_valid_font(&[
            (
                std::path::PathBuf::from("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"),
                0,
            ),
            (
                std::path::PathBuf::from("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
                0,
            ),
        ]) {
            register_font(&mut fonts, "linux_sans", bytes, idx);
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "linux_sans".into());
            insert_before_emoji(
                fonts.families.entry(FontFamily::Monospace).or_default(),
                "linux_sans".into(),
            );
        }

        let fallbacks: &[(&str, &str, u32)] = &[
            (
                "noto_symbols2",
                "/usr/share/fonts/truetype/noto/NotoSansSymbols2-Regular.ttf",
                0,
            ),
            (
                "noto_thai",
                "/usr/share/fonts/truetype/noto/NotoSansThai-Regular.ttf",
                0,
            ),
            (
                "noto_khmer",
                "/usr/share/fonts/truetype/noto/NotoSansKhmer-Regular.ttf",
                0,
            ),
            (
                "noto_devanagari",
                "/usr/share/fonts/truetype/noto/NotoSansDevanagari-Regular.ttf",
                0,
            ),
            (
                "noto_arabic",
                "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
                0,
            ),
            (
                "noto_hebrew",
                "/usr/share/fonts/truetype/noto/NotoSansHebrew-Regular.ttf",
                0,
            ),
            (
                "noto_cjk",
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                0,
            ),
            (
                "dejavu_sans",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                0,
            ),
        ];

        for (key, path, idx) in fallbacks {
            if let Some((bytes, face_idx)) =
                load_first_valid_font(&[(std::path::PathBuf::from(path), *idx)])
            {
                register_font(&mut fonts, key, bytes, face_idx);
                insert_before_emoji(
                    fonts.families.entry(FontFamily::Proportional).or_default(),
                    (*key).into(),
                );
                insert_before_emoji(
                    fonts.families.entry(FontFamily::Monospace).or_default(),
                    (*key).into(),
                );
            }
        }
    }

    fonts
}

/// Install crisp native UI, monospace, and Unicode fallback fonts when available.
pub fn install_fonts(ctx: &egui::Context) {
    ctx.set_fonts(build_font_definitions());
}

pub fn apply_studio_visuals(ctx: &egui::Context, dark: bool) {
    let pal = Palette::for_mode(dark);
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.window_fill = pal.panel_bg;
    visuals.panel_fill = pal.panel_bg;
    visuals.faint_bg_color = pal.surface_alt;
    visuals.extreme_bg_color = if dark {
        Color32::from_rgb(0x0D, 0x14, 0x24)
    } else {
        Color32::WHITE
    };
    visuals.window_rounding = Rounding::same(10.0);
    visuals.window_stroke = Stroke::new(1.0_f32, pal.line_strong);
    visuals.window_shadow = Shadow {
        offset: Vec2::new(0.0, 8.0),
        blur: 26.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if dark { 110 } else { 28 }),
    };
    visuals.popup_shadow = Shadow {
        offset: Vec2::new(0.0, 4.0),
        blur: 14.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if dark { 90 } else { 22 }),
    };
    visuals.selection.bg_fill = pal.accent_soft;
    visuals.selection.stroke = Stroke::new(1.2_f32, pal.accent);
    visuals.hyperlink_color = pal.accent;

    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.ink);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.line);
    visuals.widgets.noninteractive.rounding = Rounding::same(6.0);

    visuals.widgets.inactive.bg_fill = pal.card_bg;
    visuals.widgets.inactive.weak_bg_fill = pal.surface_alt;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, pal.ink);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.line_strong);
    visuals.widgets.inactive.rounding = Rounding::same(6.0);

    visuals.widgets.hovered.bg_fill = pal.accent_soft;
    visuals.widgets.hovered.weak_bg_fill = pal.hover_row_bg;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, pal.ink);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.accent_border);
    visuals.widgets.hovered.rounding = Rounding::same(6.0);

    visuals.widgets.active.bg_fill = pal.accent_soft;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, pal.accent);
    visuals.widgets.active.bg_stroke = Stroke::new(1.4_f32, pal.accent);
    visuals.widgets.active.rounding = Rounding::same(6.0);

    visuals.widgets.open.bg_fill = pal.accent_soft;
    visuals.widgets.open.bg_stroke = Stroke::new(1.2_f32, pal.accent);
    visuals.widgets.open.rounding = Rounding::same(6.0);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.text_styles.insert(TextStyle::Heading, FontId::proportional(18.0));
    style.text_styles.insert(TextStyle::Body, FontId::proportional(13.0));
    style.text_styles.insert(TextStyle::Button, FontId::proportional(12.5));
    style.text_styles.insert(TextStyle::Monospace, FontId::monospace(12.5));
    style.text_styles.insert(TextStyle::Small, FontId::proportional(11.0));
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    style.spacing.window_margin = Margin::same(16.0);
    style.spacing.interact_size = Vec2::new(36.0, 28.0);
    style.spacing.combo_height = 280.0;
    style.spacing.scroll.bar_width = 7.0;
    style.spacing.scroll.floating = true;
    ctx.set_style(style);
}

/// Generate a crisp 64×64 RGBA PipeCraft Studio window/taskbar icon.
pub fn app_icon() -> egui::IconData {
    const N: usize = 64;
    let mut rgba = vec![0u8; N * N * 4];
    let set_px = |buf: &mut [u8], x: usize, y: usize, col: [u8; 4], alpha: f32| {
        if x >= N || y >= N || alpha <= 0.0 {
            return;
        }
        let i = (y * N + x) * 4;
        let a = alpha.clamp(0.0, 1.0);
        let inv = 1.0 - a;
        buf[i] = (col[0] as f32 * a + buf[i] as f32 * inv) as u8;
        buf[i + 1] = (col[1] as f32 * a + buf[i + 1] as f32 * inv) as u8;
        buf[i + 2] = (col[2] as f32 * a + buf[i + 2] as f32 * inv) as u8;
        buf[i + 3] = ((col[3] as f32 * a + buf[i + 3] as f32 * inv).min(255.0)) as u8;
    };

    // Rounded Midnight Indigo square background
    let bg = [0x0F, 0x17, 0x2A, 0xFF];
    let rad = 14.0_f32;
    for y in 0..N {
        for x in 0..N {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let dx = (fx - 32.0).abs() - (32.0 - rad - 1.0);
            let dy = (fy - 32.0).abs() - (32.0 - rad - 1.0);
            let dist = (dx.max(0.0).hypot(dy.max(0.0))) + dx.max(dy).min(0.0) - rad;
            if dist < 1.0 {
                let cov = (1.0 - dist).clamp(0.0, 1.0);
                let i = (y * N + x) * 4;
                rgba[i] = bg[0];
                rgba[i + 1] = bg[1];
                rgba[i + 2] = bg[2];
                rgba[i + 3] = (255.0 * cov) as u8;
            }
        }
    }

    // Draw crossed S-curves & 4 endpoint circles
    let draw_curve = |buf: &mut [u8], y0: f32, y1: f32, col: [u8; 4], width: f32| {
        let p0 = Pos2::new(14.0, y0);
        let p1 = Pos2::new(32.0, y0);
        let p2 = Pos2::new(32.0, y1);
        let p3 = Pos2::new(50.0, y1);
        for y in 0..N {
            for x in 0..N {
                let pt = Pos2::new(x as f32 + 0.5, y as f32 + 0.5);
                let d = bezier_distance(p0, p1, p2, p3, pt);
                if d < width + 1.0 {
                    set_px(buf, x, y, col, (width + 0.5 - d).clamp(0.0, 1.0));
                }
            }
        }
    };

    draw_curve(&mut rgba, 48.0, 16.0, [0x60, 0xA5, 0xFA, 0xFF], 3.4);
    draw_curve(&mut rgba, 16.0, 48.0, [0x0F, 0x17, 0x2A, 0xFF], 5.8);
    draw_curve(&mut rgba, 16.0, 48.0, [0x38, 0xBD, 0xF8, 0xFF], 3.4);

    for (cx, cy, col) in [
        (14.0_f32, 16.0_f32, [0xF8, 0xFA, 0xFC, 0xFF]),
        (14.0, 48.0, [0x38, 0xBD, 0xF8, 0xFF]),
        (50.0, 16.0, [0x38, 0xBD, 0xF8, 0xFF]),
        (50.0, 48.0, [0xF8, 0xFA, 0xFC, 0xFF]),
    ] {
        for y in 0..N {
            for x in 0..N {
                let d = (x as f32 + 0.5 - cx).hypot(y as f32 + 0.5 - cy);
                if d < 7.2 {
                    set_px(&mut rgba, x, y, col, (6.5 - d).clamp(0.0, 1.0));
                }
            }
        }
    }

    egui::IconData {
        rgba,
        width: N as u32,
        height: N as u32,
    }
}

pub fn pill_badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    let font = FontId::proportional(10.5);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, fg);
    let pad = Vec2::new(16.0, 6.0);
    let size = Vec2::new(galley.size().x + pad.x, (galley.size().y + pad.y).max(20.0));
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, Rounding::same(rect.height() * 0.5), bg);
    ui.painter().galley(rect.center() - galley.size() * 0.5, galley, fg);
}

/// Paint the PipeCraft Studio crossed-pipeline brand emblem.
pub fn paint_logo(ui: &mut egui::Ui, size: f32, header_bg: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let s = size / 34.0;
    let pt = |x: f32, y: f32| Pos2::new(rect.left() + x * s, rect.top() + y * s);
    let sky = Color32::from_rgb(0x38, 0xBD, 0xF8);

    p.add(egui::epaint::CubicBezierShape::from_points_stroke(
        [pt(6.0, 26.0), pt(17.0, 26.0), pt(17.0, 8.0), pt(28.0, 8.0)],
        false,
        Color32::TRANSPARENT,
        Stroke::new(3.6 * s, Color32::from_rgb(0x60, 0xA5, 0xFA)),
    ));
    p.add(egui::epaint::CubicBezierShape::from_points_stroke(
        [pt(6.0, 8.0), pt(17.0, 8.0), pt(17.0, 26.0), pt(28.0, 26.0)],
        false,
        Color32::TRANSPARENT,
        Stroke::new(5.6 * s, header_bg),
    ));
    p.add(egui::epaint::CubicBezierShape::from_points_stroke(
        [pt(6.0, 8.0), pt(17.0, 8.0), pt(17.0, 26.0), pt(28.0, 26.0)],
        false,
        Color32::TRANSPARENT,
        Stroke::new(3.6 * s, sky),
    ));
    let r = 4.1 * s;
    p.circle_filled(pt(6.0, 8.0), r, Color32::from_rgb(0xF8, 0xFA, 0xFC));
    p.circle_filled(pt(6.0, 26.0), r, sky);
    p.circle_filled(pt(28.0, 8.0), r, sky);
    p.circle_filled(pt(28.0, 26.0), r, Color32::from_rgb(0xF8, 0xFA, 0xFC));
}

/// Paint crisp geometric vector glyph inside a rounded family tile.
pub fn paint_family_tile(p: &egui::Painter, rect: Rect, pal: &Palette, family: &str, comp_id: &str) {
    let (bg, fg) = pal.family_colors(family);
    let r = (rect.width() * 0.24).clamp(4.0, 10.0);
    p.rect_filled(rect, Rounding::same(r), bg);

    let c = rect.center();
    let u = rect.width() * 0.27;
    let st = Stroke::new((rect.width() * 0.065).clamp(1.2, 2.2), fg);

    if comp_id.starts_with("db") {
        let w = u * 1.45;
        let h = u * 1.45;
        let top_rect =
            Rect::from_center_size(Pos2::new(c.x, c.y - h * 0.45), Vec2::new(w, h * 0.45));
        p.rect_stroke(top_rect, Rounding::same(w * 0.35), st);
        p.line_segment(
            [Pos2::new(c.x - w * 0.5, c.y - h * 0.35), Pos2::new(c.x - w * 0.5, c.y + h * 0.45)],
            st,
        );
        p.line_segment(
            [Pos2::new(c.x + w * 0.5, c.y - h * 0.35), Pos2::new(c.x + w * 0.5, c.y + h * 0.45)],
            st,
        );
        p.line_segment(
            [Pos2::new(c.x - w * 0.5, c.y + h * 0.08), Pos2::new(c.x + w * 0.5, c.y + h * 0.08)],
            st,
        );
        p.line_segment(
            [Pos2::new(c.x - w * 0.5, c.y + h * 0.45), Pos2::new(c.x + w * 0.5, c.y + h * 0.45)],
            st,
        );
        return;
    }

    match family {
        "Sources" => {
            let box_r = Rect::from_center_size(c, Vec2::new(u * 1.7, u * 1.45));
            p.rect_stroke(box_r, Rounding::same(1.5), st);
            p.line_segment(
                [
                    Pos2::new(box_r.left(), box_r.top() + box_r.height() * 0.36),
                    Pos2::new(box_r.right(), box_r.top() + box_r.height() * 0.36),
                ],
                st,
            );
            p.line_segment(
                [
                    Pos2::new(box_r.center().x, box_r.top() + box_r.height() * 0.36),
                    Pos2::new(box_r.center().x, box_r.bottom()),
                ],
                st,
            );
        }
        "Prepare" => {
            let top_l = Pos2::new(c.x - u * 0.85, c.y - u * 0.65);
            let top_r = Pos2::new(c.x + u * 0.85, c.y - u * 0.65);
            let mid_l = Pos2::new(c.x - u * 0.22, c.y + u * 0.05);
            let mid_r = Pos2::new(c.x + u * 0.22, c.y + u * 0.05);
            let bot = Pos2::new(c.x, c.y + u * 0.72);
            p.line_segment([top_l, top_r], st);
            p.line_segment([top_l, mid_l], st);
            p.line_segment([top_r, mid_r], st);
            p.line_segment([mid_l, bot], st);
            p.line_segment([mid_r, bot], st);
        }
        "Transform" => {
            for (row_i, knob_x) in [(-0.55_f32, -0.30_f32), (0.0, 0.35), (0.55, -0.10)] {
                let y = c.y + u * row_i;
                p.line_segment([Pos2::new(c.x - u * 0.8, y), Pos2::new(c.x + u * 0.8, y)], st);
                p.circle_filled(Pos2::new(c.x + u * knob_x, y), (u * 0.26).max(1.8), fg);
            }
        }
        "Combine" => {
            p.circle_stroke(Pos2::new(c.x - u * 0.35, c.y), u * 0.56, st);
            p.circle_stroke(Pos2::new(c.x + u * 0.35, c.y), u * 0.56, st);
        }
        "Output" => {
            p.line_segment([Pos2::new(c.x, c.y - u * 0.75), Pos2::new(c.x, c.y + u * 0.25)], st);
            p.line_segment(
                [Pos2::new(c.x - u * 0.42, c.y - u * 0.15), Pos2::new(c.x, c.y + u * 0.25)],
                st,
            );
            p.line_segment(
                [Pos2::new(c.x + u * 0.42, c.y - u * 0.15), Pos2::new(c.x, c.y + u * 0.25)],
                st,
            );
            p.line_segment(
                [Pos2::new(c.x - u * 0.75, c.y + u * 0.35), Pos2::new(c.x - u * 0.75, c.y + u * 0.72)],
                st,
            );
            p.line_segment(
                [Pos2::new(c.x - u * 0.75, c.y + u * 0.72), Pos2::new(c.x + u * 0.75, c.y + u * 0.72)],
                st,
            );
            p.line_segment(
                [Pos2::new(c.x + u * 0.75, c.y + u * 0.72), Pos2::new(c.x + u * 0.75, c.y + u * 0.35)],
                st,
            );
        }
        _ => {
            p.text(c, egui::Align2::CENTER_CENTER, "•", FontId::proportional(13.0), fg);
        }
    }
}

pub fn paint_flow_badge(ui: &mut egui::Ui, pal: &Palette, role: &str) {
    let family = match role {
        "Source" => "Sources",
        "Transform" => "Transform",
        _ => "Output",
    };
    let (_, fg) = pal.family_colors(family);
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(48.0), Sense::hover());
    let p = ui.painter();
    paint_family_tile(p, rect, pal, family, "");
    let border = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 90);
    p.rect_stroke(rect, Rounding::same(11.5), Stroke::new(1.0_f32, border));
}

pub fn paint_arrow(ui: &mut egui::Ui, pal: &Palette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(26.0, 48.0), Sense::hover());
    let p = ui.painter();
    let cy = rect.center().y;
    let stroke = Stroke::new(1.8_f32, pal.subtle);
    p.line_segment(
        [Pos2::new(rect.left() + 3.0, cy), Pos2::new(rect.right() - 4.0, cy)],
        stroke,
    );
    p.line_segment(
        [Pos2::new(rect.right() - 9.0, cy - 5.0), Pos2::new(rect.right() - 4.0, cy)],
        stroke,
    );
    p.line_segment(
        [Pos2::new(rect.right() - 9.0, cy + 5.0), Pos2::new(rect.right() - 4.0, cy)],
        stroke,
    );
}

pub fn bezier_point(p0: Pos2, p1: Pos2, p2: Pos2, p3: Pos2, t: f32) -> Pos2 {
    let u = 1.0 - t;
    let tt = t * t;
    let uu = u * u;
    let uuu = uu * u;
    let ttt = tt * t;
    Pos2::new(
        uuu * p0.x + 3.0 * uu * t * p1.x + 3.0 * u * tt * p2.x + ttt * p3.x,
        uuu * p0.y + 3.0 * uu * t * p1.y + 3.0 * u * tt * p2.y + ttt * p3.y,
    )
}

pub fn bezier_distance(p0: Pos2, p1: Pos2, p2: Pos2, p3: Pos2, pt: Pos2) -> f32 {
    let mut best = f32::INFINITY;
    let steps = 24;
    let mut prev = p0;
    for s in 1..=steps {
        let t = s as f32 / steps as f32;
        let cur = bezier_point(p0, p1, p2, p3, t);
        let d = segment_distance(prev, cur, pt);
        if d < best {
            best = d;
        }
        prev = cur;
    }
    best
}

fn segment_distance(a: Pos2, b: Pos2, p: Pos2) -> f32 {
    let ab = b - a;
    let len2 = ab.length_sq();
    if len2 <= 1e-6 {
        return a.distance(p);
    }
    let t = ((p - a).dot(ab) / len2).clamp(0.0, 1.0);
    let proj = a + ab * t;
    proj.distance(p)
}

pub fn paint_bezier_wire(
    p: &egui::Painter,
    p0: Pos2,
    p1: Pos2,
    p2: Pos2,
    p3: Pos2,
    color: Color32,
    width: f32,
    dashed: bool,
    zoom: f32,
) {
    if dashed {
        let steps = 28;
        let mut prev = p0;
        let mut acc = 0.0_f32;
        let dash = 7.0 * zoom;
        let gap = 4.5 * zoom;
        let period = dash + gap;
        let stroke = Stroke::new(width, color);
        for s in 1..=steps {
            let cur = bezier_point(p0, p1, p2, p3, s as f32 / steps as f32);
            let seg = prev.distance(cur);
            if (acc % period) < dash {
                p.line_segment([prev, cur], stroke);
            }
            acc += seg;
            prev = cur;
        }
    } else {
        p.add(egui::epaint::CubicBezierShape::from_points_stroke(
            [p0, p1, p2, p3],
            false,
            Color32::TRANSPARENT,
            Stroke::new(width, color),
        ));
    }

    let tip = p3 - Vec2::new(6.0 * zoom, 0.0);
    let sz = 5.5 * zoom;
    p.add(egui::Shape::convex_polygon(
        vec![
            tip,
            Pos2::new(tip.x - sz * 1.45, tip.y - sz * 0.72),
            Pos2::new(tip.x - sz * 1.45, tip.y + sz * 0.72),
        ],
        color,
        Stroke::NONE,
    ));
}

/// Paint animated glowing data packets gliding along a cubic Bézier link from source to target.
pub fn paint_bezier_flow_packets(
    p: &egui::Painter,
    p0: Pos2,
    p1: Pos2,
    p2: Pos2,
    p3: Pos2,
    color: Color32,
    time_sec: f64,
    intensity: f32,
    zoom: f32,
) {
    let alpha = (intensity.clamp(0.0, 1.0) * 255.0) as u8;
    if alpha < 8 {
        return;
    }
    let glow_a = ((intensity.clamp(0.0, 1.0) * 95.0) as u8).max(12);
    let glow = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), glow_a);
    let core = Color32::from_rgba_unmultiplied(255, 255, 255, alpha);
    let ring = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha);
    let count = 3usize;
    let speed = 0.85_f64;
    for k in 0..count {
        let phase = ((time_sec * speed + (k as f64 / count as f64)) % 1.0) as f32;
        let t = 0.06 + phase * 0.88;
        let pt = bezier_point(p0, p1, p2, p3, t);
        p.circle_filled(pt, 6.0 * zoom, glow);
        p.circle_filled(pt, 3.3 * zoom, ring);
        p.circle_filled(pt, 1.6 * zoom, core);
    }
}

/// Format an integer row count with thousands commas (e.g. `1,240`).
pub fn format_count(n: usize) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len <= 3 {
        return s;
    }
    let mut out = String::with_capacity(len + (len - 1) / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (len - i) % 3 == 0 {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Format rows/sec throughput compactly (e.g. `840/s`, `12.4k/s`, `1.2M/s`).
pub fn format_rate(rows_per_sec: f64) -> String {
    if !rows_per_sec.is_finite() || rows_per_sec <= 0.0 {
        return String::new();
    }
    if rows_per_sec >= 1_000_000.0 {
        format!("{:.1}M/s", rows_per_sec / 1_000_000.0)
    } else if rows_per_sec >= 10_000.0 {
        format!("{:.0}k/s", rows_per_sec / 1_000.0)
    } else if rows_per_sec >= 1_000.0 {
        format!("{:.1}k/s", rows_per_sec / 1_000.0)
    } else {
        format!("{:.0}/s", rows_per_sec.round())
    }
}

/// Format a microsecond duration compactly for live & completed runtimes (`0.4 ms`, `14 ms`, `1.42 s`, `1m 12.4s`).
pub fn format_duration_us(us: u128) -> String {
    if us == 0 {
        "<0.1 ms".to_string()
    } else if us < 1_000 {
        format!("{:.1} ms", us as f64 / 1000.0)
    } else if us < 1_000_000 {
        format!("{} ms", (us + 500) / 1000)
    } else if us < 60_000_000 {
        format!("{:.2} s", us as f64 / 1_000_000.0)
    } else {
        let total_s = us as f64 / 1_000_000.0;
        let mins = (total_s / 60.0).floor() as u64;
        let rem_s = total_s - (mins as f64 * 60.0);
        format!("{}m {:.1}s", mins, rem_s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sfnt(magic: &[u8; 4], tables: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let num_tables = tables.len() as u16;
        let mut out = Vec::new();
        out.extend_from_slice(magic);
        out.extend_from_slice(&num_tables.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());

        let mut data_offset = 12 + tables.len() * 16;
        for (tag, payload) in tables {
            out.extend_from_slice(*tag);
            out.extend_from_slice(&0u32.to_be_bytes()); // checksum
            out.extend_from_slice(&(data_offset as u32).to_be_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            data_offset += payload.len();
        }
        for (_, payload) in tables {
            out.extend_from_slice(payload);
        }
        out
    }

    fn make_ttc(faces: &[(&[u8; 4], &[(&[u8; 4], &[u8])])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"ttcf");
        out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // version 1.0
        out.extend_from_slice(&(faces.len() as u32).to_be_bytes());
        let header_size = 12 + faces.len() * 4;
        // Reserve offset table
        out.resize(header_size, 0);

        let mut face_offsets = Vec::with_capacity(faces.len());
        let mut face_tables_meta = Vec::with_capacity(faces.len());

        // Compute table directory positions and append directories + payloads
        for (magic, tables) in faces {
            let face_off = out.len();
            face_offsets.push(face_off as u32);

            let num_tables = tables.len() as u16;
            out.extend_from_slice(*magic);
            out.extend_from_slice(&num_tables.to_be_bytes());
            out.extend_from_slice(&[0u8; 6]);

            let rec_start = out.len();
            out.resize(rec_start + tables.len() * 16, 0);
            face_tables_meta.push((rec_start, *tables));
        }

        for (rec_start, tables) in face_tables_meta {
            for (i, (tag, payload)) in tables.iter().enumerate() {
                let tbl_off = out.len() as u32;
                out.extend_from_slice(payload);
                let rec = rec_start + i * 16;
                out[rec..rec + 4].copy_from_slice(*tag);
                out[rec + 8..rec + 12].copy_from_slice(&tbl_off.to_be_bytes());
                out[rec + 12..rec + 16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            }
        }

        for (i, off) in face_offsets.iter().enumerate() {
            let pos = 12 + i * 4;
            out[pos..pos + 4].copy_from_slice(&off.to_be_bytes());
        }
        out
    }

    #[test]
    fn validator_rejects_empty_malformed_and_bitmap_fonts() {
        assert!(!is_valid_outline_font(&[], 0));
        assert!(!is_valid_outline_font(b"short", 0));
        assert!(!is_valid_outline_font(b"not_a_valid_font_header", 0));

        // Bitmap-only (CBDT/CBLC) must be rejected
        let cbdt = make_sfnt(
            &[0x00, 0x01, 0x00, 0x00],
            &[
                (b"cmap", &[1]),
                (b"head", &[1]),
                (b"hhea", &[1]),
                (b"maxp", &[1]),
                (b"CBDT", &[1]),
                (b"CBLC", &[1]),
            ],
        );
        assert!(!is_valid_outline_font(&cbdt, 0));

        // Bitmap-only (sbix) must be rejected
        let sbix = make_sfnt(
            b"true",
            &[
                (b"cmap", &[1]),
                (b"head", &[1]),
                (b"hhea", &[1]),
                (b"maxp", &[1]),
                (b"sbix", &[1]),
            ],
        );
        assert!(!is_valid_outline_font(&sbix, 0));

        // CFF2-only must be rejected
        let cff2 = make_sfnt(
            b"OTTO",
            &[
                (b"cmap", &[1]),
                (b"head", &[1]),
                (b"hhea", &[1]),
                (b"maxp", &[1]),
                (b"CFF2", &[1]),
            ],
        );
        assert!(!is_valid_outline_font(&cff2, 0));

        // glyf without loca must be rejected
        let missing_loca = make_sfnt(
            &[0x00, 0x01, 0x00, 0x00],
            &[
                (b"cmap", &[1]),
                (b"head", &[1]),
                (b"hhea", &[1]),
                (b"maxp", &[1]),
                (b"glyf", &[1]),
            ],
        );
        assert!(!is_valid_outline_font(&missing_loca, 0));

        // Missing required cmap must be rejected
        let missing_cmap = make_sfnt(
            b"OTTO",
            &[
                (b"head", &[1]),
                (b"hhea", &[1]),
                (b"maxp", &[1]),
                (b"CFF ", &[1]),
            ],
        );
        assert!(!is_valid_outline_font(&missing_cmap, 0));
    }

    #[test]
    fn validator_accepts_valid_sfnt_and_ttc_and_checks_bounds() {
        let valid_ttf = make_sfnt(
            &[0x00, 0x01, 0x00, 0x00],
            &[
                (b"cmap", &[1, 2]),
                (b"head", &[1, 2]),
                (b"hhea", &[1, 2]),
                (b"maxp", &[1, 2]),
                (b"glyf", &[1, 2]),
                (b"loca", &[1, 2]),
            ],
        );
        assert!(is_valid_outline_font(&valid_ttf, 0));
        assert!(!is_valid_outline_font(&valid_ttf, 1));

        // Truncated payload must be rejected
        let truncated = &valid_ttf[..valid_ttf.len() - 1];
        assert!(!is_valid_outline_font(truncated, 0));

        let valid_otf = make_sfnt(
            b"OTTO",
            &[
                (b"cmap", &[1]),
                (b"head", &[1]),
                (b"hhea", &[1]),
                (b"maxp", &[1]),
                (b"CFF ", &[1]),
            ],
        );
        assert!(is_valid_outline_font(&valid_otf, 0));

        let ttc = make_ttc(&[
            (
                &[0x00, 0x01, 0x00, 0x00],
                &[
                    (b"cmap", &[1]),
                    (b"head", &[1]),
                    (b"hhea", &[1]),
                    (b"maxp", &[1]),
                    (b"glyf", &[1]),
                    (b"loca", &[1]),
                ],
            ),
            (
                &[0x00, 0x01, 0x00, 0x00],
                &[
                    (b"cmap", &[1]),
                    (b"head", &[1]),
                    (b"hhea", &[1]),
                    (b"maxp", &[1]),
                    (b"CBDT", &[1]),
                ],
            ),
        ]);
        assert!(is_valid_outline_font(&ttc, 0));
        assert!(!is_valid_outline_font(&ttc, 1));
        assert!(!is_valid_outline_font(&ttc, 2));
        assert!(!is_valid_outline_font(&ttc, u32::MAX));
    }

    #[cfg(windows)]
    #[test]
    fn windows_build_font_definitions_registers_valid_unicode_fallbacks() {
        let defs = build_font_definitions();
        let prop = defs
            .families
            .get(&FontFamily::Proportional)
            .expect("Proportional family present");
        let mono = defs
            .families
            .get(&FontFamily::Monospace)
            .expect("Monospace family present");

        assert!(!prop.is_empty());
        assert!(!mono.is_empty());

        for key in prop.iter().chain(mono.iter()) {
            let data = defs
                .font_data
                .get(key)
                .unwrap_or_else(|| panic!("font key '{}' missing from font_data", key));
            assert!(
                is_valid_outline_font(&data.font, data.index),
                "registered font '{}' (index {}) failed SFNT outline validation",
                key,
                data.index
            );
        }

        // On standard Windows installations Segoe UI and Segoe UI Symbol should be installed
        if prop.iter().any(|k| k == "segoe_ui") {
            assert_eq!(prop[0], "segoe_ui");
            assert!(
                mono.iter().any(|k| k == "segoe_ui"),
                "segoe_ui should also be present in Monospace fallback chain"
            );
        }
        if let (Some(sym_pos), Some(noto_pos)) = (
            prop.iter().position(|k| k == "segoe_sym"),
            prop.iter().position(|k| k == "NotoEmoji-Regular"),
        ) {
            assert!(
                sym_pos < noto_pos,
                "segoe_sym must precede NotoEmoji-Regular in Proportional"
            );
        }
        if let (Some(sym_pos), Some(noto_pos)) = (
            mono.iter().position(|k| k == "segoe_sym"),
            mono.iter().position(|k| k == "NotoEmoji-Regular"),
        ) {
            assert!(
                sym_pos < noto_pos,
                "segoe_sym must precede NotoEmoji-Regular in Monospace"
            );
        }
    }
}

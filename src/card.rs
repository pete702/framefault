//! Local Crash Card renderer.
//!
//! All text is irreversibly redacted before it reaches a pixel. The image is a
//! plain RGBA buffer so it can go straight into the OS clipboard.

use std::path::{Path, PathBuf};

use fontdue::{Font, FontSettings};
use tiny_skia::{Color, Paint, Pixmap, Rect, Transform};

use crate::model::{Incident, SystemContext};
use crate::sources::evt::sanitize_invisible;

const WIDTH: usize = 760;
const HEIGHT: usize = 460;
const CARD_X: f32 = 20.0;
const CARD_Y: f32 = 20.0;
const CARD_W: f32 = 720.0;
const CARD_H: f32 = 420.0;
const CONTENT_X: f32 = 46.0;
const CONTENT_RIGHT: f32 = WIDTH as f32 - 40.0;
const CONTENT_WIDTH: f32 = CONTENT_RIGHT - CONTENT_X;

const BG: Rgba = Rgba::new(20, 24, 32, 255);
const CARD: Rgba = Rgba::new(27, 33, 44, 255);
const BORDER: Rgba = Rgba::new(43, 52, 69, 255);
const TEXT: Rgba = Rgba::new(231, 236, 245, 255);
const MUTED: Rgba = Rgba::new(168, 178, 196, 255);
const HIGH: Rgba = Rgba::new(255, 99, 99, 255);
const MEDIUM: Rgba = Rgba::new(255, 184, 77, 255);
const INFO: Rgba = Rgba::new(120, 170, 220, 255);

const ICON_SIZE: usize = 32;
const ICON: &[u8] = include_bytes!("../assets/icon.rgba");

#[derive(Clone, Copy, Debug)]
struct Rgba {
    r: u8,
    g: u8,
    b: u8,
    a: u8,
}

impl Rgba {
    const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    fn color(self) -> Color {
        Color::from_rgba8(self.r, self.g, self.b, self.a)
    }
}

/// A finished Crash Card, ready for `arboard::ImageData`.
pub struct CardImage {
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
}

fn font_candidates() -> Vec<PathBuf> {
    let windows = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let fonts = windows.join("Fonts");
    [
        "segoeui.ttf",
        "arial.ttf",
        "tahoma.ttf",
        "verdana.ttf",
        "calibri.ttf",
    ]
    .iter()
    .map(|name| fonts.join(name))
    .collect()
}

fn load_font() -> Result<Font, String> {
    let candidates = font_candidates();
    for path in &candidates {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        if let Ok(font) = Font::from_bytes(bytes, FontSettings::default()) {
            return Ok(font);
        }
    }
    Err(format!(
        "No usable system sans-serif font found in {}",
        candidates
            .first()
            .and_then(|path| path.parent())
            .map(Path::display)
            .map(|path| path.to_string())
            .unwrap_or_else(|| r"C:\Windows\Fonts".to_owned())
    ))
}

/// Advance width of a character as measured and drawn. Whitespace always
/// advances (even when the font has no glyph for that code point); any other
/// missing glyph returns `None`, so measuring and drawing skip exactly the
/// same characters.
fn glyph_advance(font: &Font, ch: char, size: f32) -> Option<f32> {
    if ch.is_whitespace() || font.lookup_glyph_index(ch) != 0 {
        return Some(font.metrics(ch, size).advance_width);
    }
    None
}

fn text_width(font: &Font, text: &str, size: f32) -> f32 {
    sanitize_invisible(text)
        .chars()
        .filter_map(|ch| glyph_advance(font, ch, size))
        .sum()
}

fn wrap_text(font: &Font, text: &str, size: f32, max_width: f32, max_lines: usize) -> Vec<String> {
    if max_lines == 0 {
        return Vec::new();
    }
    let text = sanitize_invisible(text);
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut current_width = 0.0f32;

    for word in text.split_whitespace() {
        let word_width = text_width(font, word, size);
        let space_width = if current.is_empty() {
            0.0
        } else {
            text_width(font, " ", size)
        };
        if !current.is_empty() && current_width + space_width + word_width <= max_width {
            current.push(' ');
            current_width += space_width;
            current.push_str(word);
            current_width += word_width;
            continue;
        }
        if !current.is_empty() {
            lines.push(std::mem::take(&mut current));
            current_width = 0.0;
            if lines.len() >= max_lines {
                break;
            }
        }
        if word_width <= max_width {
            current.push_str(word);
            current_width = word_width;
        } else {
            let mut chunk = String::new();
            let mut chunk_width = 0.0;
            for ch in word.chars() {
                let Some(ch_width) = glyph_advance(font, ch, size) else {
                    continue;
                };
                if !chunk.is_empty() && chunk_width + ch_width > max_width {
                    lines.push(std::mem::take(&mut chunk));
                    chunk_width = 0.0;
                    if lines.len() >= max_lines {
                        break;
                    }
                }
                chunk.push(ch);
                chunk_width += ch_width;
            }
            if !chunk.is_empty() {
                current = chunk;
                current_width = chunk_width;
            }
        }
        if lines.len() >= max_lines {
            break;
        }
    }
    if lines.len() < max_lines && !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn blend_pixel(pixmap: &mut Pixmap, x: i32, y: i32, color: Rgba) {
    if x < 0 || y < 0 || x >= WIDTH as i32 || y >= HEIGHT as i32 || color.a == 0 {
        return;
    }
    let alpha = color.a as u32;
    let inverse = 255 - alpha;
    let index = ((y as usize * WIDTH) + x as usize) * 4;
    let data = pixmap.data_mut();
    data[index] = ((color.r as u32 * alpha + data[index] as u32 * inverse) / 255) as u8;
    data[index + 1] = ((color.g as u32 * alpha + data[index + 1] as u32 * inverse) / 255) as u8;
    data[index + 2] = ((color.b as u32 * alpha + data[index + 2] as u32 * inverse) / 255) as u8;
    data[index + 3] = 255;
}

fn draw_text(
    pixmap: &mut Pixmap,
    font: &Font,
    text: &str,
    x: f32,
    baseline: f32,
    size: f32,
    color: Rgba,
) {
    let mut pen = x;
    for ch in sanitize_invisible(text).chars() {
        let Some(advance) = glyph_advance(font, ch, size) else {
            // Never draw a `.notdef` box: skip tofu and keep the rest intact.
            continue;
        };
        if ch.is_whitespace() {
            pen += advance;
            continue;
        }
        let (metrics, bitmap) = font.rasterize(ch, size);
        let glyph_x = pen + metrics.xmin as f32;
        let glyph_y = baseline - metrics.height as f32 - metrics.ymin as f32;
        if metrics.width > 0 && metrics.height > 0 {
            for row in 0..metrics.height {
                for col in 0..metrics.width {
                    let coverage = bitmap[row * metrics.width + col] as u32;
                    if coverage == 0 {
                        continue;
                    }
                    let pixel = Rgba {
                        a: ((color.a as u32 * coverage) / 255) as u8,
                        ..color
                    };
                    blend_pixel(
                        pixmap,
                        glyph_x as i32 + col as i32,
                        glyph_y as i32 + row as i32,
                        pixel,
                    );
                }
            }
        }
        pen += advance;
    }
}

fn draw_lines(
    pixmap: &mut Pixmap,
    font: &Font,
    lines: &[String],
    mut baseline: f32,
    size: f32,
    color: Rgba,
    line_height: f32,
) {
    for line in lines {
        draw_text(pixmap, font, line, CONTENT_X, baseline, size, color);
        baseline += line_height;
    }
}

fn fill_rect(pixmap: &mut Pixmap, x: f32, y: f32, width: f32, height: f32, color: Rgba) {
    let Some(rect) = Rect::from_xywh(x, y, width, height) else {
        return;
    };
    let mut paint = Paint::default();
    paint.set_color(color.color());
    pixmap.fill_rect(rect, &paint, Transform::identity(), None);
}

fn draw_icon(pixmap: &mut Pixmap, x: f32, y: f32) {
    if ICON.len() < ICON_SIZE * ICON_SIZE * 4 {
        return;
    }
    for row in 0..ICON_SIZE {
        for col in 0..ICON_SIZE {
            let index = (row * ICON_SIZE + col) * 4;
            let color = Rgba::new(
                ICON[index],
                ICON[index + 1],
                ICON[index + 2],
                ICON[index + 3],
            );
            blend_pixel(pixmap, x as i32 + col as i32, y as i32 + row as i32, color);
        }
    }
}

fn confidence_color(confidence: &str) -> Rgba {
    match confidence.to_ascii_lowercase().as_str() {
        "high" => HIGH,
        "medium" => MEDIUM,
        _ => INFO,
    }
}

fn redacted_frequency(inc: &Incident) -> Option<String> {
    crate::report::frequency_label(inc).map(|line| crate::redact::redact(&line))
}

/// Source column of an evidence line: `time | source | provider | detail`.
fn evidence_source(line: &str) -> &str {
    line.split('|').nth(1).map(str::trim).unwrap_or("")
}

/// First two evidence lines from distinct sources (for example eventlog + dmp),
/// falling back to a second line from the same source when the incident has only
/// one. The card renders each item separately so one long line cannot hide the
/// other source.
fn redacted_evidence(inc: &Incident) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut sources: Vec<String> = Vec::new();

    for finding in &inc.findings {
        for line in &finding.evidence {
            let source = evidence_source(line);
            if sources
                .iter()
                .any(|known| known.eq_ignore_ascii_case(source))
            {
                continue;
            }
            sources.push(source.to_owned());
            out.push(crate::redact::redact(
                &crate::report::clean_evidence_for_report(line),
            ));
            if out.len() >= 2 {
                return out;
            }
        }
    }

    for finding in &inc.findings {
        for line in &finding.evidence {
            let cleaned = crate::redact::redact(&crate::report::clean_evidence_for_report(line));
            if !out.contains(&cleaned) {
                out.push(cleaned);
                if out.len() >= 2 {
                    return out;
                }
            }
        }
    }
    out
}

fn redacted_next_steps(inc: &Incident) -> Vec<String> {
    inc.findings
        .first()
        .map(|finding| {
            finding
                .next_steps
                .iter()
                .take(2)
                .map(|step| crate::redact::redact(step))
                .collect()
        })
        .unwrap_or_default()
}

fn hardware_line(ctx: &SystemContext, incident: &Incident) -> String {
    let windows = crate::redact::redact(&ctx.windows);
    let cpu = crate::redact::redact(&ctx.cpu);
    let gpu = crate::redact::redact(&ctx.gpu);
    let driver = crate::redact::redact(&ctx.driver);
    let pagefile = crate::redact::redact(&ctx.pagefile);
    let mut line = format!(
        "{windows} | {cpu} | {gpu} ({driver}) | RAM {:.1}/{:.1} GiB | Pagefile: {pagefile}",
        ctx.ram_used_gib, ctx.ram_total_gib
    );
    if crate::report::incident_has_gpu_context(incident) {
        line.push_str(&format!(
            " | MPO: {} | HAGS: {}",
            crate::redact::redact(&ctx.mpo),
            crate::redact::redact(&ctx.hags)
        ));
    }
    line
}

/// Render one incident as an opaque RGBA Crash Card. Every string is redacted
/// before fontdue rasterizes a glyph.
pub fn render_crash_card(ctx: &SystemContext, inc: &Incident) -> Result<CardImage, String> {
    let font = load_font()?;
    let primary = inc.findings.first();
    let title = crate::redact::redact(&inc.title);
    let verdict = crate::redact::redact(
        primary
            .map(|finding| finding.verdict.as_str())
            .unwrap_or(inc.title.as_str()),
    );
    let heading = if verdict.is_empty() {
        title.clone()
    } else {
        verdict
    };
    let subtitle = (!title.is_empty() && title != heading).then_some(title);
    let confidence = primary
        .map(|finding| finding.confidence.as_str())
        .unwrap_or("Info");
    let sources = primary
        .map(|finding| finding.source_count.max(1))
        .unwrap_or(1);
    let confidence_color = confidence_color(confidence);
    let frequency = redacted_frequency(inc);
    let evidence = redacted_evidence(inc);
    let next_steps = redacted_next_steps(inc);
    let hardware = hardware_line(ctx, inc);

    let mut pixmap = Pixmap::new(WIDTH as u32, HEIGHT as u32)
        .ok_or_else(|| "Could not allocate the Crash Card canvas".to_owned())?;
    pixmap.fill(BG.color());

    fill_rect(&mut pixmap, CARD_X, CARD_Y, CARD_W, CARD_H, BORDER);
    fill_rect(
        &mut pixmap,
        CARD_X + 1.0,
        CARD_Y + 1.0,
        CARD_W - 2.0,
        CARD_H - 2.0,
        CARD,
    );
    fill_rect(
        &mut pixmap,
        CARD_X + 1.0,
        CARD_Y + 1.0,
        6.0,
        CARD_H - 2.0,
        confidence_color,
    );

    draw_icon(&mut pixmap, CONTENT_X, 32.0);
    draw_text(
        &mut pixmap,
        &font,
        &format!("FrameFault v{}", env!("CARGO_PKG_VERSION")),
        CONTENT_X + 42.0,
        52.0,
        18.0,
        TEXT,
    );

    let time = inc.time.format("%Y-%m-%d %H:%M").to_string();
    let time_width = text_width(&font, &time, 10.0);
    draw_text(
        &mut pixmap,
        &font,
        &time,
        CONTENT_RIGHT - time_width,
        45.0,
        10.0,
        MUTED,
    );

    let repeat = if inc.repeat_count > 1 {
        format!(" [x{}]", inc.repeat_count)
    } else {
        String::new()
    };
    let badge_text = format!(
        "{} | {} SOURCE{}{repeat}",
        confidence.to_ascii_uppercase(),
        sources,
        if sources == 1 { "" } else { "S" }
    );
    let badge_width = text_width(&font, &badge_text, 10.0) + 16.0;
    let badge_x = CONTENT_RIGHT - badge_width;
    fill_rect(
        &mut pixmap,
        badge_x,
        52.0,
        badge_width,
        22.0,
        confidence_color,
    );
    draw_text(
        &mut pixmap,
        &font,
        &badge_text,
        badge_x + 8.0,
        67.0,
        10.0,
        Rgba::new(20, 24, 32, 255),
    );

    let mut y = 112.0f32;
    let title_lines = wrap_text(&font, &heading, 24.0, CONTENT_WIDTH, 2);
    draw_lines(&mut pixmap, &font, &title_lines, y, 24.0, TEXT, 29.0);
    y += title_lines.len() as f32 * 29.0 + 6.0;

    if let Some(subtitle) = subtitle {
        let lines = wrap_text(&font, &subtitle, 11.0, CONTENT_WIDTH, 1);
        draw_lines(&mut pixmap, &font, &lines, y, 11.0, MUTED, 14.0);
        y += lines.len() as f32 * 14.0 + 4.0;
    }

    if let Some(frequency) = frequency {
        let lines = wrap_text(&font, &frequency, 10.0, CONTENT_WIDTH, 1);
        draw_lines(&mut pixmap, &font, &lines, y, 10.0, MUTED, 13.0);
        y += lines.len() as f32 * 13.0 + 4.0;
    }

    let hardware_lines = wrap_text(&font, &hardware, 11.0, CONTENT_WIDTH, 2);
    draw_lines(&mut pixmap, &font, &hardware_lines, y, 11.0, MUTED, 15.0);
    y += hardware_lines.len() as f32 * 15.0 + 10.0;

    if !evidence.is_empty() {
        draw_text(
            &mut pixmap,
            &font,
            "Evidence",
            CONTENT_X,
            y,
            10.0,
            confidence_color,
        );
        y += 14.0;
        for item in &evidence {
            let lines = wrap_text(&font, item, 11.0, CONTENT_WIDTH, 2);
            draw_lines(&mut pixmap, &font, &lines, y, 11.0, TEXT, 15.0);
            y += lines.len() as f32 * 15.0 + 3.0;
        }
        y += 5.0;
    }

    if !next_steps.is_empty() {
        draw_text(
            &mut pixmap,
            &font,
            "Next steps",
            CONTENT_X,
            y,
            10.0,
            confidence_color,
        );
        y += 14.0;
        let step_lines = wrap_text(
            &font,
            &next_steps
                .iter()
                .map(|step| format!("• {step}"))
                .collect::<Vec<_>>()
                .join("   "),
            11.0,
            CONTENT_WIDTH,
            2,
        );
        draw_lines(&mut pixmap, &font, &step_lines, y, 11.0, TEXT, 15.0);
    }

    draw_text(
        &mut pixmap,
        &font,
        "Read-only | 0 Admin | github.com/pete702/framefault",
        CONTENT_X,
        HEIGHT as f32 - 22.0,
        10.0,
        MUTED,
    );

    let rgba = pixmap.data().to_vec();
    debug_assert_eq!(rgba.len(), WIDTH * HEIGHT * 4);
    Ok(CardImage {
        width: WIDTH,
        height: HEIGHT,
        rgba,
    })
}

#[cfg(test)]
mod tests {
    use chrono::Local;

    use super::*;
    use crate::model::Finding;

    fn incident(title: &str) -> Incident {
        Incident {
            title: title.to_owned(),
            time: Local::now(),
            findings: vec![Finding {
                verdict: "GPU driver timeout".to_owned(),
                score: 40,
                confidence: "High".to_owned(),
                source_count: 2,
                evidence: vec![
                    "2026-11-25 10:00:00 | eventlog | nvlddmkm | GPUID=10de:1b06".to_owned(),
                    "2026-11-25 10:00:01 | wer | WER | FaultingModule=nvlddmkm.sys".to_owned(),
                ],
                next_steps: vec![
                    "Remove GPU overclock".to_owned(),
                    "Update the driver".to_owned(),
                ],
                link: None,
                note: None,
            }],
            repeat_count: 1,
            first_seen: None,
        }
    }

    #[test]
    fn renders_a_non_empty_rgba_buffer() {
        let card = render_crash_card(&SystemContext::default(), &incident("Game.exe"))
            .expect("card render");
        assert_eq!(card.width, 760);
        assert_eq!(card.height, 460);
        assert_eq!(card.rgba.len(), card.width * card.height * 4);
        assert!(card.rgba.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn long_lines_and_an_empty_context_do_not_panic() {
        let long =
            "A very long verdict with C:\\Users\\alice\\Game.exe and 192.168.1.20 ".repeat(30);
        let mut inc = incident(&long);
        inc.findings[0].verdict = long.clone();
        inc.findings[0].evidence = vec![long.clone(); 2];
        inc.findings[0].next_steps = vec![long; 2];
        let card = render_crash_card(&SystemContext::default(), &inc).expect("card render");
        assert_eq!(card.rgba.len(), card.width * card.height * 4);
    }

    #[test]
    fn two_evidence_sources_are_both_kept_and_rendered() {
        let mut inc = incident("Game.exe");
        inc.findings[0].source_count = 2;
        inc.findings[0].evidence = vec![
            format!(
                "2026-11-25 10:00:00 | eventlog | Application Error | AppName=Game.exe {}",
                "x".repeat(300)
            ),
            "2026-11-25 10:00:01 | dmp | Game.dll | User-mode minidump: 0xC0000005 at 0x1000"
                .to_owned(),
        ];

        let evidence = redacted_evidence(&inc);
        assert_eq!(evidence.len(), 2, "{evidence:?}");
        assert!(evidence[0].contains("| eventlog |"), "{evidence:?}");
        assert!(evidence[1].contains("| dmp |"), "{evidence:?}");

        let card = render_crash_card(&SystemContext::default(), &inc).expect("card render");
        assert_eq!(card.rgba.len(), card.width * card.height * 4);
    }

    #[test]
    fn hardware_line_names_the_pagefile() {
        let ctx = SystemContext {
            pagefile: "13.4 GiB fixed (E:)".to_owned(),
            ..Default::default()
        };
        let line = hardware_line(&ctx, &incident("Game.exe"));
        assert!(line.contains("| Pagefile: 13.4 GiB fixed (E:)"), "{line}");
        assert!(!line.contains("GiB / 13.4"), "{line}");
    }

    #[cfg(windows)]
    #[test]
    fn invisible_and_missing_glyphs_never_draw_notdef() {
        let font = load_font().expect("system font");
        assert_eq!(sanitize_invisible("A\u{200E}B"), "AB");
        assert!(glyph_advance(&font, 'A', 24.0).is_some());
        assert!(glyph_advance(&font, '\u{10FFFF}', 24.0).is_none());

        let render = |text: &str| {
            let mut pixmap = Pixmap::new(WIDTH as u32, HEIGHT as u32).expect("pixmap");
            pixmap.fill(BG.color());
            draw_text(&mut pixmap, &font, text, 8.0, 40.0, 24.0, TEXT);
            pixmap.data().to_vec()
        };
        assert_eq!(
            render("AB"),
            render("A\u{200E}\u{10FFFF}B"),
            "invisible/missing glyphs must leave no .notdef pixels"
        );
    }

    #[cfg(windows)]
    #[test]
    fn text_width_ignores_glyphs_missing_from_the_font() {
        let font = load_font().expect("system font");
        let missing = ['\u{1F600}', '\u{10FFFF}']
            .into_iter()
            .find(|ch| glyph_advance(&font, *ch, 24.0).is_none())
            .expect("font unexpectedly provides every probe glyph");

        let plain = "AB";
        let dirty = format!("A{missing}B");
        assert_eq!(
            text_width(&font, plain, 24.0),
            text_width(&font, &dirty, 24.0),
            "measurement and drawing must skip the same missing glyph"
        );
        assert!(
            text_width(&font, "ABC", 24.0) > text_width(&font, plain, 24.0),
            "a real glyph must still add width"
        );
    }

    #[cfg(windows)]
    #[test]
    fn whitespace_without_a_glyph_still_advances_the_pen() {
        let font = load_font().expect("system font");
        let space = ['\u{1680}', '\u{2003}', '\u{2028}', '\u{2029}', '\u{3000}']
            .into_iter()
            .find(|ch| ch.is_whitespace() && font.lookup_glyph_index(*ch) == 0)
            .expect("expected at least one whitespace code point without a glyph");
        assert!(
            glyph_advance(&font, space, 24.0).is_some(),
            "whitespace must advance even without a glyph"
        );
        let spaced = format!("A{space}B");
        assert!(
            text_width(&font, &spaced, 24.0) > text_width(&font, "AB", 24.0),
            "whitespace without a glyph must still count in text_width"
        );
    }
}

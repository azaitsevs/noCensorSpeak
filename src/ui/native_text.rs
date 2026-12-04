use eframe::egui::{
    self, epaint::TextShape, Align, Color32, ColorImage, FontFamily, Rect, Shape, TextureHandle,
};
use std::{
    collections::HashMap,
    ptr::null_mut,
    sync::{Arc, Mutex},
};
use windows_sys::Win32::{Foundation::RECT, Graphics::Gdi::*};

const CACHE_PIXELS: usize = 2 * 1024 * 1024;
const CACHE_PASSES: u64 = 120;
const BITMAP_PADDING: i32 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct RunStyle {
    font_pixels: i32,
    semibold: bool,
    indic: bool,
    rtl: bool,
}

#[derive(Default)]
struct Cache {
    runs: HashMap<RunStyle, HashMap<String, Run>>,
    pass: u64,
    pixels: usize,
}

struct Run {
    texture: TextureHandle,
    size: [usize; 2],
    last_used: u64,
}

impl Cache {
    fn begin_pass(&mut self, max_side: usize) {
        self.pass += 1;
        // Leave headroom for a newly opened menu or a DPI change.
        let retention = if self.pixels > CACHE_PIXELS / 2 {
            1
        } else {
            CACHE_PASSES
        };
        let pass = self.pass;
        let mut pixels = 0;
        self.runs.retain(|_, runs| {
            runs.retain(|_, run| {
                if pass - run.last_used > retention
                    || run.size.into_iter().any(|side| side > max_side)
                {
                    return false;
                }
                pixels += run.size[0] * run.size[1];
                true
            });
            !runs.is_empty()
        });
        self.pixels = pixels;
    }

    fn texture(
        &mut self,
        ctx: &egui::Context,
        style: RunStyle,
        text: &str,
        max_side: usize,
    ) -> Option<&Run> {
        use std::collections::hash_map::Entry;

        let runs = self.runs.entry(style).or_default();
        let run = match runs.entry(text.to_owned()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let image = rasterize(
                    style,
                    text,
                    max_side,
                    CACHE_PIXELS.saturating_sub(self.pixels),
                )?;
                let size = image.size;
                self.pixels += size[0] * size[1];
                entry.insert(Run {
                    texture: ctx.load_texture("Windows text", image, egui::TextureOptions::LINEAR),
                    size,
                    last_used: self.pass,
                })
            }
        };
        run.last_used = self.pass;
        Some(run)
    }
}

pub(super) fn install(ctx: &egui::Context, semibold_family: &'static str) {
    let cache = Mutex::new(Cache::default());
    ctx.on_end_pass(
        "Windows text shaping",
        Arc::new(move |ctx| {
            let layers: Vec<_> = ctx.memory(|memory| memory.layer_ids().collect());
            let requests: Vec<_> = ctx.graphics_mut(|graphics| {
                let mut requests = Vec::new();
                for layer in layers {
                    if let Some(paint) = graphics.get(layer) {
                        requests.extend(paint.all_entries().enumerate().filter_map(
                            |(index, clipped)| {
                                needs_shaping(&clipped.shape)
                                    .then(|| (layer, index, clipped.clone()))
                            },
                        ));
                    }
                }
                requests
            });
            let max_side = ctx.input(|input| input.max_texture_side);
            let mut cache = cache.lock().unwrap();
            cache.begin_pass(max_side);
            // Texture uploads acquire the context independently of the paint lists.
            let replacements: Vec<_> = requests
                .into_iter()
                .filter_map(|(layer, index, clipped)| {
                    shape_text(
                        ctx,
                        &mut cache,
                        &clipped.shape,
                        clipped.clip_rect,
                        semibold_family,
                        max_side,
                    )
                    .map(|shape| (layer, index, shape))
                })
                .collect();
            ctx.graphics_mut(|graphics| {
                for (layer, index, shape) in replacements {
                    if let Some(paint) = graphics.get_mut(layer) {
                        paint.mutate_shape(egui::layers::ShapeIdx(index), |clipped| {
                            clipped.shape = shape;
                        });
                    }
                }
            });
        }),
    );
}

fn is_rtl(c: char) -> bool {
    matches!(c, '\u{0590}'..='\u{08ff}' | '\u{fb1d}'..='\u{fdff}' | '\u{fe70}'..='\u{feff}')
}

fn is_indic(c: char) -> bool {
    // Devanagari and Bengali, including their combining marks.
    matches!(c, '\u{0900}'..='\u{09ff}' | '\u{a8e0}'..='\u{a8ff}')
}

fn needs_shaping(shape: &Shape) -> bool {
    match shape {
        Shape::Vec(shapes) => shapes.iter().any(needs_shaping),
        Shape::Text(text) => {
            let job = &text.galley.job;
            // Leave single-line text edit galleys in egui so the displayed glyphs,
            // selection and caret remain in the same coordinate system.
            job.break_on_newline
                && job.sections.len() == 1
                && text.angle == 0.0
                && job.text.chars().any(|c| is_rtl(c) || is_indic(c))
        }
        _ => false,
    }
}

fn shape_text(
    ctx: &egui::Context,
    cache: &mut Cache,
    shape: &Shape,
    clip: Rect,
    semibold_family: &str,
    max_side: usize,
) -> Option<Shape> {
    match shape {
        Shape::Vec(children) => {
            let mut changed = false;
            let children = children
                .iter()
                .map(|child| {
                    if let Some(native) =
                        shape_text(ctx, cache, child, clip, semibold_family, max_side)
                    {
                        changed = true;
                        native
                    } else {
                        child.clone()
                    }
                })
                .collect();
            changed.then_some(Shape::Vec(children))
        }
        Shape::Text(text) if needs_shaping(shape) => {
            render_rows(ctx, cache, text, clip, semibold_family, max_side)
        }
        _ => None,
    }
}

fn render_rows(
    ctx: &egui::Context,
    cache: &mut Cache,
    text: &TextShape,
    clip: Rect,
    semibold_family: &str,
    max_side: usize,
) -> Option<Shape> {
    let galley = &text.galley;
    let job = &galley.job;
    let format = &job.sections.first()?.format;
    if format.background != Color32::TRANSPARENT
        || format.italics
        || format.extra_letter_spacing != 0.0
        || !format.underline.is_empty()
        || !format.strikethrough.is_empty()
        || !text.underline.is_empty()
        || galley
            .rows
            .iter()
            .any(|row| row.visuals.glyph_index_start != 0)
    {
        return None;
    }
    let color = text
        .override_text_color
        .unwrap_or_else(|| {
            if format.color == Color32::PLACEHOLDER {
                text.fallback_color
            } else {
                format.color
            }
        })
        .gamma_multiply(text.opacity_factor);
    let scale = galley.pixels_per_point;
    let font_pixels = (format.font_id.size * scale).round() as i32;
    if !(4..=128).contains(&font_pixels) {
        return None;
    }
    let semibold = matches!(&format.font_id.family, FontFamily::Name(name) if name.as_ref() == semibold_family);
    let mut paragraphs = job.text.split('\n').map(|paragraph| {
        let rtl = paragraph
            .chars()
            .find(|c| c.is_alphabetic())
            .is_some_and(is_rtl);
        (rtl, paragraph.chars().any(is_indic))
    });
    let mut paragraph_style = paragraphs.next();
    let mut rows = Vec::new();
    for row in &galley.rows {
        let (rtl, indic) = paragraph_style?;
        if row.ends_with_newline {
            paragraph_style = paragraphs.next();
        }
        let bounds = row.rect.translate(text.pos.to_vec2());
        if !bounds.intersects(clip) || bounds.width() < 1.0 {
            continue;
        }
        let row_text = row.text();
        let row_text = row_text.trim_end();
        if row_text.is_empty() {
            continue;
        }
        let style = RunStyle {
            font_pixels,
            semibold,
            indic,
            rtl,
        };
        let run = cache.texture(ctx, style, row_text, max_side)?;
        let pad = BITMAP_PADDING as f32 / scale;
        let width = ((run.size[0] as f32 / scale) - 2.0 * pad).min(bounds.width());
        let height = ((run.size[1] as f32 / scale) - 2.0 * pad).min(bounds.height());
        let left = match job.halign {
            Align::Center => bounds.center().x - width / 2.0,
            Align::RIGHT => bounds.right() - width,
            Align::LEFT if rtl => text.pos.x + galley.rect.right() - width,
            Align::LEFT => bounds.left(),
        };
        let min = egui::pos2(left - pad, bounds.center().y - height / 2.0 - pad);
        let rect = Rect::from_min_size(min, egui::vec2(width + 2.0 * pad, height + 2.0 * pad));
        rows.push(Shape::image(
            run.texture.id(),
            rect,
            Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1.0, 1.0)),
            color,
        ));
    }
    (!rows.is_empty()).then_some(Shape::Vec(rows))
}

struct Drawing {
    dc: HDC,
    font: HFONT,
    bitmap: HBITMAP,
}

impl Drop for Drawing {
    fn drop(&mut self) {
        // Deleting the DC releases its selection before we delete the GDI objects.
        unsafe {
            DeleteDC(self.dc);
            if !self.font.is_null() {
                DeleteObject(self.font);
            }
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
        }
    }
}

fn rasterize(
    style: RunStyle,
    text: &str,
    max_side: usize,
    max_pixels: usize,
) -> Option<ColorImage> {
    if text.len() > 4096 || text.contains('\0') {
        return None;
    }
    let face = if style.indic {
        windows_sys::w!("Nirmala UI")
    } else {
        windows_sys::w!("Segoe UI")
    };
    let text: Vec<_> = text.encode_utf16().collect();
    // SAFETY: all handles are owned by this scope. The 32-bit DIB uses four
    // bytes per pixel and its pointer remains valid until Drawing is dropped.
    unsafe {
        let dc = CreateCompatibleDC(null_mut());
        if dc.is_null() {
            return None;
        }
        let mut drawing = Drawing {
            dc,
            font: null_mut(),
            bitmap: null_mut(),
        };
        drawing.font = CreateFontW(
            -style.font_pixels,
            0,
            0,
            0,
            if style.semibold {
                FW_SEMIBOLD
            } else {
                FW_NORMAL
            } as i32,
            0,
            0,
            0,
            u32::from(DEFAULT_CHARSET),
            u32::from(OUT_DEFAULT_PRECIS),
            u32::from(CLIP_DEFAULT_PRECIS),
            u32::from(ANTIALIASED_QUALITY),
            u32::from(DEFAULT_PITCH),
            face,
        );
        if drawing.font.is_null() || SelectObject(dc, drawing.font).is_null() {
            return None;
        }
        let mut flags = DT_NOPREFIX | DT_SINGLELINE;
        if style.rtl {
            flags |= DT_RTLREADING;
        }
        let len = text.len() as i32;
        let mut measured = RECT::default();
        if DrawTextW(dc, text.as_ptr(), len, &mut measured, flags | DT_CALCRECT) <= 0
            || measured.right <= 0
            || measured.bottom <= 0
        {
            return None;
        }
        let width = measured.right + BITMAP_PADDING * 2;
        let height = measured.bottom + BITMAP_PADDING * 2;
        let size = [width as usize, height as usize];
        let pixels = size[0].checked_mul(size[1])?;
        if size.into_iter().any(|side| side > max_side) || pixels > max_pixels {
            return None;
        }
        let mut info = BITMAPINFO::default();
        info.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        };
        let mut bits = null_mut();
        drawing.bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if drawing.bitmap.is_null() || bits.is_null() || SelectObject(dc, drawing.bitmap).is_null()
        {
            return None;
        }
        let bytes = bits.cast::<u8>();
        bytes.write_bytes(0, pixels * 4);
        SetBkMode(dc, TRANSPARENT as i32);
        SetTextColor(dc, 0x00ff_ffff);
        let mut target = RECT {
            left: BITMAP_PADDING,
            top: BITMAP_PADDING,
            right: width - BITMAP_PADDING,
            bottom: height - BITMAP_PADDING,
        };
        if DrawTextW(dc, text.as_ptr(), len, &mut target, flags | DT_NOCLIP) <= 0 || GdiFlush() == 0
        {
            return None;
        }
        let pixels: Vec<_> = std::slice::from_raw_parts(bytes, pixels * 4)
            .chunks_exact(4)
            .map(|pixel| Color32::from_white_alpha(pixel[1]))
            .collect();
        pixels
            .iter()
            .any(|&color| color != Color32::TRANSPARENT)
            .then_some(ColorImage { size, pixels })
    }
}

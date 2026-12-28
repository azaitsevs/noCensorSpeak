use eframe::egui::{self, Color32, FontFamily, FontId, Response, RichText, Stroke, StrokeKind, Ui};

pub(super) const CANVAS: Color32 = Color32::from_rgb(19, 23, 30);
pub(super) const SURFACE: Color32 = Color32::from_rgb(29, 35, 44);
pub(super) const INSET: Color32 = Color32::from_rgb(15, 19, 25);
pub(super) const EDGE: Color32 = Color32::from_rgb(54, 63, 76);
// Editable fields need a distinguishable boundary on the dark surface.
const EDIT_EDGE: Color32 = Color32::from_rgb(100, 116, 138);
const EDIT_HOVER_EDGE: Color32 = Color32::from_rgb(139, 154, 175);
pub(super) const TEXT: Color32 = Color32::from_rgb(239, 243, 249);
pub(super) const SECONDARY: Color32 = Color32::from_rgb(172, 184, 202);
pub(super) const ACCENT: Color32 = Color32::from_rgb(48, 99, 217);
const FOCUS: Color32 = Color32::from_rgb(130, 176, 255);
pub(super) const WARNING: Color32 = Color32::from_rgb(255, 202, 145);
pub(super) const RADIUS: u8 = 8;
pub(super) const CONTROL: f32 = 38.0;
pub(super) const GUTTER: i8 = 20;
pub(super) const MAX_WIDTH: f32 = 540.0;
const REGULAR: &str = "noCensorSpeak UI";
const SEMIBOLD: &str = "noCensorSpeak UI Semibold";

pub(in crate::ui) fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    #[cfg(windows)]
    {
        use std::sync::{Arc, LazyLock};

        static SYSTEM_FONTS: LazyLock<Vec<(&'static str, Arc<egui::FontData>)>> =
            LazyLock::new(|| {
                let Some(root) = std::env::var_os("SystemRoot") else {
                    return Vec::new();
                };
                let directory = std::path::Path::new(&root).join("Fonts");
                [
                    (REGULAR, &["segoeui.ttf"][..]),
                    (SEMIBOLD, &["seguisb.ttf"][..]),
                    ("Nirmala UI", &["Nirmala.ttc"][..]),
                    ("Simplified Chinese", &["msyh.ttc", "simsun.ttc"][..]),
                    ("Tahoma", &["tahoma.ttf"][..]),
                ]
                .into_iter()
                .filter_map(|(name, filenames)| {
                    let bytes = filenames
                        .iter()
                        .find_map(|filename| std::fs::read(directory.join(filename)).ok())?;
                    Some((name, Arc::new(egui::FontData::from_owned(bytes))))
                })
                .collect()
            });
        for (name, data) in SYSTEM_FONTS.iter() {
            fonts.font_data.insert((*name).into(), data.clone());
            if *name != REGULAR && *name != SEMIBOLD {
                for family in fonts.families.values_mut() {
                    family.push((*name).into());
                }
            }
        }
    }

    const HAN_UI: &str = "noCensorSpeak Han UI";
    fonts.font_data.insert(
        HAN_UI.into(),
        egui::FontData::from_static(include_bytes!(
            "../../assets/fonts/noCensorSpeakHanUI-Regular.ttf"
        ))
        .into(),
    );
    for family in fonts.families.values_mut() {
        family.push(HAN_UI.into());
    }

    let fallback = fonts.families[&FontFamily::Proportional].clone();
    for name in [REGULAR, SEMIBOLD] {
        let mut family = fallback.clone();
        if fonts.font_data.contains_key(name) {
            family.insert(0, name.into());
        }
        fonts.families.insert(FontFamily::Name(name.into()), family);
    }
    ctx.set_fonts(fonts);
}

pub(super) fn font(size: f32, bold: bool) -> FontId {
    FontId::new(
        size,
        FontFamily::Name(if bold { SEMIBOLD } else { REGULAR }.into()),
    )
}

pub(super) fn text(s: &str, size: f32, bold: bool, color: Color32) -> RichText {
    RichText::new(crate::edition::label(crate::i18n::tr(s))).font(font(size, bold)).color(color)
}

pub(super) fn note(ui: &mut Ui, s: &str) -> Response {
    ui.add(egui::Label::new(text(s, 13.0, false, SECONDARY)).wrap())
}

pub(super) fn configure_style(ctx: &egui::Context) {
    install_fonts(ctx);
    #[cfg(windows)]
    super::native_text::install(ctx, SEMIBOLD);
    ctx.set_theme(egui::Theme::Dark);
    let mut style = (*ctx.style_of(egui::Theme::Dark)).clone();
    for (role, size, bold) in [
        (egui::TextStyle::Body, 14., false),
        (egui::TextStyle::Button, 14., true),
        (egui::TextStyle::Small, 13., false),
        (egui::TextStyle::Heading, 26., true),
    ] {
        style.text_styles.insert(role, font(size, bold));
    }
    style.spacing.item_spacing = egui::vec2(8., 6.);
    style.spacing.button_padding = egui::vec2(10., 6.);
    style.spacing.interact_size.y = 31.;
    let v = &mut style.visuals;
    v.panel_fill = CANVAS;
    v.window_fill = SURFACE;
    v.extreme_bg_color = INSET;
    v.faint_bg_color = SURFACE;
    v.hyperlink_color = FOCUS;
    v.warn_fg_color = WARNING;
    v.window_stroke = Stroke::new(1., EDGE);
    v.widgets.noninteractive.fg_stroke.color = TEXT;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1., EDGE);
    for (w, fill, edge) in [
        (&mut v.widgets.inactive, SURFACE, EDGE),
        (
            &mut v.widgets.hovered,
            Color32::from_rgb(40, 48, 60),
            SECONDARY,
        ),
        (&mut v.widgets.active, INSET, FOCUS),
        (&mut v.widgets.open, Color32::from_rgb(40, 48, 60), FOCUS),
    ] {
        w.bg_fill = fill;
        w.weak_bg_fill = fill;
        w.bg_stroke = Stroke::new(1., edge);
        w.fg_stroke.color = TEXT;
        w.corner_radius = RADIUS.into();
        w.expansion = 0.0;
    }
    // egui paints slider rails with bg_fill and buttons with weak_bg_fill.
    v.widgets.inactive.bg_fill = Color32::from_rgb(84, 96, 114);
    v.slider_trailing_fill = true;
    v.selection.bg_fill = ACCENT;
    v.selection.stroke = Stroke::new(2.0, FOCUS);
    ctx.set_style_of(egui::Theme::Dark, style);
}

pub(super) enum ButtonKind {
    Primary,
    Secondary,
    Quiet,
    Selected,
}

pub(super) fn button(
    ui: &mut Ui,
    s: &str,
    size: egui::Vec2,
    kind: ButtonKind,
    enabled: bool,
) -> Response {
    let label_color = if matches!(kind, ButtonKind::Primary) {
        Color32::WHITE
    } else {
        TEXT
    };
    let (idle, hover, pressed, border) = match kind {
        ButtonKind::Primary => (
            ACCENT,
            Color32::from_rgb(57, 110, 231),
            Color32::from_rgb(37, 80, 181),
            Stroke::NONE,
        ),
        ButtonKind::Secondary => (
            Color32::from_rgb(47, 56, 69),
            Color32::from_rgb(59, 70, 85),
            Color32::from_rgb(35, 43, 55),
            Stroke::new(1.0, EDGE),
        ),
        ButtonKind::Quiet => (
            SURFACE,
            Color32::from_rgb(40, 48, 60),
            CANVAS,
            Stroke::new(1.0, EDGE),
        ),
        ButtonKind::Selected => (
            Color32::from_rgb(36, 56, 91),
            Color32::from_rgb(46, 70, 110),
            Color32::from_rgb(30, 46, 76),
            Stroke::new(1., FOCUS),
        ),
    };
    ui.scope(|ui| {
        let v = ui.visuals_mut();
        for (state, fill, line) in [
            (&mut v.widgets.inactive, idle, border),
            (
                &mut v.widgets.hovered,
                hover,
                Stroke::new(
                    1.0,
                    if matches!(kind, ButtonKind::Primary) {
                        FOCUS
                    } else {
                        SECONDARY
                    },
                ),
            ),
            (&mut v.widgets.active, pressed, border),
        ] {
            state.weak_bg_fill = fill;
            state.bg_stroke = line;
        }
        if !enabled {
            ui.disable();
        }
        let response = ui.add_sized(
            size,
            egui::Button::new(text(s, 14.0, true, label_color))
                .min_size(size)
                .corner_radius(RADIUS)
                .wrap(),
        );
        if response.has_focus() && response.enabled() {
            ui.painter().rect_stroke(
                response.rect.expand(1.0),
                RADIUS + 1,
                Stroke::new(2.0, FOCUS),
                StrokeKind::Outside,
            );
        }
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    })
    .inner
}

pub(super) fn label_width(ui: &Ui, label: &str) -> f32 {
    let galley = ui
        .painter()
        .layout_no_wrap(crate::i18n::tr(label).into(), font(14., true), TEXT);
    (galley.size().x.ceil() + 2. * ui.spacing().button_padding.x + 2.).min(ui.max_rect().width())
}

pub(super) fn control(ui: &mut Ui, label: &str, kind: ButtonKind) -> Response {
    button(
        ui,
        label,
        egui::vec2(label_width(ui, label), CONTROL),
        kind,
        true,
    )
}

pub(super) fn toggle(ui: &mut Ui, label: &str, selected: bool) -> Response {
    choice(ui, label, selected, CONTROL)
}

pub(super) fn tab(ui: &mut Ui, label: &str, selected: bool) -> Response {
    choice(ui, label, selected, 32.)
}

fn choice(ui: &mut Ui, label: &str, selected: bool, height: f32) -> Response {
    let kind = if selected {
        ButtonKind::Selected
    } else {
        ButtonKind::Quiet
    };
    let response = button(
        ui,
        label,
        egui::vec2(label_width(ui, label), height),
        kind,
        true,
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            response.enabled(),
            selected,
            crate::i18n::tr(label),
        )
    });
    response
}

pub(super) fn input(
    ui: &mut Ui,
    value: &mut String,
    hint: &str,
    password: bool,
    limit: usize,
    width: f32,
    id: Option<egui::Id>,
) -> Response {
    let mut edit = egui::TextEdit::singleline(value)
        .font(font(15.0, false))
        .text_color(TEXT)
        .background_color(INSET)
        .hint_text(text(hint, 15.0, false, SECONDARY))
        .margin(egui::Margin::symmetric(12, 0))
        .vertical_align(egui::Align::Center)
        .min_size(egui::vec2(0.0, CONTROL))
        .desired_width((width - 24.0).max(16.0))
        .char_limit(limit)
        .password(password);
    if let Some(id) = id {
        edit = edit.id(id);
    }
    if !ui.is_enabled() {
        return ui.add(edit);
    }
    // Apply this only to the actual editor, not cards, controls or sliders.
    // Keep the existing selection stroke (the stronger keyboard focus ring).
    let widgets = &mut ui.visuals_mut().widgets;
    let (idle, hover) = (widgets.inactive.bg_stroke, widgets.hovered.bg_stroke);
    widgets.inactive.bg_stroke.color = EDIT_EDGE;
    widgets.hovered.bg_stroke.color = EDIT_HOVER_EDGE;
    let response = ui.add(edit);
    let widgets = &mut ui.visuals_mut().widgets;
    widgets.inactive.bg_stroke = idle;
    widgets.hovered.bg_stroke = hover;
    response
}

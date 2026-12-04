use super::theme::{self, INSET, SECONDARY, SURFACE, TEXT};
use crate::network::Member;
use eframe::egui::{
    self, epaint::CubicBezierShape, vec2, Color32, Id, Rect, Response, Sense, Stroke, StrokeKind,
    TextStyle, TextWrapMode, Ui, WidgetInfo, WidgetText, WidgetType,
};

const ICON_SIZE: f32 = 18.0;

#[derive(Clone, Copy, Hash)]
pub(super) enum AudioStatus {
    Muted,
    Deaf,
}

impl AudioStatus {
    pub(super) fn id(self, member_id: u64) -> Id {
        Id::new(("room-member-audio", member_id, self))
    }

    fn label(self) -> &'static str {
        match self {
            Self::Muted => "Микрофон выключен",
            Self::Deaf => "Наушники выключены",
        }
    }

    fn show(self, ui: &mut Ui, member_id: u64) {
        let (_, rect) = ui.allocate_space(vec2(ICON_SIZE, ICON_SIZE));
        let response = ui.interact(rect, self.id(member_id), Sense::hover());
        response
            .widget_info(|| WidgetInfo::labeled(WidgetType::Image, ui.is_enabled(), crate::i18n::tr(self.label())));
        if ui.is_rect_visible(rect) {
            self.paint(ui, rect);
        }
        response.on_hover_text(crate::i18n::tr(self.label()));
    }

    fn paint(self, ui: &Ui, rect: Rect) {
        let painter = ui.painter();
        let point = |x, y| rect.min + vec2(x, y);
        let stroke = Stroke::new(1.4, SECONDARY);
        let outline = |bounds, radius| {
            painter.rect_stroke(bounds, radius, stroke, StrokeKind::Inside);
        };
        let curve = |points| {
            painter.add(CubicBezierShape::from_points_stroke(
                points,
                false,
                Color32::TRANSPARENT,
                stroke,
            ));
        };
        match self {
            Self::Muted => {
                outline(Rect::from_min_max(point(6.4, 2.0), point(11.6, 11.0)), 3);
                curve([
                    point(4.2, 8.0),
                    point(4.2, 14.0),
                    point(13.8, 14.0),
                    point(13.8, 8.0),
                ]);
                painter.line_segment([point(9.0, 12.5), point(9.0, 15.2)], stroke);
                painter.line_segment([point(6.7, 15.2), point(11.3, 15.2)], stroke);
            }
            Self::Deaf => {
                curve([
                    point(3.2, 11.3),
                    point(3.2, 0.0),
                    point(14.8, 0.0),
                    point(14.8, 11.3),
                ]);
                outline(Rect::from_min_max(point(2.5, 9.8), point(6.5, 15.0)), 1);
                outline(Rect::from_min_max(point(11.5, 9.8), point(15.5, 15.0)), 1);
            }
        }
        let slash = [point(2.5, 2.5), point(15.5, 15.5)];
        painter.line_segment(slash, Stroke::new(3.6, SURFACE));
        painter.line_segment(slash, stroke);
    }
}

pub(super) fn name_button(
    ui: &mut Ui,
    label: &str,
    member: &Member,
    own: bool,
    selected: bool,
) -> Response {
    let statuses = [
        member.muted.then_some(AudioStatus::Muted),
        member.deaf.then_some(AudioStatus::Deaf),
    ];
    // Leave room for both icons before wrapping a long member name.
    let icon_width =
        (ICON_SIZE + ui.spacing().item_spacing.x) * statuses.iter().flatten().count() as f32;
    let wrap_width =
        (ui.available_width() - icon_width - 2.0 * ui.spacing().button_padding.x).max(0.0);
    let label = WidgetText::from(egui::RichText::new(label).font(theme::font(14., own)).color(TEXT)).into_galley(
        ui,
        Some(TextWrapMode::Wrap),
        wrap_width,
        TextStyle::Button,
    );
    let name = if own {
        ui.add_space(ui.spacing().button_padding.x);
        ui.label(label)
    } else {
        ui.scope(|ui| {
            ui.visuals_mut().selection.bg_fill = INSET;
            ui.selectable_label(selected, label)
                .on_hover_cursor(egui::CursorIcon::PointingHand)
        })
        .inner
    };

    for status in statuses.into_iter().flatten() {
        status.show(ui, member.id);
    }
    if name.has_focus() {
        let description = match statuses {
            [Some(_), Some(_)] => Some("Микрофон и наушники выключены"),
            [Some(status), None] | [None, Some(status)] => Some(status.label()),
            [None, None] => None,
        };
        if let Some(description) = description {
            name.show_tooltip_text(crate::i18n::tr(description));
        }
    }
    name
}

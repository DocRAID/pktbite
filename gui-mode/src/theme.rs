use crate::ui_px;
use gpui::{prelude::*, *};

pub const BG: u32 = 0x0f1011;
pub const PANEL: u32 = 0x151618;
pub const RAIL: u32 = 0x111214;
pub const BORDER: u32 = 0x2d2f31;
pub const TEXT: u32 = 0xf4f3ef;
pub const DIM: u32 = 0xa2a4a8;
pub const ACCENT: u32 = 0xff6434;
pub const SELECTED: u32 = 0x38221b;
pub const HOVER: u32 = 0x28292c;
pub const CONTROL: u32 = 0x222326;
pub const GREEN: u32 = 0x93e2b0;
pub const AMBER: u32 = 0xffb15e;
pub const RED: u32 = 0xff8077;
pub const BLUE: u32 = 0x88bdfa;
pub const PURPLE: u32 = 0xaf9bef;
pub const MONO: &str = "IBM Plex Mono";

pub fn column() -> Div {
    div().flex().flex_col().min_w_0().min_h_0()
}

pub fn row() -> Div {
    div().flex().items_center().min_w_0()
}

pub fn muted(text: impl Into<SharedString>) -> Div {
    div().text_xs().text_color(rgb(DIM)).child(text.into())
}

pub fn heading(text: impl Into<SharedString>) -> Div {
    div()
        .flex_none()
        .font_weight(FontWeight::SEMIBOLD)
        .text_size(ui_px(15.))
        .child(text.into())
}

pub(super) fn button_base(
    id: impl Into<ElementId>,
    name: impl Into<SharedString>,
) -> Stateful<Div> {
    row()
        .id(id)
        .tab_index(0)
        .role(Role::Button)
        .aria_label(name)
        .flex_none()
        .justify_center()
        .border_1()
        .border_color(transparent_black())
        .rounded_md()
        .cursor_pointer()
        .whitespace_nowrap()
}

pub fn primary(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    let label = label.into();
    button_base(id, label.clone())
        .child(label)
        .h(ui_px(36.))
        .px_2()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(BG))
        .bg(rgb(ACCENT))
        .hover(|s| s.bg(rgb(0xff835c)))
        .focus_visible(|s| s.border_color(rgb(TEXT)))
}

use crate::theme::{self, Palette};
use eframe::egui::{self, Color32, Margin, RichText, Rounding, Shadow, Stroke, Vec2};
use pipecraft_core::graph::Link;
use pipecraft_core::project::{component_by_id, ComponentDef, Project, Step, COMPONENTS};

pub struct TransformChoice {
    pub id: &'static str,
    pub hint: &'static str,
    pub sample_values: &'static [&'static str],
}

pub const FLOW_TRANSFORMS: &[TransformChoice] = &[
    TransformChoice {
        id: "map",
        hint: "Uppercase regions and calculate unit prices for 12 orders.",
        sample_values: &["OrderID = [Order]\nRegion = upper([Region])\nItem = [Item]\nUnitPrice = round([Amount] / [Units], 2)"],
    },
    TransformChoice {
        id: "filter",
        hint: "Keep the 9 paid orders and inspect the 3 rejected rows.",
        sample_values: &["Status", "Equals", "Paid"],
    },
    TransformChoice {
        id: "select",
        hint: "Keep just the order number, item and amount.",
        sample_values: &["Order, Item, Amount"],
    },
    TransformChoice {
        id: "clean",
        hint: "Convert item names to uppercase.",
        sample_values: &["Item", "Uppercase"],
    },
    TransformChoice {
        id: "math",
        hint: "Divide each order amount by its units to get the unit price.",
        sample_values: &["Amount", "Divide", "Units", "UnitPrice"],
    },
    TransformChoice {
        id: "group",
        hint: "Sum order amounts by region.",
        sample_values: &["Region", "Sum", "Amount", "Revenue"],
    },
    TransformChoice {
        id: "sort",
        hint: "Sort orders by amount, highest first.",
        sample_values: &["Amount", "Number", "Descending"],
    },
    TransformChoice {
        id: "runningTotal",
        hint: "Track cumulative sales for each region.",
        sample_values: &["Amount", "SalesToDate", "Region"],
    },
];

pub fn flow_sources() -> Vec<&'static ComponentDef> {
    let mut list: Vec<&'static ComponentDef> = COMPONENTS
        .iter()
        .filter(|c| c.is_source() && c.id != "dbConnection")
        .collect();
    list.sort_by_key(|c| if c.id == "sample" { 0 } else { 1 });
    list
}

pub fn flow_targets() -> Vec<&'static ComponentDef> {
    let mut list: Vec<&'static ComponentDef> = COMPONENTS.iter().filter(|c| c.is_output()).collect();
    list.sort_by_key(|c| if c.id == "write" { 0 } else { 1 });
    list
}

pub fn change_caption(def: &ComponentDef) -> &'static str {
    if def.is_source() {
        "Change source"
    } else if def.is_output() {
        "Change target"
    } else {
        "Change transformation"
    }
}

pub fn change_choices(project: &Project, step_idx: usize) -> Vec<&'static ComponentDef> {
    let Some(step) = project.steps.get(step_idx) else {
        return Vec::new();
    };
    let Some(def) = component_by_id(&step.id) else {
        return Vec::new();
    };
    let needs_reject = project
        .links
        .iter()
        .any(|l| l.from == step.key && l.reject);
    let mut choices: Vec<&'static ComponentDef> = COMPONENTS
        .iter()
        .filter(|c| {
            c.id != def.id
                && c.input_count() == def.input_count()
                && c.is_output() == def.is_output()
                && (!needs_reject || c.has_reject())
        })
        .collect();
    choices.sort_by(|a, b| a.name.cmp(b.name));
    choices
}

pub fn insert_choices() -> Vec<&'static ComponentDef> {
    let mut choices: Vec<&'static ComponentDef> = COMPONENTS
        .iter()
        .filter(|c| c.input_count() == 1 && !c.is_output())
        .collect();
    choices.sort_by(|a, b| {
        (a.id != "map")
            .cmp(&(b.id != "map"))
            .then_with(|| a.name.cmp(b.name))
    });
    choices
}

pub struct FlowBuilderState {
    pub source_idx: usize,
    pub transform_idx: usize,
    pub target_idx: usize,
}

impl Default for FlowBuilderState {
    fn default() -> Self {
        Self {
            source_idx: 0,
            transform_idx: 0,
            target_idx: 0,
        }
    }
}

pub enum WelcomeAction {
    CreateFlow {
        steps: Vec<Step>,
        links: Vec<Link>,
        selected: usize,
    },
    StartFile,
    StartPaste,
    SalesExample,
    BranchExample,
}

impl FlowBuilderState {
    pub fn show(&mut self, ui: &mut egui::Ui, pal: &Palette) -> Option<WelcomeAction> {
        let sources = flow_sources();
        let targets = flow_targets();
        if self.source_idx >= sources.len() {
            self.source_idx = 0;
        }
        if self.transform_idx >= FLOW_TRANSFORMS.len() {
            self.transform_idx = 0;
        }
        if self.target_idx >= targets.len() {
            self.target_idx = 0;
        }

        let origin = sources[self.source_idx];
        let xform = &FLOW_TRANSFORMS[self.transform_idx];
        let xform_def = component_by_id(xform.id).unwrap();
        let target = targets[self.target_idx];

        let mut action = None;

        // Paint subtle dot grid behind welcome card
        let bg_rect = ui.max_rect();
        let p = ui.painter();
        let mut gx = bg_rect.left() + 14.0;
        while gx < bg_rect.right() {
            let mut gy = bg_rect.top() + 14.0;
            while gy < bg_rect.bottom() {
                p.circle_filled(egui::Pos2::new(gx, gy), 0.9, pal.canvas_dot);
                gy += 22.0;
            }
            gx += 22.0;
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            let avail_w = ui.available_width();
            let avail_h = ui.available_height();
            let inner_w = 600.0_f32.min((avail_w - 112.0).max(460.0));
            let card_pad_x = 36.0;
            let card_pad_y = 28.0;
            let card_outer_w = inner_w + card_pad_x * 2.0;
            let card_h_est = 468.0;

            if avail_h > card_h_est + 36.0 {
                ui.add_space((avail_h - card_h_est) * 0.42);
            } else {
                ui.add_space(20.0);
            }

            let left_margin = ((avail_w - card_outer_w) * 0.5).max(16.0);
            ui.horizontal(|ui| {
                ui.add_space(left_margin);
                egui::Frame::none()
                    .fill(pal.panel_bg)
                    .stroke(Stroke::new(1.0_f32, pal.line))
                    .rounding(Rounding::same(14.0))
                    .shadow(Shadow {
                        offset: Vec2::new(0.0, 6.0),
                        blur: 24.0,
                        spread: 0.0,
                        color: Color32::from_black_alpha(if pal.dark { 80 } else { 18 }),
                    })
                    .inner_margin(Margin::symmetric(card_pad_x, card_pad_y))
                    .show(ui, |ui| {
                        ui.set_width(inner_w);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;

                            // Helper: center a single-row widget horizontally within `inner_w`.
                            let center_row = |ui: &mut egui::Ui, h: f32, add: &mut dyn FnMut(&mut egui::Ui)| {
                                ui.allocate_ui_with_layout(
                                    Vec2::new(inner_w, h),
                                    egui::Layout::top_down(egui::Align::Center),
                                    |ui| add(ui),
                                );
                            };

                            // Eyebrow badge (tightly hugging text, dead-centered)
                            center_row(ui, 24.0, &mut |ui| {
                                theme::pill_badge(
                                    ui,
                                    "LOCAL VISUAL ETL  ·  44 BUILT-IN TOOLS",
                                    pal.accent_soft,
                                    pal.accent,
                                );
                            });
                            ui.add_space(12.0);

                            // Title & subtitle
                            center_row(ui, 30.0, &mut |ui| {
                                ui.label(
                                    RichText::new("Transformation flow")
                                        .size(24.0)
                                        .strong()
                                        .color(pal.ink),
                                );
                            });
                            ui.add_space(6.0);
                            center_row(ui, 20.0, &mut |ui| {
                                ui.label(
                                    RichText::new(
                                        "Choose three steps to build an editable pipeline on the canvas.",
                                    )
                                    .size(13.5)
                                    .color(pal.muted),
                                );
                            });
                            ui.add_space(24.0);

                            // Mathematically balanced 3-step selector strip (no overlap, exact centered arrows)
                            let arrow_w = 40.0_f32;
                            let col_w = ((inner_w - arrow_w * 2.0) / 3.0).floor().max(120.0);
                            let strip_w = col_w * 3.0 + arrow_w * 2.0;
                            let strip_h = 108.0_f32;
                            let (strip_rect, _) =
                                ui.allocate_exact_size(Vec2::new(inner_w, strip_h), egui::Sense::hover());
                            let strip_left = strip_rect.center().x - strip_w * 0.5;
                            let icon_cy = strip_rect.top() + 24.0;

                            let col_left = |idx: usize| -> f32 {
                                strip_left + (idx as f32) * (col_w + arrow_w)
                            };

                            // Paint centered arrows between step icon tiles
                            for gap_idx in 0..2 {
                                let x0 = col_left(gap_idx) + col_w * 0.5 + 34.0;
                                let x1 = col_left(gap_idx + 1) + col_w * 0.5 - 34.0;
                                let p = ui.painter();
                                let stroke = Stroke::new(1.8_f32, pal.subtle);
                                if x1 > x0 + 8.0 {
                                    p.line_segment(
                                        [egui::Pos2::new(x0, icon_cy), egui::Pos2::new(x1, icon_cy)],
                                        stroke,
                                    );
                                    p.line_segment(
                                        [egui::Pos2::new(x1 - 5.5, icon_cy - 4.5), egui::Pos2::new(x1, icon_cy)],
                                        stroke,
                                    );
                                    p.line_segment(
                                        [egui::Pos2::new(x1 - 5.5, icon_cy + 4.5), egui::Pos2::new(x1, icon_cy)],
                                        stroke,
                                    );
                                }
                            }

                            // Render each of the 3 columns in its own exact rect
                            let col_rects: [egui::Rect; 3] = [
                                egui::Rect::from_min_size(
                                    egui::Pos2::new(col_left(0), strip_rect.top()),
                                    Vec2::new(col_w, strip_h),
                                ),
                                egui::Rect::from_min_size(
                                    egui::Pos2::new(col_left(1), strip_rect.top()),
                                    Vec2::new(col_w, strip_h),
                                ),
                                egui::Rect::from_min_size(
                                    egui::Pos2::new(col_left(2), strip_rect.top()),
                                    Vec2::new(col_w, strip_h),
                                ),
                            ];

                            // 1) Source
                            #[allow(deprecated)]
                            ui.allocate_ui_at_rect(col_rects[0], |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                                    theme::paint_flow_badge(ui, pal, "Source");
                                    ui.add_space(8.0);
                                    ui.label(RichText::new("Source").strong().size(13.0).color(pal.ink));
                                    ui.add_space(8.0);
                                    egui::ComboBox::from_id_salt("welcome_flow_source")
                                        .selected_text(origin.name)
                                        .width(col_w - 6.0)
                                        .show_ui(ui, |ui| {
                                            for (i, c) in sources.iter().enumerate() {
                                                ui.selectable_value(
                                                    &mut self.source_idx,
                                                    i,
                                                    c.name,
                                                )
                                                .on_hover_text(c.help);
                                            }
                                        });
                                });
                            });

                            // 2) Transform
                            #[allow(deprecated)]
                            ui.allocate_ui_at_rect(col_rects[1], |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                                    theme::paint_flow_badge(ui, pal, "Transform");
                                    ui.add_space(8.0);
                                    ui.label(RichText::new("Transform").strong().size(13.0).color(pal.ink));
                                    ui.add_space(8.0);
                                    egui::ComboBox::from_id_salt("welcome_flow_transform")
                                        .selected_text(xform_def.name)
                                        .width(col_w - 6.0)
                                        .show_ui(ui, |ui| {
                                            for (i, t) in FLOW_TRANSFORMS.iter().enumerate() {
                                                if let Some(d) = component_by_id(t.id) {
                                                    ui.selectable_value(
                                                        &mut self.transform_idx,
                                                        i,
                                                        d.name,
                                                    )
                                                    .on_hover_text(d.help);
                                                }
                                            }
                                        });
                                });
                            });

                            // 3) Target
                            #[allow(deprecated)]
                            ui.allocate_ui_at_rect(col_rects[2], |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                                    theme::paint_flow_badge(ui, pal, "Target");
                                    ui.add_space(8.0);
                                    ui.label(RichText::new("Target").strong().size(13.0).color(pal.ink));
                                    ui.add_space(8.0);
                                    egui::ComboBox::from_id_salt("welcome_flow_target")
                                        .selected_text(target.name)
                                        .width(col_w - 6.0)
                                        .show_ui(ui, |ui| {
                                            for (i, c) in targets.iter().enumerate() {
                                                ui.selectable_value(
                                                    &mut self.target_idx,
                                                    i,
                                                    c.name,
                                                )
                                                .on_hover_text(c.help);
                                            }
                                        });
                                });
                            });

                            ui.add_space(16.0);

                            // Live visual pipeline summary + contextual hint banner
                            let mut hint = if origin.id == "sample" {
                                xform.hint.to_string()
                            } else {
                                format!(
                                    "Configure {} and edit {} on the canvas.",
                                    origin.name, xform_def.name
                                )
                            };
                            if target.id == "dbOutput" {
                                hint.push_str(" Choose a database and table before running.");
                            }
                            egui::Frame::none()
                                .fill(pal.surface_alt)
                                .stroke(Stroke::new(1.0_f32, pal.line))
                                .rounding(Rounding::same(10.0))
                                .inner_margin(Margin::symmetric(16.0, 11.0))
                                .show(ui, |ui| {
                                    let box_w = inner_w - 32.0;
                                    ui.set_width(box_w);
                                    let (sbg, sfg) = pal.family_colors("Sources");
                                    let (tbg, tfg) = pal.family_colors(xform_def.family);
                                    let (obg, ofg) = pal.family_colors("Output");

                                    // Compute exact pill row width to dead-center it
                                    let pill_font = egui::FontId::proportional(10.5);
                                    let arrow_font = egui::FontId::proportional(12.0);
                                    let w1 = ui.painter().layout_no_wrap(origin.name.into(), pill_font.clone(), sfg).size().x + 16.0;
                                    let w2 = ui.painter().layout_no_wrap(xform_def.name.into(), pill_font.clone(), tfg).size().x + 16.0;
                                    let w3 = ui.painter().layout_no_wrap(target.name.into(), pill_font, ofg).size().x + 16.0;
                                    let wa = ui.painter().layout_no_wrap("→".into(), arrow_font, pal.subtle).size().x;
                                    let gap = 8.0_f32;
                                    let total_pills_w = w1 + w2 + w3 + wa * 2.0 + gap * 4.0;
                                    let pad_l = ((box_w - total_pills_w) * 0.5).max(0.0);

                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = gap;
                                        if pad_l > 0.0 {
                                            ui.add_space((pad_l - gap).max(0.0));
                                        }
                                        theme::pill_badge(ui, origin.name, sbg, sfg);
                                        ui.label(RichText::new("→").size(12.0).color(pal.subtle));
                                        theme::pill_badge(ui, xform_def.name, tbg, tfg);
                                        ui.label(RichText::new("→").size(12.0).color(pal.subtle));
                                        theme::pill_badge(ui, target.name, obg, ofg);
                                    });
                                    ui.add_space(7.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(box_w, 18.0),
                                        egui::Layout::top_down(egui::Align::Center),
                                        |ui| {
                                            ui.label(RichText::new(hint).size(12.0).color(pal.muted));
                                        },
                                    );
                                });

                            ui.add_space(18.0);
                            center_row(ui, 38.0, &mut |ui| {
                                if ui
                                    .add(
                                        pal.primary_button("Create transformation flow")
                                            .min_size(Vec2::new(238.0, 38.0)),
                                    )
                                    .on_hover_text(
                                        "Connect all three steps and preview the result without writing to the target",
                                    )
                                    .clicked()
                                {
                                    let mut input = Step::new(origin.id, &[]);
                                    let mut middle = if origin.id == "sample" {
                                        Step::new(xform.id, xform.sample_values)
                                    } else {
                                        Step::new(xform.id, &[])
                                    };
                                    let mut output = Step::new(target.id, &[]);
                                    if target.is_writer()
                                        && input.id == "sample"
                                        && !output.values.is_empty()
                                    {
                                        output.values[0] = "transformed-orders".into();
                                    }
                                    input.x = -1.0;
                                    input.y = -1.0;
                                    middle.x = -1.0;
                                    middle.y = -1.0;
                                    output.x = -1.0;
                                    output.y = -1.0;

                                    let mut l1 = Link::new(&input.key, &middle.key, 0, false);
                                    l1.name = Some("Input".into());
                                    let mut l2 = Link::new(&middle.key, &output.key, 0, false);
                                    l2.name = Some("Result".into());

                                    let selected = if input.id != "sample" && input.id != "generate" {
                                        0
                                    } else if output.id == "dbOutput" {
                                        2
                                    } else {
                                        1
                                    };

                                    action = Some(WelcomeAction::CreateFlow {
                                        steps: vec![input, middle, output],
                                        links: vec![l1, l2],
                                        selected,
                                    });
                                }
                            });

                            ui.add_space(20.0);
                            ui.separator();
                            ui.add_space(12.0);

                            center_row(ui, 16.0, &mut |ui| {
                                ui.label(
                                    RichText::new("OR START FROM A SINGLE INPUT OR EXAMPLE")
                                        .size(10.0)
                                        .strong()
                                        .color(pal.subtle),
                                );
                            });
                            ui.add_space(10.0);

                            // Centered button pair
                            let pair_w = 124.0 * 2.0 + 10.0;
                            let pair_pad = ((inner_w - pair_w) * 0.5).max(0.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                if pair_pad > 0.0 {
                                    ui.add_space((pair_pad - 10.0).max(0.0));
                                }
                                if ui
                                    .add(
                                        pal.secondary_button("Read file")
                                            .min_size(Vec2::new(124.0, 32.0)),
                                    )
                                    .on_hover_text("Start with a single file input")
                                    .clicked()
                                {
                                    action = Some(WelcomeAction::StartFile);
                                }
                                if ui
                                    .add(
                                        pal.secondary_button("Paste table")
                                            .min_size(Vec2::new(124.0, 32.0)),
                                    )
                                    .on_hover_text("Start with a single pasted table")
                                    .clicked()
                                {
                                    action = Some(WelcomeAction::StartPaste);
                                }
                            });
                            ui.add_space(8.0);

                            // Centered example link row
                            let link_font = egui::FontId::proportional(13.0);
                            let lw1 = ui.painter().layout_no_wrap("Sales example".into(), link_font.clone(), pal.accent).size().x + 20.0;
                            let lw2 = ui.painter().layout_no_wrap("Branching example  →".into(), link_font.clone(), pal.accent).size().x + 20.0;
                            let ldot = ui.painter().layout_no_wrap("·".into(), link_font, pal.subtle).size().x;
                            let links_w = lw1 + lw2 + ldot + 12.0;
                            let links_pad = ((inner_w - links_w) * 0.5).max(0.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                if links_pad > 0.0 {
                                    ui.add_space((links_pad - 6.0).max(0.0));
                                }
                                if ui
                                    .add(pal.ghost_button("Sales example", pal.accent))
                                    .on_hover_text("Preview the five-step sales aggregation job")
                                    .clicked()
                                {
                                    action = Some(WelcomeAction::SalesExample);
                                }
                                ui.label(RichText::new("·").color(pal.subtle));
                                if ui
                                    .add(pal.ghost_button("Branching example  →", pal.accent))
                                    .on_hover_text(
                                        "Route paid and pending orders to different destinations",
                                    )
                                    .clicked()
                                {
                                    action = Some(WelcomeAction::BranchExample);
                                }
                            });
                        });
                    });
            });
            ui.add_space(20.0);
        });

        action
    }
}

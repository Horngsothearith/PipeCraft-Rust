use crate::theme::Palette;
use eframe::egui::{self, RichText, Rounding, Stroke, Vec2};
use pipecraft_core::database::{
    self, default_port, safe_summary, DbProfile, COMMON_DRIVERS, PROVIDERS,
};
use pipecraft_core::error::CancelFlag;
use pipecraft_core::workspace::Workspace;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

struct PendingTest {
    cancel: CancelFlag,
    rx: Receiver<Result<String, String>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FeedbackKind {
    Neutral,
    Success,
    Error,
}

pub struct DbDialogState {
    pub open: bool,
    pub target_step_field: Option<(usize, usize)>,
    pub saved_names: Vec<String>,
    pub active_saved: Option<String>,
    pub last_saved: Option<String>,
    pub form: DbProfile,
    pub show_password: bool,
    pub feedback: String,
    feedback_kind: FeedbackKind,
    pending_test: Option<PendingTest>,
}

impl Default for DbDialogState {
    fn default() -> Self {
        Self {
            open: false,
            target_step_field: None,
            saved_names: Vec::new(),
            active_saved: None,
            last_saved: None,
            form: DbProfile::default(),
            show_password: false,
            feedback: String::new(),
            feedback_kind: FeedbackKind::Neutral,
            pending_test: None,
        }
    }
}

impl DbDialogState {
    pub fn open_dialog(
        &mut self,
        workspace: &Workspace,
        initial_name: Option<&str>,
        target_step_field: Option<(usize, usize)>,
    ) {
        self.open = true;
        self.target_step_field = target_step_field;
        self.last_saved = None;
        self.show_password = false;
        self.cancel_test();
        self.reload_list(workspace);

        let select_name = initial_name
            .filter(|n| !n.trim().is_empty())
            .map(String::from)
            .or_else(|| self.saved_names.first().cloned());

        if let Some(name) = select_name {
            match workspace.open_connection(&name) {
                Ok(loaded) => {
                    self.active_saved = Some(loaded.name.clone());
                    self.feedback = safe_summary(&loaded);
                    self.feedback_kind = FeedbackKind::Neutral;
                    self.form = loaded;
                }
                Err(e) => {
                    self.start_blank();
                    self.feedback = e.to_string();
                    self.feedback_kind = FeedbackKind::Error;
                }
            }
        } else {
            self.start_blank();
        }
    }

    fn reload_list(&mut self, workspace: &Workspace) {
        match workspace.list_connections() {
            Ok(names) => self.saved_names = names,
            Err(e) => {
                self.feedback = e.to_string();
                self.feedback_kind = FeedbackKind::Error;
            }
        }
    }

    fn start_blank(&mut self) {
        self.active_saved = None;
        self.form = DbProfile {
            provider: "PostgreSQL".into(),
            host: "localhost".into(),
            port: "5432".into(),
            use_tls: true,
            ..Default::default()
        };
        self.feedback = "Enter connection details and click Save connection.".into();
        self.feedback_kind = FeedbackKind::Neutral;
    }

    pub fn cancel_test(&mut self) {
        if let Some(ref t) = self.pending_test {
            t.cancel.cancel();
        }
        self.pending_test = None;
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        pal: &Palette,
    ) -> Option<(Option<(usize, usize)>, String)> {
        if !self.open {
            return None;
        }

        if let Some(ref test) = self.pending_test {
            if let Ok(res) = test.rx.try_recv() {
                self.pending_test = None;
                match res {
                    Ok(msg) => {
                        self.feedback = msg;
                        self.feedback_kind = FeedbackKind::Success;
                    }
                    Err(msg) => {
                        self.feedback = msg;
                        self.feedback_kind = FeedbackKind::Error;
                    }
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
        }

        let mut open = self.open;
        let mut close_clicked = false;
        let testing = self.pending_test.is_some();

        let screen = ctx.screen_rect();
        let max_w = (screen.width() - 48.0).max(520.0);
        let max_h = (screen.height() - 48.0).max(400.0);
        let def_w = 820.0_f32.min(max_w);
        let def_h = 560.0_f32.min(max_h);
        let def_pos = egui::Pos2::new(
            screen.center().x - def_w * 0.5,
            screen.center().y - def_h * 0.5,
        );

        egui::Window::new("Database connections  ·  PipeCraft Studio")
            .id(egui::Id::new("pipecraft_db_connections_window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .constrain(true)
            .default_pos(def_pos)
            .default_size(Vec2::new(def_w, def_h))
            .min_size(Vec2::new(620.0_f32.min(max_w), 420.0_f32.min(max_h)))
            .max_size(Vec2::new(max_w, max_h))
            .show(ctx, |ui| {
                egui::TopBottomPanel::top("db_dialog_header")
                    .frame(egui::Frame::none().inner_margin(egui::Margin {
                        left: 0.0,
                        right: 0.0,
                        top: 0.0,
                        bottom: 8.0,
                    }))
                    .show_separator_line(true)
                    .show_inside(ui, |ui| {
                        ui.label(
                            RichText::new("Database connections")
                                .size(17.0)
                                .strong()
                                .color(pal.ink),
                        );
                        ui.label(
                            RichText::new("Save reusable SQL Server, PostgreSQL, MySQL, and ODBC profiles. Passwords are encrypted for your Windows account.")
                                .size(12.0)
                                .color(pal.muted),
                        );
                    });

                egui::TopBottomPanel::bottom("db_dialog_footer")
                    .frame(egui::Frame::none().inner_margin(egui::Margin {
                        left: 0.0,
                        right: 0.0,
                        top: 8.0,
                        bottom: 0.0,
                    }))
                    .show_separator_line(true)
                    .show_inside(ui, |ui| {
                        ui.horizontal(|ui| {
                            if testing {
                                if ui.add(pal.danger_button("Cancel test")).clicked() {
                                    self.cancel_test();
                                    self.feedback = "Connection test cancelled.".into();
                                    self.feedback_kind = FeedbackKind::Neutral;
                                }
                                ui.spinner();
                            } else if ui.add(pal.secondary_button("Test connection")).clicked() {
                                let mut profile = self.form.clone();
                                profile.name = if profile.name.trim().is_empty() {
                                    "Test".into()
                                } else {
                                    profile.name.trim().to_string()
                                };
                                match profile.validate() {
                                    Ok(()) => {
                                        let cancel = CancelFlag::new();
                                        let cancel_bg = cancel.clone();
                                        let egui_ctx = ctx.clone();
                                        let (tx, rx) = mpsc::channel();
                                        self.feedback =
                                            format!("Connecting to {}…", safe_summary(&profile));
                                        self.feedback_kind = FeedbackKind::Neutral;
                                        std::thread::spawn(move || {
                                            let res = database::test_connection(&profile, &cancel_bg)
                                                .map_err(|e| e.to_string());
                                            let _ = tx.send(res);
                                            egui_ctx.request_repaint();
                                        });
                                        self.pending_test = Some(PendingTest { cancel, rx });
                                    }
                                    Err(e) => {
                                        self.feedback = e.to_string();
                                        self.feedback_kind = FeedbackKind::Error;
                                    }
                                }
                            }

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .add_enabled(
                                        !testing,
                                        pal.primary_button("Save connection")
                                            .min_size(Vec2::new(128.0, 28.0)),
                                    )
                                    .clicked()
                                {
                                    let mut profile = self.form.clone();
                                    profile.name = profile.name.trim().to_string();
                                    profile.host = profile.host.trim().to_string();
                                    profile.port = profile.port.trim().to_string();
                                    profile.database = profile.database.trim().to_string();
                                    profile.driver = profile.driver.trim().to_string();
                                    profile.username = profile.username.trim().to_string();
                                    profile.extra = profile.extra.trim().to_string();
                                    let same = self
                                        .active_saved
                                        .as_deref()
                                        .map(|s| s.to_lowercase() == profile.name.to_lowercase())
                                        .unwrap_or(false);
                                    match workspace.save_connection(&profile, same) {
                                        Ok(()) => {
                                            if let Some(ref prev) = self.active_saved {
                                                if !same {
                                                    let _ = workspace.delete_connection(prev);
                                                }
                                            }
                                            self.active_saved = Some(profile.name.clone());
                                            self.last_saved = Some(profile.name.clone());
                                            self.form.name = profile.name.clone();
                                            self.reload_list(workspace);
                                            self.feedback = format!(
                                                "Saved “{}” in Workspace\\Connections.",
                                                profile.name
                                            );
                                            self.feedback_kind = FeedbackKind::Success;
                                        }
                                        Err(e) => {
                                            self.feedback = e.to_string();
                                            self.feedback_kind = FeedbackKind::Error;
                                        }
                                    }
                                }
                                if ui.add(pal.secondary_button("Close")).clicked() {
                                    close_clicked = true;
                                }
                            });
                        });
                    });

                egui::SidePanel::left("db_dialog_saved_list")
                    .resizable(false)
                    .exact_width(226.0)
                    .frame(egui::Frame::none().inner_margin(egui::Margin {
                        left: 0.0,
                        right: 12.0,
                        top: 8.0,
                        bottom: 8.0,
                    }))
                    .show_separator_line(false)
                    .show_inside(ui, |ui| {
                        egui::TopBottomPanel::top("db_saved_hdr")
                            .frame(egui::Frame::none().inner_margin(egui::Margin {
                                left: 0.0,
                                right: 0.0,
                                top: 0.0,
                                bottom: 6.0,
                            }))
                            .show_separator_line(false)
                            .show_inside(ui, |ui| {
                                ui.horizontal(|ui| {
                                    pal.section_heading(
                                        ui,
                                        "SAVED CONNECTIONS",
                                        Some(self.saved_names.len()),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add_enabled(!testing, pal.secondary_button("+ New"))
                                                .clicked()
                                            {
                                                self.start_blank();
                                            }
                                        },
                                    );
                                });
                            });

                        egui::TopBottomPanel::bottom("db_saved_del")
                            .frame(egui::Frame::none().inner_margin(egui::Margin {
                                left: 0.0,
                                right: 0.0,
                                top: 6.0,
                                bottom: 0.0,
                            }))
                            .show_separator_line(false)
                            .show_inside(ui, |ui| {
                                let can_del = self.active_saved.is_some() && !testing;
                                if ui
                                    .add_enabled(
                                        can_del,
                                        pal.danger_button("Delete selected")
                                            .min_size(Vec2::new(ui.available_width(), 28.0)),
                                    )
                                    .clicked()
                                {
                                    if let Some(name) = self.active_saved.clone() {
                                        match workspace.delete_connection(&name) {
                                            Ok(()) => {
                                                self.reload_list(workspace);
                                                self.start_blank();
                                                self.feedback =
                                                    format!("Deleted connection “{}”.", name);
                                                self.feedback_kind = FeedbackKind::Success;
                                            }
                                            Err(e) => {
                                                self.feedback = e.to_string();
                                                self.feedback_kind = FeedbackKind::Error;
                                            }
                                        }
                                    }
                                }
                            });

                        egui::CentralPanel::default()
                            .frame(
                                egui::Frame::none()
                                    .fill(pal.surface_alt)
                                    .stroke(Stroke::new(1.0_f32, pal.line))
                                    .rounding(Rounding::same(8.0))
                                    .inner_margin(6.0),
                            )
                            .show_inside(ui, |ui| {
                                egui::ScrollArea::vertical()
                                    .id_salt("db_saved_scroll")
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        let names = self.saved_names.clone();
                                        if names.is_empty() {
                                            ui.label(
                                                RichText::new("No saved connections yet.")
                                                    .size(11.5)
                                                    .color(pal.muted),
                                            );
                                        }
                                        for name in names {
                                            let selected = self
                                                .active_saved
                                                .as_deref()
                                                .map(|s| s.to_lowercase() == name.to_lowercase())
                                                .unwrap_or(false);
                                            if ui
                                                .add_enabled(
                                                    !testing,
                                                    egui::SelectableLabel::new(selected, &name),
                                                )
                                                .clicked()
                                            {
                                                match workspace.open_connection(&name) {
                                                    Ok(loaded) => {
                                                        self.active_saved =
                                                            Some(loaded.name.clone());
                                                        self.feedback = safe_summary(&loaded);
                                                        self.feedback_kind = FeedbackKind::Neutral;
                                                        self.form = loaded;
                                                    }
                                                    Err(e) => {
                                                        self.feedback = e.to_string();
                                                        self.feedback_kind = FeedbackKind::Error;
                                                    }
                                                }
                                            }
                                        }
                                    });
                            });
                    });

                egui::CentralPanel::default()
                    .frame(egui::Frame::none().inner_margin(egui::Margin {
                        left: 0.0,
                        right: 0.0,
                        top: 8.0,
                        bottom: 8.0,
                    }))
                    .show_inside(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("db_form_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.columns(2, |cols| {
                                    cols[0].label(
                                        RichText::new("Connection name").size(12.0).strong(),
                                    );
                                    cols[0].add(
                                        egui::TextEdit::singleline(&mut self.form.name)
                                            .desired_width(cols[0].available_width()),
                                    );
                                    cols[1].label(RichText::new("Provider").size(12.0).strong());
                                    let prev_prov = self.form.provider.clone();
                                    egui::ComboBox::from_id_salt("db_provider_combo")
                                        .selected_text(&self.form.provider)
                                        .width(cols[1].available_width())
                                        .show_ui(&mut cols[1], |ui| {
                                            for &p in PROVIDERS {
                                                ui.selectable_value(
                                                    &mut self.form.provider,
                                                    p.to_string(),
                                                    p,
                                                );
                                            }
                                        });
                                    if self.form.provider != prev_prov {
                                        self.form.port =
                                            default_port(&self.form.provider).to_string();
                                    }
                                });
                                ui.add_space(8.0);

                                ui.columns(2, |cols| {
                                    cols[0].label(
                                        RichText::new("Host / Server").size(12.0).strong(),
                                    );
                                    cols[0].add(
                                        egui::TextEdit::singleline(&mut self.form.host)
                                            .desired_width(cols[0].available_width()),
                                    );
                                    cols[1].label(RichText::new("Port").size(12.0).strong());
                                    cols[1].add(
                                        egui::TextEdit::singleline(&mut self.form.port)
                                            .desired_width(cols[1].available_width()),
                                    );
                                });
                                ui.add_space(8.0);

                                ui.columns(2, |cols| {
                                    cols[0].label(RichText::new("Database").size(12.0).strong());
                                    cols[0].add(
                                        egui::TextEdit::singleline(&mut self.form.database)
                                            .desired_width(cols[0].available_width()),
                                    );
                                    let drv_label = if self.form.provider == "ODBC" {
                                        "ODBC Driver or DSN=Name"
                                    } else {
                                        "ODBC Driver (blank = auto-detect)"
                                    };
                                    cols[1].label(RichText::new(drv_label).size(12.0).strong());
                                    cols[1].horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.form.driver)
                                                .desired_width(
                                                    (ui.available_width() - 36.0).max(80.0),
                                                ),
                                        );
                                        ui.menu_button("▾", |ui| {
                                            for &drv in
                                                COMMON_DRIVERS.iter().filter(|d| !d.is_empty())
                                            {
                                                if ui.button(drv).clicked() {
                                                    self.form.driver = drv.to_string();
                                                    ui.close_menu();
                                                }
                                            }
                                        });
                                    });
                                });
                                ui.add_space(10.0);

                                ui.horizontal(|ui| {
                                    ui.checkbox(
                                        &mut self.form.integrated_auth,
                                        "Windows integrated auth",
                                    );
                                    ui.add_space(16.0);
                                    ui.checkbox(&mut self.form.use_tls, "Encrypt / TLS");
                                });
                                ui.add_space(8.0);

                                let cred_enabled = !self.form.integrated_auth;
                                ui.columns(2, |cols| {
                                    cols[0].label(RichText::new("Username").size(12.0).strong());
                                    cols[0].add_enabled(
                                        cred_enabled,
                                        egui::TextEdit::singleline(&mut self.form.username)
                                            .desired_width(cols[0].available_width()),
                                    );
                                    cols[1].label(RichText::new("Password").size(12.0).strong());
                                    cols[1].horizontal(|ui| {
                                        ui.add_enabled(
                                            cred_enabled,
                                            egui::TextEdit::singleline(
                                                &mut self.form.plain_password,
                                            )
                                            .password(!self.show_password)
                                            .desired_width((ui.available_width() - 56.0).max(80.0)),
                                        );
                                        if ui
                                            .add_enabled(
                                                cred_enabled,
                                                pal.secondary_button(if self.show_password {
                                                    "Hide"
                                                } else {
                                                    "Show"
                                                }),
                                            )
                                            .clicked()
                                        {
                                            self.show_password = !self.show_password;
                                        }
                                    });
                                });
                                ui.add_space(8.0);

                                ui.label(
                                    RichText::new(
                                        "Additional parameters (optional, Key=Value;...)",
                                    )
                                    .size(12.0)
                                    .strong(),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.form.extra)
                                        .desired_width(ui.available_width()),
                                );
                                ui.add_space(8.0);
                                ui.label(
                                    RichText::new("SQL Server, PostgreSQL, MySQL and ODBC connect through installed 64-bit Windows ODBC drivers (leave Driver blank to auto-detect).")
                                        .size(11.5)
                                        .color(pal.muted),
                                );
                                ui.add_space(8.0);
                                if !self.feedback.is_empty() {
                                    match self.feedback_kind {
                                        FeedbackKind::Error => {
                                            pal.error_callout(ui, &self.feedback)
                                        }
                                        FeedbackKind::Success => {
                                            egui::Frame::none()
                                                .fill(pal.green_bg)
                                                .rounding(Rounding::same(7.0))
                                                .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new(&self.feedback)
                                                            .size(12.0)
                                                            .strong()
                                                            .color(pal.green_fg),
                                                    );
                                                });
                                        }
                                        FeedbackKind::Neutral => {
                                            ui.label(
                                                RichText::new(&self.feedback)
                                                    .size(12.0)
                                                    .color(pal.muted),
                                            );
                                        }
                                    }
                                }
                            });
                    });
            });

        if !open || close_clicked {
            self.open = false;
            self.cancel_test();
            if let Some(saved) = self.last_saved.take() {
                return Some((self.target_step_field.take(), saved));
            }
            self.target_step_field = None;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Palette;

    #[test]
    fn db_dialog_does_not_auto_grow_to_full_screen() {
        let tmp = std::env::temp_dir().join(format!(
            "pipecraft_db_dialog_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let ws = Arc::new(Workspace::open(&tmp).unwrap());
        let mut dlg = DbDialogState::default();
        dlg.open_dialog(&ws, None, None);

        let ctx = egui::Context::default();
        crate::theme::apply_studio_visuals(&ctx, false);
        let pal = Palette::light();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(1440.0, 900.0));
        let win_id = egui::Id::new("pipecraft_db_connections_window");
        let mut rect_frame5 = None;
        let mut rect_frame25 = None;

        for frame in 0..26 {
            let input = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                let _ = dlg.show(ctx, &ws, &pal);
            });
            let r = ctx.memory(|m| m.area_rect(win_id));
            if frame == 5 {
                rect_frame5 = r;
            }
            if frame == 25 {
                rect_frame25 = r;
            }
        }

        let _ = std::fs::remove_dir_all(&tmp);
        let r5 = rect_frame5.expect("db dialog rect at frame 5");
        let r25 = rect_frame25.expect("db dialog rect at frame 25");
        assert!(
            r25.width() < 920.0 && r25.height() < 680.0,
            "db dialog expanded unexpectedly: {:?} (frame 5: {:?})",
            r25,
            r5
        );
        assert!(
            (r25.width() - r5.width()).abs() < 1.0 && (r25.height() - r5.height()).abs() < 1.0,
            "db dialog kept growing between frame 5 ({:?}) and frame 25 ({:?})",
            r5,
            r25
        );
    }
}

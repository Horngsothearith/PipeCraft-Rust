use crate::cloud_sync::CloudSession;
use crate::publish::{
    dev_console, execute_publish, load_settings, next_version_label, open_url_in_browser, slugify_id,
    suggest_next_version, PublishMode, PublishOutcome, PublishRequest, PublishSettings,
};
use crate::theme::Palette;
use eframe::egui::{self, RichText, Rounding, Stroke, Vec2};
use pipecraft_app::design::{validate_for_agent, validate_for_agent_bundled, Design};
use pipecraft_core::project::Project;
use pipecraft_core::workspace::Workspace;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

enum PubMsg {
    Progress(String),
    Exported(Result<PathBuf, String>),
    Done(Result<PublishOutcome, String>),
}

#[derive(Default)]
pub struct PublishDialogEvent {
    pub toast: Option<String>,
    pub open_account_dialog: bool,
}

pub struct PublishDialogState {
    pub open: bool,
    pub settings: PublishSettings,
    pub settings_loaded: bool,
    pub job_id: String,
    pub display_name: String,
    pub version: String,
    pub description: String,
    pub operator_token: String,
    pub log_lines: Vec<String>,
    pub last_error: Option<String>,
    pub last_outcome: Option<PublishOutcome>,
    pub precheck_error: Option<String>,
    pub detected_runtime: Option<String>,
    pub detected_bindings: Vec<String>,
    local_dev: bool,
    checkout: String,
    replace: bool,
    design: Result<Arc<Design>, String>,
    exported: Option<PathBuf>,
    rx: Option<Receiver<PubMsg>>,
}

impl Default for PublishDialogState {
    fn default() -> Self {
        Self {
            open: false,
            settings: PublishSettings::default(),
            settings_loaded: false,
            job_id: String::new(),
            display_name: String::new(),
            version: "v1".into(),
            description: String::new(),
            operator_token: String::new(),
            log_lines: Vec::new(),
            last_error: None,
            last_outcome: None,
            precheck_error: None,
            detected_runtime: None,
            detected_bindings: Vec::new(),
            local_dev: false,
            checkout: String::new(),
            replace: false,
            design: Err("Open a design first.".into()),
            exported: None,
            rx: None,
        }
    }
}

// Auto-fill only the exact local origin that issued this session. Never send a
// hosted Studio login or its CA settings to a separate development console.
fn matches_session(settings: &PublishSettings, session: &CloudSession) -> bool {
    let Ok(desired) = dev_console(&settings.console_url) else { return false; };
    dev_console(&session.console_url).is_ok_and(|url| url == desired)
        && (settings.ca_cert_path.trim().is_empty()
            || settings.ca_cert_path.trim() == session.ca_cert_path.trim())
}

impl PublishDialogState {
    pub fn open_dialog(
        &mut self,
        workspace: &Workspace,
        project: &Project,
        saved_name: Option<&str>,
    ) {
        self.open = true;
        if self.rx.is_some() {
            return;
        }
        if !self.settings_loaded {
            self.settings = load_settings(workspace);
            self.settings_loaded = true;
        }
        let base_name = saved_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&project.name);
        self.display_name = base_name.trim().to_string();
        self.job_id = slugify_id(base_name);
        self.version = suggest_next_version(workspace, &self.job_id);
        self.local_dev = false;
        self.settings.bundle_db_connections = false;
        self.settings.sync_local_db_bindings = false;
        self.operator_token.clear();
        self.description.clear();
        self.log_lines.clear();
        self.last_outcome = None;
        self.refresh_design(project);
        self.recheck_local_validation(project);
    }

    fn recheck_local_validation(&mut self, project: &Project) {
        let bytes = match project.serialize() {
            Ok(b) => b,
            Err(e) => {
                self.precheck_error = Some(e.to_string());
                self.detected_runtime = None;
                self.detected_bindings.clear();
                return;
            }
        };
        let strict = !self.settings.bundle_db_connections;
        let res = if strict {
            validate_for_agent(&bytes)
        } else {
            validate_for_agent_bundled(&bytes)
        };
        match res {
            Ok(plan) => {
                self.precheck_error = None;
                self.detected_runtime = Some(plan.runtime);
                self.detected_bindings = plan.db_bindings;
            }
            Err(err) => {
                self.precheck_error = Some(err);
                if let Ok(bundled_plan) = validate_for_agent_bundled(&bytes) {
                    if bundled_plan.runtime == "db-v1" {
                        self.detected_runtime = Some(bundled_plan.runtime);
                        self.detected_bindings = bundled_plan.db_bindings;
                        return;
                    }
                }
                self.detected_runtime = None;
                self.detected_bindings.clear();
            }
        }
    }

    fn refresh_design(&mut self, project: &Project) {
        self.reset_export();
        self.design = project
            .serialize()
            .map_err(|e| e.to_string())
            .and_then(|bytes| Design::prepare(&bytes, self.job_id.trim()).map(Arc::new));
    }

    fn reset_export(&mut self) {
        self.replace = false;
        self.exported = None;
        self.last_error = None;
    }

    fn start_export(&mut self, ctx: &egui::Context, workspace: &Workspace, project: &Project) {
        let Ok(design) = self.design.clone() else {
            return;
        };
        // Never write bytes other than the preview the author just reviewed.
        let current = project
            .serialize()
            .ok()
            .and_then(|bytes| Design::prepare(&bytes, self.job_id.trim()).ok());
        if current.as_ref().map(|d| d.digest.as_str()) != Some(&design.digest) {
            self.refresh_design(project);
            self.last_error =
                Some("The flow changed. Check the updated preview and export again.".into());
            return;
        }
        let checkout = PathBuf::from(self.checkout.trim());
        let root = workspace.root.clone();
        let replace = self.replace;
        self.reset_export();
        let ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = design.export(&root, &checkout, replace);
            let _ = tx.send(PubMsg::Exported(result));
            ctx.request_repaint();
        });
        self.rx = Some(rx);
    }

    fn show_design(&mut self, ui: &mut egui::Ui, project: &Project, pal: &Palette) {
        ui.label(
            RichText::new("Export to private Git")
                .strong()
                .size(17.0)
                .color(pal.ink),
        );
        ui.label("Write one design to a separate local checkout. Review and commit it in Git, then let private CI sign the release.");
        ui.add_space(10.0);
        ui.label(
            RichText::new("Private checkout folder")
                .color(pal.muted)
                .size(12.0),
        );
        if ui
            .add(
                egui::TextEdit::singleline(&mut self.checkout)
                    .desired_width(f32::INFINITY)
                    .hint_text(r"C:\Repositories\private-designs"),
            )
            .changed()
        {
            self.reset_export();
        }
        ui.add_space(8.0);
        ui.label(RichText::new("Job ID").color(pal.muted).size(12.0));
        if ui
            .add(
                egui::TextEdit::singleline(&mut self.job_id)
                    .desired_width(f32::INFINITY)
                    .hint_text("orders-pipeline"),
            )
            .changed()
        {
            self.refresh_design(project);
        }
        ui.add_space(8.0);
        if let Some(err) = &self.last_error {
            ui.colored_label(pal.red_fg, err);
        }
        let design = match &self.design {
            Err(err) => {
                ui.colored_label(pal.red_fg, format!("Cannot export this flow. {err}"));
                return;
            }
            Ok(design) => design,
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&design.runtime).strong().color(pal.sky));
            ui.monospace(design.relative_path());
        });
        ui.checkbox(
            &mut self.replace,
            "Replace the existing design if its contents differ",
        );
        if let Some(path) = &self.exported {
            ui.add_space(5.0);
            ui.colored_label(
                pal.green_fg,
                "Exported locally. The file is ready for Git review.",
            );
            ui.label(
                RichText::new(path.display().to_string())
                    .monospace()
                    .size(11.5),
            );
        }
        ui.add_space(10.0);
        ui.separator();
        ui.label(RichText::new("Design preview").strong().color(pal.ink));
        ui.label(RichText::new("Includes step settings and referenced context values. Check these for sensitive literals. Input files, profiles and signing keys stay in the workspace.")
             .color(pal.muted).size(12.0));
        ui.add_space(6.0);
        egui::Frame::none()
            .fill(pal.surface_alt)
            .stroke(Stroke::new(1.0_f32, pal.line))
            .rounding(Rounding::same(6.0))
            .inner_margin(egui::Margin::same(8.0))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::ScrollArea::both()
                    .id_salt("private_design_preview")
                    .max_height(200.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(design.json())
                                    .monospace()
                                    .size(11.5)
                                    .color(pal.ink),
                            )
                            .selectable(true)
                            .extend(),
                        );
                    });
            });
    }

    fn start_publish(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        project: &Project,
        active_session: Option<&CloudSession>,
    ) {
        if self.rx.is_some() {
            return;
        }
        let project_bytes = match project.serialize() {
            Ok(b) => b,
            Err(e) => {
                self.last_error = Some(format!("Cannot serialize current project: {e}"));
                return;
            }
        };
        let mut settings = self.settings.clone();
        let mut operator_token = std::mem::take(&mut self.operator_token);
        if settings.mode == PublishMode::LocalHttps {
            if let Some(sess) = active_session.filter(|s| matches_session(&settings, s)) {
                if operator_token.trim().is_empty() {
                    operator_token = sess.access_token.clone();
                    settings.ca_cert_path = sess.ca_cert_path.clone();
                    settings.compose_file = sess.compose_file.clone();
                }
            }
        }
        let req = PublishRequest {
            settings,
            job_id: self.job_id.trim().to_string(),
            display_name: self.display_name.trim().to_string(),
            version: self.version.trim().to_string(),
            description: self.description.trim().to_string(),
            operator_token,
            project_bytes,
        };
        self.log_lines.clear();
        self.last_error = None;
        self.last_outcome = None;
        self.settings.bundle_db_connections = false;
        self.settings.sync_local_db_bindings = false;
        self.recheck_local_validation(project);

        let ws = workspace.clone();
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = execute_publish(&ws, req, |msg| {
                let _ = tx.send(PubMsg::Progress(msg.to_string()));
                egui_ctx.request_repaint();
            });
            let _ = tx.send(PubMsg::Done(res));
            egui_ctx.request_repaint();
        });
        self.rx = Some(rx);
    }

    /// Returns `PublishDialogEvent` describing any completed toast or navigation request.
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        project: &Project,
        active_session: Option<&CloudSession>,
        guest_mode: bool,
        pal: &Palette,
    ) -> PublishDialogEvent {
        let mut evt = PublishDialogEvent::default();
        if !self.open {
            return evt;
        }

        let mut published_toast = None;
        if let Some(rx) = &self.rx {
            let mut done = None;
            let mut exported = None;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    PubMsg::Progress(line) => self.log_lines.push(line),
                    PubMsg::Done(res) => done = Some(res),
                    PubMsg::Exported(res) => exported = Some(res),
                }
            }
            if let Some(result) = exported {
                self.rx = None;
                match result {
                    Ok(path) => {
                        self.exported = Some(path);
                        published_toast = Some("Design exported locally for Git review.".into());
                    }
                    Err(err) => self.last_error = Some(err),
                }
            } else if let Some(res) = done {
                self.rx = None;
                match res {
                    Ok(outcome) => {
                        let ver_tag = if outcome.version.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", outcome.version)
                        };
                        let msg = if let Some(ref rid) = outcome.run_id {
                            format!("Published '{}{ver_tag}' and queued run {rid}.", outcome.job_id)
                        } else {
                            format!("Published '{}{ver_tag}' to Control Center.", outcome.job_id)
                        };
                        self.version = next_version_label(&outcome.version);
                        self.last_outcome = Some(outcome);
                        published_toast = Some(msg);
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
        }

        let working = self.rx.is_some();
        let guest_blocked = guest_mode && active_session.is_none();
        let mut open = self.open;
        let mut do_publish = false;
        let mut do_close = false;
        let mut do_open_account = false;

        let screen = ctx.screen_rect();
        let max_w = (screen.width() - 48.0).max(520.0);
        let max_h = (screen.height() - 48.0).max(420.0);
        let def_w = 640.0_f32.min(max_w);
        let def_h = 560.0_f32.min(max_h);
        let def_pos = egui::Pos2::new(
            screen.center().x - def_w * 0.5,
            screen.center().y - def_h * 0.5,
        );

        egui::Window::new("Publish  ·  PipeCraft Studio")
            .id(egui::Id::new("pipecraft_publish_dialog_window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .constrain(true)
            .default_pos(def_pos)
            .default_size(Vec2::new(def_w, def_h))
            .min_size(Vec2::new(540.0_f32.min(max_w), 420.0_f32.min(max_h)))
            .max_size(Vec2::new(max_w, max_h))
            .show(ctx, |ui| {
                egui::TopBottomPanel::top("publish_dialog_target")
                    .show_inside(ui, |ui| {
                        ui.add_enabled_ui(!working, |ui| {
                            ui.horizontal(|ui| {
                                let previous = self.local_dev;
                                ui.selectable_value(&mut self.local_dev, false, "Private Git");
                                ui.selectable_value(&mut self.local_dev, true, "Local development");
                                if previous != self.local_dev {
                                    self.operator_token.clear();
                                    self.settings.bundle_db_connections = false;
                                    self.settings.sync_local_db_bindings = false;
                                    self.recheck_local_validation(project);
                                    self.refresh_design(project);
                                }
                            });
                        });
                        ui.add_space(6.0);
                    });
                egui::TopBottomPanel::bottom("publish_dialog_footer")
                    .frame(egui::Frame::none().inner_margin(egui::Margin {
                        left: 0.0,
                        right: 0.0,
                        top: 8.0,
                        bottom: 0.0,
                    }))
                    .show_separator_line(true)
                    .show_inside(ui, |ui| {
                        ui.horizontal(|ui| {
                            if !self.local_dev {
                                if let Some(path) = &self.exported {
                                    if ui.add(pal.secondary_button("Copy path")).clicked() {
                                        ctx.copy_text(path.display().to_string());
                                    }
                                }
                            } else if let Some(ref outcome) = self.last_outcome {
                                if ui
                                    .add(pal.secondary_button("Open Control Center"))
                                    .clicked()
                                {
                                    open_url_in_browser(&outcome.console_url);
                                }
                                if ui.add(pal.secondary_button("Copy digest")).clicked() {
                                    ctx.copy_text(outcome.digest.clone());
                                }
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let btn_label = if !self.local_dev {
                                        if working { "Exporting…" } else { "Export design" }
                                    } else if working {
                                        "Publishing…"
                                    } else if self.settings.enqueue_now {
                                        "Publish & run job"
                                    } else if self.detected_runtime.as_deref() == Some("db-v1") {
                                        "Push artifact & register"
                                    } else {
                                        "Publish job"
                                    };
                                    if ui
                                        .add_enabled(
                                            !working && if self.local_dev {
                                                !guest_blocked && self.precheck_error.is_none()
                                            } else {
                                                self.design.is_ok() && !self.checkout.trim().is_empty()
                                            },
                                            pal.primary_button(btn_label),
                                        )
                                        .clicked()
                                    {
                                        do_publish = true;
                                    }
                                    if ui
                                        .add_enabled(!working, pal.secondary_button("Close"))
                                        .clicked()
                                    {
                                        do_close = true;
                                    }
                                    if working {
                                        ui.spinner();
                                    }
                                },
                            );
                        });
                    });

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if !self.local_dev {
                            ui.add_enabled_ui(!working, |ui| self.show_design(ui, project, pal));
                            return;
                        }
                        if guest_blocked {
                            egui::Frame::none()
                                .fill(pal.amber_bg)
                                .stroke(Stroke::new(1.0_f32, pal.amber_fg))
                                .rounding(Rounding::same(6.0))
                                .inner_margin(egui::Margin::same(10.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(
                                            "Guest mode is local only (no server required). Sign in to Control Center to publish artifacts to a Control Center server, or use the Private Git tab for offline export.",
                                        )
                                        .size(12.0)
                                        .color(pal.amber_fg),
                                    );
                                    ui.add_space(6.0);
                                    if ui
                                        .add(pal.primary_button("Sign in to Control Center"))
                                        .clicked()
                                    {
                                        do_open_account = true;
                                        do_close = true;
                                    }
                                });
                            ui.add_space(8.0);
                        }
                        ui.add_enabled_ui(!guest_blocked, |ui| {
                        ui.label(
                            RichText::new(
                                "Development only. Studio signs and approves this job locally and sends the full bundle to your local SQLite console. Use Private Git for enterprise deployment.",
                            )
                            .size(12.0)
                            .color(pal.muted),
                        );
                        if self.detected_runtime.as_deref() == Some("db-v1") {
                            ui.add_space(6.0);
                            egui::Frame::none()
                                .fill(pal.amber_bg)
                                .stroke(Stroke::new(1.0_f32, pal.amber_fg))
                                .rounding(Rounding::same(6.0))
                                .inner_margin(egui::Margin::same(8.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Portable db-v1 artifact · logical DB bindings: {} (credentials stay on each Windows/Linux worker).",
                                            self.detected_bindings.join(", ")
                                        ))
                                        .size(11.5)
                                        .color(pal.amber_fg),
                                    );
                                    ui.label(
                                        RichText::new(
                                            "Choose a dedicated database pool and configure each binding on its worker before running.",
                                        )
                                        .size(11.0)
                                        .color(pal.amber_fg),
                                    );
                                });
                        }
                        ui.add_space(10.0);

                        if let Some(ref err) = self.precheck_error {
                            egui::Frame::none()
                                .fill(pal.red_soft_bg)
                                .stroke(Stroke::new(1.0_f32, pal.red_border))
                                .rounding(Rounding::same(6.0))
                                .inner_margin(egui::Margin::same(10.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!("Flow cannot be published yet: {err}"))
                                            .size(12.0)
                                            .color(pal.red_fg),
                                    );
                                });
                            ui.add_space(8.0);
                        }

                        // Target mode selector
                        let previous_mode = self.settings.mode;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Target").size(12.0).strong().color(pal.ink));
                            ui.radio_value(
                                &mut self.settings.mode,
                                PublishMode::LocalDocker,
                                "Local Docker Compose",
                            );
                            ui.radio_value(
                                &mut self.settings.mode,
                                PublishMode::LocalHttps,
                                "Loopback console",
                            );
                        });
                        if previous_mode != self.settings.mode {
                            self.settings.bundle_db_connections = false;
                            self.settings.sync_local_db_bindings = false;
                            self.operator_token.clear();
                            self.recheck_local_validation(project);
                        }
                        let local_session = active_session.filter(|s| matches_session(&self.settings, s));
                        if self.settings.mode == PublishMode::LocalHttps {
                            if let Some(sess) = local_session {
                                ui.add_space(6.0);
                                egui::Frame::none()
                                    .fill(pal.green_bg)
                                    .stroke(Stroke::new(1.0_f32, pal.green_fg))
                                    .rounding(Rounding::same(6.0))
                                    .inner_margin(egui::Margin::same(8.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "Signed in as @{} ({}) — session token will be used automatically.",
                                                sess.user.username, sess.user.role_name
                                            ))
                                            .size(11.5)
                                            .color(pal.green_fg),
                                        );
                                    });
                                if !sess.user.has_perm("artifacts:write") {
                                    ui.add_space(4.0);
                                    egui::Frame::none()
                                        .fill(pal.amber_bg)
                                        .stroke(Stroke::new(1.0_f32, pal.amber_fg))
                                        .rounding(Rounding::same(6.0))
                                        .inner_margin(egui::Margin::same(8.0))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(format!(
                                                    "Note: role '{}' lacks artifacts:write permission. Publishing may be rejected by Control Center.",
                                                    sess.user.role_name
                                                ))
                                                .size(11.5)
                                                .color(pal.amber_fg),
                                            );
                                        });
                                }
                            }
                        }
                        ui.add_space(8.0);

                        // Job identity
                        egui::Grid::new("publish_job_grid")
                            .num_columns(2)
                            .spacing([12.0, 6.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("Job ID").size(12.0).color(pal.muted));
                                ui.add_enabled(
                                    !working,
                                    egui::TextEdit::singleline(&mut self.job_id)
                                        .desired_width(360.0)
                                        .hint_text("orders-pipeline"),
                                );
                                ui.end_row();

                                ui.label(RichText::new("Display name").size(12.0).color(pal.muted));
                                ui.add_enabled(
                                    !working,
                                    egui::TextEdit::singleline(&mut self.display_name)
                                        .desired_width(360.0)
                                        .hint_text("Order routing"),
                                );
                                ui.end_row();

                                ui.label(RichText::new("Version").size(12.0).color(pal.muted));
                                ui.horizontal(|ui| {
                                    ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.version)
                                            .desired_width(120.0)
                                            .hint_text("v1"),
                                    );
                                    if ui
                                        .add_enabled(!working, pal.secondary_button("+1 version"))
                                        .clicked()
                                    {
                                        self.version = next_version_label(&self.version);
                                    }
                                });
                                ui.end_row();

                                ui.label(RichText::new("Description").size(12.0).color(pal.muted));
                                ui.add_enabled(
                                    !working,
                                    egui::TextEdit::singleline(&mut self.description)
                                        .desired_width(360.0)
                                        .hint_text("Optional"),
                                );
                                ui.end_row();

                                if self.settings.mode == PublishMode::LocalDocker {
                                    ui.label(
                                        RichText::new("compose.yaml").size(12.0).color(pal.muted),
                                    );
                                    ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.settings.compose_file)
                                            .desired_width(360.0)
                                            .hint_text("Auto-detected"),
                                    );
                                    ui.end_row();
                                } else {
                                    ui.label(
                                        RichText::new("Console URL").size(12.0).color(pal.muted),
                                    );
                                    if ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.settings.console_url)
                                            .desired_width(360.0)
                                            .hint_text("https://localhost:8443"),
                                    ).changed() {
                                        self.operator_token.clear();
                                        self.settings.bundle_db_connections = false;
                                        self.recheck_local_validation(project);
                                    }
                                    ui.end_row();

                                    ui.label(
                                        RichText::new("Operator token")
                                            .size(12.0)
                                            .color(pal.muted),
                                    );
                                    ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.operator_token)
                                            .password(true)
                                            .desired_width(360.0)
                                            .hint_text(if local_session.is_some() {
                                                "Optional (using signed-in session token)"
                                            } else {
                                                "Paste operator token (not saved to disk)"
                                            }),
                                    );
                                    ui.end_row();

                                    ui.label(
                                        RichText::new("CA cert PEM").size(12.0).color(pal.muted),
                                    );
                                    ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.settings.ca_cert_path)
                                            .desired_width(360.0)
                                            .hint_text("Auto-loads local Docker CA on localhost"),
                                    );
                                    ui.end_row();

                                    ui.label(
                                        RichText::new("Provision dir")
                                            .size(12.0)
                                            .color(pal.muted),
                                    );
                                    ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.settings.provision_dir)
                                            .desired_width(360.0)
                                            .hint_text("Optional worker provision/ folder"),
                                    );
                                    ui.end_row();
                                }
                            });

                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.add_enabled(
                                !working,
                                egui::Checkbox::new(
                                    &mut self.settings.enqueue_now,
                                    "Run immediately after publishing",
                                ),
                            );
                            if self.settings.mode == PublishMode::LocalDocker {
                                ui.add_space(12.0);
                                ui.add_enabled(
                                    !working,
                                    egui::Checkbox::new(
                                        &mut self.settings.pair_local_keys,
                                        "Pair Studio keys with local worker",
                                    ),
                                );
                            }
                        });
                        if self.settings.mode == PublishMode::LocalDocker
                            && self.settings.pair_local_keys
                        {
                            ui.label(
                                RichText::new(
                                    "Note: replaces the bootstrap signing public keys on docker-01 if they differ (previous sample job won't re-verify).",
                                )
                                .size(11.0)
                                .color(pal.subtle),
                            );
                        }
                        if self.detected_runtime.as_deref() == Some("db-v1") {
                            ui.add_space(4.0);
                            if ui
                                .add_enabled(
                                    !working,
                                    egui::Checkbox::new(
                                        &mut self.settings.bundle_db_connections,
                                        "Include DB profile metadata in this local development artifact",
                                    ),
                                )
                                .changed()
                            {
                                self.recheck_local_validation(project);
                            }
                            if self.settings.bundle_db_connections {
                                ui.label(
                                    RichText::new(
                                        "The local SQLite registry will store the connection metadata. Set password_env and provide the matching secret on the worker.",
                                    )
                                    .size(11.0)
                                    .color(pal.amber_fg),
                                );
                            }
                        }
                        if self.settings.mode == PublishMode::LocalDocker
                            && self.detected_runtime.as_deref() == Some("db-v1")
                            && !self.settings.bundle_db_connections
                        {
                            ui.add_space(4.0);
                            ui.add_enabled(
                                !working,
                                egui::Checkbox::new(
                                    &mut self.settings.sync_local_db_bindings,
                                    "Copy DB profile metadata directly to the local Docker worker",
                                ),
                            );
                            if self.settings.sync_local_db_bindings {
                                ui.label(
                                    RichText::new(
                                        "The worker receives profile metadata only. Provision the password on the worker using password_env.",
                                    )
                                    .size(11.0)
                                    .color(pal.amber_fg),
                                );
                            }
                        }

                        ui.add_space(6.0);
                        ui.collapsing("Advanced scope & target", |ui| {
                            egui::Grid::new("publish_scope_grid")
                                .num_columns(4)
                                .spacing([10.0, 6.0])
                                .show(ui, |ui| {
                                    ui.label(RichText::new("Tenant").size(12.0).color(pal.muted));
                                    ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.settings.tenant)
                                            .desired_width(110.0),
                                    );
                                    ui.label(
                                        RichText::new("Environment").size(12.0).color(pal.muted),
                                    );
                                    ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.settings.environment)
                                            .desired_width(110.0),
                                    );
                                    ui.end_row();

                                    ui.label(RichText::new("Pool").size(12.0).color(pal.muted));
                                    ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.settings.pool)
                                            .desired_width(110.0),
                                    );
                                    ui.label(RichText::new("Binding").size(12.0).color(pal.muted));
                                    ui.add_enabled(
                                        !working,
                                        egui::TextEdit::singleline(&mut self.settings.binding)
                                            .desired_width(110.0),
                                    );
                                    ui.end_row();

                                    ui.label(RichText::new("Target OS").size(12.0).color(pal.muted));
                                    egui::ComboBox::from_id_salt("publish_os_combo")
                                        .selected_text(&self.settings.os)
                                        .show_ui(ui, |ui| {
                                            ui.selectable_value(
                                                &mut self.settings.os,
                                                "any".into(),
                                                "any",
                                            );
                                            ui.selectable_value(
                                                &mut self.settings.os,
                                                "linux".into(),
                                                "linux",
                                            );
                                            ui.selectable_value(
                                                &mut self.settings.os,
                                                "windows".into(),
                                                "windows",
                                            );
                                        });
                                    ui.label(
                                        RichText::new("Approval TTL (days)")
                                            .size(12.0)
                                            .color(pal.muted),
                                    );
                                    ui.add_enabled(
                                        !working,
                                        egui::DragValue::new(&mut self.settings.ttl_days)
                                            .range(1..=365),
                                    );
                                    ui.end_row();
                                });
                        });

                        if !self.log_lines.is_empty() {
                            ui.add_space(10.0);
                            egui::Frame::none()
                                .fill(pal.surface_alt)
                                .stroke(Stroke::new(1.0_f32, pal.line))
                                .rounding(Rounding::same(6.0))
                                .inner_margin(egui::Margin::same(8.0))
                                .show(ui, |ui| {
                                    for line in &self.log_lines {
                                        ui.label(
                                            RichText::new(format!("• {line}"))
                                                .size(11.5)
                                                .color(pal.ink),
                                        );
                                    }
                                });
                        }

                        if let Some(ref err) = self.last_error {
                            ui.add_space(8.0);
                            egui::Frame::none()
                                .fill(pal.red_soft_bg)
                                .stroke(Stroke::new(1.0_f32, pal.red_border))
                                .rounding(Rounding::same(6.0))
                                .inner_margin(egui::Margin::same(10.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(err).size(12.0).color(pal.red_fg),
                                    );
                                });
                        }

                        if let Some(ref outcome) = self.last_outcome {
                            ui.add_space(8.0);
                            egui::Frame::none()
                                .fill(pal.green_bg)
                                .stroke(Stroke::new(1.0_f32, pal.green_fg))
                                .rounding(Rounding::same(6.0))
                                .inner_margin(egui::Margin::same(10.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Published '{}' ({}) successfully",
                                            outcome.job_id, outcome.runtime
                                        ))
                                        .size(12.5)
                                        .strong()
                                        .color(pal.green_fg),
                                    );
                                    if outcome.artifact_pushed {
                                        ui.label(
                                            RichText::new("Pushed immutable artifact to Control Center registry.")
                                                .size(11.5)
                                                .color(pal.green_fg),
                                        );
                                    }
                                    if !outcome.db_bindings.is_empty() {
                                        ui.label(
                                            RichText::new(format!(
                                                "Logical DB bindings (no secrets): {}",
                                                outcome.db_bindings.join(", ")
                                            ))
                                            .size(11.5)
                                            .color(pal.green_fg),
                                        );
                                    }
                                    if !outcome.db_bindings_synced.is_empty() {
                                        ui.label(
                                            RichText::new(format!(
                                                "Dev-synced local DB bindings to Docker worker (0600): {}",
                                                outcome.db_bindings_synced.join(", ")
                                            ))
                                            .size(11.5)
                                            .color(pal.green_fg),
                                        );
                                    }
                                    ui.label(
                                        RichText::new(format!("Digest: {}", outcome.digest))
                                            .size(11.0)
                                            .monospace()
                                            .color(pal.green_fg),
                                    );
                                    if let Some(ref rid) = outcome.run_id {
                                        ui.label(
                                            RichText::new(format!("Queued run: {rid}"))
                                                .size(11.5)
                                                .color(pal.green_fg),
                                        );
                                    }
                                    if !outcome.inputs_staged.is_empty() {
                                        ui.label(
                                            RichText::new(format!(
                                                "Staged inputs: {}",
                                                outcome.inputs_staged.join(", ")
                                            ))
                                            .size(11.5)
                                            .color(pal.green_fg),
                                        );
                                    }
                                    if outcome.keys_paired {
                                        ui.label(
                                            RichText::new(
                                                "Paired Studio signing keys with local Docker worker.",
                                            )
                                            .size(11.5)
                                            .color(pal.green_fg),
                                        );
                                    }
                                    if let Some(path) = &outcome.versioned_file {
                                        ui.label(RichText::new(format!("Versioned design  {}", path.display()))
                                            .size(11.0)
                                            .color(pal.green_fg));
                                    }
                                    ui.label(
                                        RichText::new(format!(
                                            "Bundle  {}",
                                            outcome.bundle_dir.display()
                                        ))
                                        .size(11.0)
                                        .color(pal.green_fg),
                                    );
                                });
                        }
                        });
                    });
            });

        if do_publish {
            if self.local_dev {
                if !guest_blocked {
                    self.start_publish(ctx, workspace, project, active_session);
                }
            } else {
                self.start_export(ctx, workspace, project);
            }
        }
        if do_open_account {
            evt.open_account_dialog = true;
        }
        if do_close {
            open = false;
        }
        if !open {
            self.operator_token.clear();
        }
        self.open = open;
        evt.toast = published_toast;
        evt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn local_publish_cannot_reuse_another_consoles_token() {
        let settings = PublishSettings::default();
        let mut session = CloudSession {
            console_url: settings.console_url.clone(),
            ca_cert_path: String::new(), compose_file: String::new(),
            access_token: String::new(), expires_at: None, user: Default::default(),
        };
        assert!(matches_session(&settings, &session));
        for other in ["https://localhost:8999", "http://localhost:8443", "https://example.org"] {
            session.console_url = other.into();
            assert!(!matches_session(&settings, &session));
        }
    }

    #[test]
    fn guest_mode_blocks_local_dev_publish_but_allows_private_git() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("pipecraft-publish-guest-test-{nanos}"));
        let ws = Arc::new(Workspace::open(&dir).unwrap());
        let project = Project::example();
        let mut dlg = PublishDialogState::default();
        dlg.open_dialog(&ws, &project, Some("orders"));
        assert!(!dlg.local_dev, "default publish tab should be offline Private Git");
        let ctx = egui::Context::default();
        let pal = Palette::light();

        for local_dev in [false, true] {
            dlg.local_dev = local_dev;
            for _ in 0..3 {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(1280.0, 720.0),
                    )),
                    ..Default::default()
                };
                let mut evt = PublishDialogEvent::default();
                let _ = ctx.run(input, |ctx| {
                    evt = dlg.show(ctx, &ws, &project, None, true, &pal);
                });
                assert!(evt.toast.is_none());
                assert!(dlg.rx.is_none(), "guest mode must not start a background publish");
            }
        }

        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

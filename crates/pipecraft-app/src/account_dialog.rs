use crate::cloud_sync::{
    apply_remote_config, collect_local_config, fetch_remote_config, load_account_settings,
    load_session_token, login_with_password, login_with_token, logout, open_console_url,
    probe_named_accounts_only, push_remote_config, save_account_settings, save_session_token,
    verify_session_detailed, AccountSettings, ApplyReport, CloudSession, ConfigScope,
    RemoteConfigSnapshot, SessionVerifyError, SyncSelection, NAMED_ACCOUNTS_ONLY_MESSAGE,
};
use crate::theme::Palette;
use eframe::egui::{self, RichText, Rounding, Stroke, Vec2};
use pipecraft_core::workspace::Workspace;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

enum AccountMsg {
    Progress(String),
    AutoRestore(
        Result<
            (
                CloudSession,
                RemoteConfigSnapshot,
                Option<ApplyReport>,
                Option<String>,
                AccountSettings,
            ),
            SessionVerifyError,
        >,
    ),
    LoggedIn {
        session: CloudSession,
        remote: Option<RemoteConfigSnapshot>,
        applied: Option<ApplyReport>,
        auto_pull_err: Option<String>,
        saved_settings: AccountSettings,
    },
    Refreshed(Result<RemoteConfigSnapshot, String>),
    Pulled {
        remote: RemoteConfigSnapshot,
        report: ApplyReport,
    },
    Pushed {
        scope: ConfigScope,
        remote: RemoteConfigSnapshot,
    },
    NamedAccountsRequired(String),
    Error(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StudioAccessMode {
    Locked,
    Connected,
    Guest,
}

#[derive(Default)]
pub struct AccountDialogEvent {
    pub toast: Option<(String, bool)>,
    pub applied_sync: Option<ApplyReport>,
    pub returned_to_login: bool,
    pub toggle_theme: bool,
    pub open_update_dialog: bool,
}

pub struct AccountDialogState {
    pub open: bool,
    pub guest_mode: bool,
    pub restoring_session: bool,
    pub settings: AccountSettings,
    pub settings_loaded: bool,
    pub session: Option<CloudSession>,
    pub remote_snapshot: Option<RemoteConfigSnapshot>,
    pub selection: SyncSelection,
    pub use_token_mode: bool,
    pub username: String,
    pub password: String,
    pub operator_token: String,
    pub show_secret: bool,
    pub auto_pull_on_login: bool,
    pub log_lines: Vec<String>,
    pub last_error: Option<String>,
    pub last_status: Option<String>,
    rx: Option<Receiver<AccountMsg>>,
}

impl Default for AccountDialogState {
    fn default() -> Self {
        Self {
            open: false,
            guest_mode: false,
            restoring_session: false,
            settings: AccountSettings::default(),
            settings_loaded: false,
            session: None,
            remote_snapshot: None,
            selection: SyncSelection::default(),
            use_token_mode: false,
            username: String::new(),
            password: String::new(),
            operator_token: String::new(),
            show_secret: false,
            auto_pull_on_login: true,
            log_lines: Vec::new(),
            last_error: None,
            last_status: None,
            rx: None,
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl AccountDialogState {
    pub fn new(workspace: &Workspace) -> Self {
        let settings = load_account_settings(workspace);
        let username = settings.last_username.clone();
        Self {
            username,
            settings,
            settings_loaded: true,
            ..Default::default()
        }
    }

    pub fn access_mode(&self) -> StudioAccessMode {
        if self.session.is_some() {
            StudioAccessMode::Connected
        } else if self.guest_mode {
            StudioAccessMode::Guest
        } else {
            StudioAccessMode::Locked
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.access_mode() != StudioAccessMode::Locked
    }

    pub fn is_guest(&self) -> bool {
        self.access_mode() == StudioAccessMode::Guest
    }

    pub fn is_working(&self) -> bool {
        self.rx.is_some()
    }

    pub fn enter_guest_mode(&mut self) {
        self.rx = None;
        self.restoring_session = false;
        self.session = None;
        self.remote_snapshot = None;
        self.selection = SyncSelection::default();
        self.guest_mode = true;
        self.open = false;
        self.password.clear();
        self.operator_token.clear();
        self.log_lines.clear();
        self.last_error = None;
        self.last_status = Some("Using Guest mode (local only — no server required).".into());
    }

    pub fn leave_guest_mode(&mut self) {
        self.rx = None;
        self.restoring_session = false;
        self.guest_mode = false;
        self.open = false;
        self.last_error = None;
        self.last_status = None;
        self.log_lines.clear();
    }

    pub fn cancel_pending(&mut self) {
        self.rx = None;
        self.restoring_session = false;
        self.log_lines.clear();
    }

    pub fn poll_events(&mut self, workspace: &Workspace) -> AccountDialogEvent {
        self.drain_messages(workspace)
    }

    pub fn try_auto_restore(&mut self, ctx: &egui::Context, workspace: &Arc<Workspace>) {
        if self.session.is_some() || self.guest_mode || self.rx.is_some() {
            return;
        }
        if !self.settings_loaded {
            self.settings = load_account_settings(workspace);
            self.username = self.settings.last_username.clone();
            self.settings_loaded = true;
        }
        let Some(token) = load_session_token(&self.settings) else {
            return;
        };
        let ws = workspace.clone();
        let url = self.settings.console_url.clone();
        let ca = self.settings.ca_cert_path.clone();
        let compose = self.settings.compose_file.clone();
        let mut settings_copy = self.settings.clone();
        let auto_pull = self.auto_pull_on_login;
        let selection = self.selection;
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        self.restoring_session = true;
        std::thread::spawn(move || {
            let res = match verify_session_detailed(&ws, &url, &ca, &compose, &token) {
                Ok(sess) => {
                    let mut remote = RemoteConfigSnapshot::default();
                    let mut applied = None;
                    let mut auto_pull_err = None;
                    if sess.user.has_perm("studio:sync_read") {
                        match fetch_remote_config(&ws, &sess) {
                            Ok(snap) => {
                                let has_newer = snap.shared.version
                                    > settings_copy.last_shared_version
                                    || snap.personal.version > settings_copy.last_personal_version;
                                if auto_pull && has_newer {
                                    match apply_remote_config(&ws, &snap, selection) {
                                        Ok(rep) => {
                                            settings_copy.last_shared_version = snap.shared.version;
                                            settings_copy.last_personal_version =
                                                snap.personal.version;
                                            settings_copy.last_sync_at = Some(now_secs());
                                            let _ = save_account_settings(&ws, &settings_copy);
                                            applied = Some(rep);
                                        }
                                        Err(err) => auto_pull_err = Some(err),
                                    }
                                }
                                remote = snap;
                            }
                            Err(err) => auto_pull_err = Some(err),
                        }
                    }
                    settings_copy.last_username = sess.user.username.clone();
                    Ok((sess, remote, applied, auto_pull_err, settings_copy))
                }
                Err(err) => Err(err),
            };
            let _ = tx.send(AccountMsg::AutoRestore(res));
            egui_ctx.request_repaint();
        });
        self.rx = Some(rx);
    }

    pub fn open_dialog(&mut self, ctx: &egui::Context, workspace: &Arc<Workspace>) {
        self.open = true;
        if !self.settings_loaded {
            self.settings = load_account_settings(workspace);
            self.username = self.settings.last_username.clone();
            self.settings_loaded = true;
        }
        self.last_error = None;
        if self.session.is_some() && self.remote_snapshot.is_none() && self.rx.is_none() {
            self.start_refresh(ctx, workspace);
        }
    }

    fn start_login(&mut self, ctx: &egui::Context, workspace: &Arc<Workspace>) {
        if self.rx.is_some() {
            return;
        }
        self.log_lines.clear();
        self.last_error = None;
        self.last_status = None;
        let ws = workspace.clone();
        let url = self.settings.console_url.trim().to_string();
        let ca = self.settings.ca_cert_path.trim().to_string();
        let compose = self.settings.compose_file.trim().to_string();
        let use_token = self.use_token_mode;
        let username = self.username.trim().to_string();
        let password = std::mem::take(&mut self.password);
        let token = std::mem::take(&mut self.operator_token);
        let auto_pull = self.auto_pull_on_login;
        let selection = self.selection;
        let mut settings_copy = self.settings.clone();
        settings_copy.console_url = url.clone();
        settings_copy.ca_cert_path = ca.clone();
        settings_copy.compose_file = compose.clone();
        if !use_token {
            settings_copy.last_username = username.clone();
        }
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(AccountMsg::Progress("Connecting to Control Center…".into()));
            egui_ctx.request_repaint();
            let sess_res = if use_token {
                if probe_named_accounts_only(&ws, &url, &ca, &compose) {
                    let _ = tx.send(AccountMsg::NamedAccountsRequired(
                        NAMED_ACCOUNTS_ONLY_MESSAGE.into(),
                    ));
                    egui_ctx.request_repaint();
                    return;
                }
                match login_with_token(&ws, &url, &ca, &compose, &token) {
                    Ok(s) => Ok(s),
                    Err(err) => {
                        if probe_named_accounts_only(&ws, &url, &ca, &compose) {
                            let _ = tx.send(AccountMsg::NamedAccountsRequired(
                                NAMED_ACCOUNTS_ONLY_MESSAGE.into(),
                            ));
                            egui_ctx.request_repaint();
                            return;
                        }
                        Err(err)
                    }
                }
            } else {
                login_with_password(&ws, &url, &ca, &compose, &username, &password)
            };
            let session = match sess_res {
                Ok(s) => s,
                Err(err) => {
                    let _ = tx.send(AccountMsg::Error(err));
                    egui_ctx.request_repaint();
                    return;
                }
            };
            settings_copy.last_username = session.user.username.clone();
            save_session_token(&mut settings_copy, &session.access_token);
            let mut remote = None;
            let mut applied = None;
            let mut auto_pull_err = None;
            if session.user.has_perm("studio:sync_read") {
                let _ = tx.send(AccountMsg::Progress("Loading synced configuration…".into()));
                egui_ctx.request_repaint();
                match fetch_remote_config(&ws, &session) {
                    Ok(snap) => {
                        settings_copy.last_shared_version = snap.shared.version;
                        settings_copy.last_personal_version = snap.personal.version;
                        if auto_pull {
                            match apply_remote_config(&ws, &snap, selection) {
                                Ok(rep) => {
                                    settings_copy.last_sync_at = Some(now_secs());
                                    applied = Some(rep);
                                }
                                Err(err) => auto_pull_err = Some(err),
                            }
                        }
                        remote = Some(snap);
                    }
                    Err(err) => auto_pull_err = Some(err),
                }
            }
            let _ = save_account_settings(&ws, &settings_copy);
            let _ = tx.send(AccountMsg::LoggedIn {
                session,
                remote,
                applied,
                auto_pull_err,
                saved_settings: settings_copy,
            });
            egui_ctx.request_repaint();
        });
        self.rx = Some(rx);
    }

    fn start_refresh(&mut self, ctx: &egui::Context, workspace: &Arc<Workspace>) {
        let Some(sess) = self.session.clone() else {
            return;
        };
        if self.rx.is_some() {
            return;
        }
        self.last_error = None;
        let ws = workspace.clone();
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = fetch_remote_config(&ws, &sess);
            let _ = tx.send(AccountMsg::Refreshed(res));
            egui_ctx.request_repaint();
        });
        self.rx = Some(rx);
    }

    fn start_pull(&mut self, ctx: &egui::Context, workspace: &Arc<Workspace>) {
        let Some(sess) = self.session.clone() else {
            return;
        };
        if self.rx.is_some() {
            return;
        }
        self.log_lines.clear();
        self.last_error = None;
        self.last_status = None;
        let ws = workspace.clone();
        let selection = self.selection;
        let mut settings_copy = self.settings.clone();
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(AccountMsg::Progress("Fetching configuration from Control Center…".into()));
            egui_ctx.request_repaint();
            let remote = match fetch_remote_config(&ws, &sess) {
                Ok(r) => r,
                Err(err) => {
                    let _ = tx.send(AccountMsg::Error(err));
                    egui_ctx.request_repaint();
                    return;
                }
            };
            let _ = tx.send(AccountMsg::Progress("Applying synced config to local workspace…".into()));
            egui_ctx.request_repaint();
            match apply_remote_config(&ws, &remote, selection) {
                Ok(report) => {
                    settings_copy.last_sync_at = Some(now_secs());
                    settings_copy.last_shared_version = remote.shared.version;
                    settings_copy.last_personal_version = remote.personal.version;
                    let _ = save_account_settings(&ws, &settings_copy);
                    let _ = tx.send(AccountMsg::Pulled { remote, report });
                }
                Err(err) => {
                    let _ = tx.send(AccountMsg::Error(err));
                }
            }
            egui_ctx.request_repaint();
        });
        self.rx = Some(rx);
    }

    fn start_push(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        dark_mode: bool,
        scope: ConfigScope,
    ) {
        let Some(sess) = self.session.clone() else {
            return;
        };
        if self.rx.is_some() {
            return;
        }
        self.log_lines.clear();
        self.last_error = None;
        self.last_status = None;
        let base_version = self.remote_snapshot.as_ref().map(|r| match scope {
            ConfigScope::Personal => r.personal.version,
            ConfigScope::Shared => r.shared.version,
        });
        let ws = workspace.clone();
        let selection = self.selection;
        let mut settings_copy = self.settings.clone();
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(AccountMsg::Progress(
                "Collecting non-secret Studio configuration…".into(),
            ));
            egui_ctx.request_repaint();
            let local = match collect_local_config(&ws, dark_mode, selection) {
                Ok(c) => c,
                Err(err) => {
                    let _ = tx.send(AccountMsg::Error(err));
                    egui_ctx.request_repaint();
                    return;
                }
            };
            let _ = tx.send(AccountMsg::Progress(format!(
                "Pushing {} configuration to Control Center…",
                scope.as_str()
            )));
            egui_ctx.request_repaint();
            match push_remote_config(&ws, &sess, scope, base_version, &local) {
                Ok(remote) => {
                    settings_copy.last_sync_at = Some(now_secs());
                    settings_copy.last_shared_version = remote.shared.version;
                    settings_copy.last_personal_version = remote.personal.version;
                    let _ = save_account_settings(&ws, &settings_copy);
                    let _ = tx.send(AccountMsg::Pushed { scope, remote });
                }
                Err(err) => {
                    let _ = tx.send(AccountMsg::Error(err));
                }
            }
            egui_ctx.request_repaint();
        });
        self.rx = Some(rx);
    }

    fn sign_out(&mut self, workspace: &Arc<Workspace>) {
        if let Some(sess) = self.session.take() {
            let ws = workspace.clone();
            std::thread::spawn(move || logout(&ws, &sess));
        }
        self.rx = None;
        self.guest_mode = false;
        self.restoring_session = false;
        self.open = false;
        self.remote_snapshot = None;
        self.selection = SyncSelection::default();
        self.password.clear();
        self.operator_token.clear();
        self.settings.protected_token.clear();
        let _ = save_account_settings(workspace, &self.settings);
        self.last_error = None;
        self.last_status = Some("Signed out.".into());
        self.log_lines.clear();
    }

    fn drain_messages(&mut self, workspace: &Workspace) -> AccountDialogEvent {
        let mut evt = AccountDialogEvent::default();
        let Some(rx) = self.rx.take() else {
            return evt;
        };
        let mut keep = true;
        while let Ok(msg) = rx.try_recv() {
            match msg {
                AccountMsg::Progress(line) => self.log_lines.push(line),
                AccountMsg::AutoRestore(res) => {
                    self.restoring_session = false;
                    keep = false;
                    match res {
                        Ok((sess, remote, applied, auto_pull_err, updated_settings)) => {
                            let username = sess.user.username.clone();
                            self.settings = updated_settings;
                            if remote.server_time > 0 {
                                self.remote_snapshot = Some(remote);
                            }
                            self.username = username.clone();
                            self.guest_mode = false;
                            self.session = Some(sess);
                            let toast_msg = if applied.is_some() {
                                format!("Restored session @{username} · Synced updated config.")
                            } else {
                                format!("Restored Control Center session as @{username}.")
                            };
                            if let Some(err) = auto_pull_err {
                                self.last_error =
                                    Some(format!("Session restored, but config sync failed: {err}"));
                            }
                            evt.applied_sync = applied;
                            evt.toast = Some((toast_msg, false));
                        }
                        Err(SessionVerifyError::Unauthorized(msg)) => {
                            self.settings.protected_token.clear();
                            let _ = save_account_settings(workspace, &self.settings);
                            self.last_error = Some(format!(
                                "Saved session expired ({msg}). Sign in again or continue as Guest (Local only)."
                            ));
                        }
                        Err(SessionVerifyError::Unavailable(msg)) => {
                            self.last_error = Some(format!(
                                "Control Center unreachable ({msg}). Sign in again or continue as Guest (Local only)."
                            ));
                        }
                    }
                }
                AccountMsg::LoggedIn {
                    session,
                    remote,
                    applied,
                    auto_pull_err,
                    saved_settings,
                } => {
                    keep = false;
                    let summary = format!(
                        "Signed in as @{} ({}).",
                        session.user.username, session.user.role_name
                    );
                    self.settings = saved_settings;
                    self.guest_mode = false;
                    self.restoring_session = false;
                    self.session = Some(session);
                    self.remote_snapshot = remote;
                    if let Some(rep) = applied {
                        self.settings.last_sync_at = Some(now_secs());
                        self.last_status = Some(format!("{summary} Synced configuration pulled."));
                        evt.applied_sync = Some(rep);
                        evt.toast = Some((format!("{summary} Config synced."), false));
                    } else if let Some(err) = auto_pull_err {
                        self.last_status = Some(summary.clone());
                        self.last_error = Some(format!("Signed in, but config pull failed: {err}"));
                        evt.toast = Some((summary, false));
                    } else {
                        self.last_status = Some(summary.clone());
                        evt.toast = Some((summary, false));
                    }
                }
                AccountMsg::Refreshed(res) => {
                    keep = false;
                    match res {
                        Ok(snap) => {
                            self.settings.last_shared_version = snap.shared.version;
                            self.settings.last_personal_version = snap.personal.version;
                            self.remote_snapshot = Some(snap);
                            self.last_status = Some("Refreshed remote configuration status.".into());
                        }
                        Err(err) => self.last_error = Some(err),
                    }
                }
                AccountMsg::Pulled { remote, report } => {
                    keep = false;
                    let mut parts = Vec::new();
                    if report.publish_updated {
                        parts.push("publish defaults".to_string());
                    }
                    if !report.contexts_synced.is_empty() {
                        parts.push(format!("{} context(s)", report.contexts_synced.len()));
                    }
                    if !report.connections_synced.is_empty() {
                        parts.push(format!("{} DB profile(s)", report.connections_synced.len()));
                    }
                    if report.dark_mode.is_some()
                        || report.favorites_count > 0
                        || report.references_count > 0
                    {
                        parts.push("preferences".to_string());
                    }
                    let detail = if parts.is_empty() {
                        "Configuration is already up to date.".into()
                    } else {
                        format!("Pulled {}.", parts.join(", "))
                    };
                    self.settings.last_sync_at = Some(now_secs());
                    self.settings.last_shared_version = remote.shared.version;
                    self.settings.last_personal_version = remote.personal.version;
                    self.remote_snapshot = Some(remote);
                    self.last_status = Some(detail.clone());
                    if !report.connections_preserved_passwords.is_empty() {
                        self.log_lines.push(format!(
                            "Preserved local DPAPI password(s) for: {}",
                            report.connections_preserved_passwords.join(", ")
                        ));
                    }
                    evt.applied_sync = Some(report);
                    evt.toast = Some((detail, false));
                }
                AccountMsg::Pushed { scope, remote } => {
                    keep = false;
                    let ver = match scope {
                        ConfigScope::Personal => remote.personal.version,
                        ConfigScope::Shared => remote.shared.version,
                    };
                    let msg = format!(
                        "Pushed {} Studio configuration (v{ver}).",
                        scope.as_str()
                    );
                    self.settings.last_sync_at = Some(now_secs());
                    self.settings.last_shared_version = remote.shared.version;
                    self.settings.last_personal_version = remote.personal.version;
                    self.remote_snapshot = Some(remote);
                    self.last_status = Some(msg.clone());
                    evt.toast = Some((msg, false));
                }
                AccountMsg::NamedAccountsRequired(msg) => {
                    keep = false;
                    self.use_token_mode = false;
                    self.operator_token.clear();
                    self.last_error = Some(msg.clone());
                    evt.toast = Some((msg, true));
                }
                AccountMsg::Error(err) => {
                    keep = false;
                    self.last_error = Some(err.clone());
                    evt.toast = Some((err, true));
                }
            }
        }
        if keep {
            self.rx = Some(rx);
        }
        evt
    }

    pub fn show_login_gate(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        available_update: Option<&str>,
        pal: &Palette,
    ) -> AccountDialogEvent {
        let mut evt = self.drain_messages(workspace);
        if self.is_unlocked() {
            ctx.request_repaint();
            return evt;
        }
        if self.rx.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        let working = self.rx.is_some();
        let mut do_login = false;
        let mut do_guest = false;
        let mut do_cancel_restore = false;

        egui::TopBottomPanel::top("login_gate_header")
            .exact_height(54.0)
            .frame(
                egui::Frame::none()
                    .fill(pal.header_bg)
                    .inner_margin(egui::Margin::symmetric(16.0, 0.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    crate::theme::paint_logo(ui, 30.0, pal.header_bg);
                    ui.label(
                        RichText::new("PipeCraft Studio")
                            .color(egui::Color32::WHITE)
                            .size(16.5)
                            .strong(),
                    );
                    let (div, _) = ui.allocate_exact_size(Vec2::new(1.0, 22.0), egui::Sense::hover());
                    ui.painter().rect_filled(div, 0.0, pal.header_divider);
                    crate::theme::pill_badge(ui, "Sign in", pal.header_surface, pal.header_muted);

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let theme_lbl = if pal.dark { "Light" } else { "Dark" };
                        if ui
                            .add(pal.header_pill_button(theme_lbl, None))
                            .on_hover_text("Switch between Studio Light and Midnight Dark theme")
                            .clicked()
                        {
                            evt.toggle_theme = true;
                        }
                        if let Some(ver) = available_update {
                            let label = format!("↑ Update v{ver}");
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(label)
                                            .color(pal.sky_text)
                                            .size(12.5)
                                            .strong(),
                                    )
                                    .fill(pal.sky)
                                    .rounding(Rounding::same(6.0))
                                    .min_size(Vec2::new(0.0, 28.0)),
                                )
                                .on_hover_text(format!(
                                    "PipeCraft Studio v{ver} is available · Click to view release notes and update"
                                ))
                                .clicked()
                            {
                                evt.open_update_dialog = true;
                            }
                        }
                    });
                });
            });

        egui::TopBottomPanel::bottom("login_gate_status")
            .exact_height(28.0)
            .frame(
                egui::Frame::none()
                    .fill(pal.panel_bg)
                    .stroke(Stroke::new(1.0_f32, pal.line))
                    .inner_margin(egui::Margin::symmetric(14.0, 0.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(7.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 3.5, pal.accent);
                    let ws_path = workspace.root.display().to_string();
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("Workspace: {ws_path}"))
                                .size(11.5)
                                .color(pal.muted),
                        )
                        .truncate(),
                    )
                    .on_hover_text(&ws_path);

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let ver_lbl = format!("v{}", crate::updater::CURRENT_VERSION);
                        if ui
                            .add(pal.ghost_button(&ver_lbl, pal.muted))
                            .on_hover_text("Check for PipeCraft Studio updates")
                            .clicked()
                        {
                            evt.open_update_dialog = true;
                        }
                        ui.separator();
                        ui.label(
                            RichText::new(
                                "Sign in to sync with Control Center, or use Guest mode locally without a server",
                            )
                            .size(11.5)
                            .color(pal.subtle),
                        );
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(pal.canvas_bg))
            .show(ctx, |ui| {
                // Paint subtle dot grid matching the Studio welcome canvas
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

                let avail_w = ui.available_width();
                let avail_h = ui.available_height();
                let container_w = (avail_w - 48.0).clamp(520.0, 900.0);
                let left_pad = ((avail_w - container_w) * 0.5).max(16.0);
                let top_pad = ((avail_h - 520.0) * 0.35).clamp(18.0, 56.0);

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(top_pad);
                        ui.horizontal(|ui| {
                            ui.add_space(left_pad);
                            ui.vertical(|ui| {
                                ui.set_width(container_w);

                                // Hero header
                                ui.vertical_centered(|ui| {
                                    let (badge_rect, _) = ui.allocate_exact_size(
                                        Vec2::splat(44.0),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().rect_filled(
                                        badge_rect,
                                        Rounding::same(10.0),
                                        pal.header_bg,
                                    );
                                    ui.painter().rect_stroke(
                                        badge_rect,
                                        Rounding::same(10.0),
                                        Stroke::new(1.0_f32, pal.header_divider),
                                    );
                                    ui.allocate_new_ui(
                                        egui::UiBuilder::new()
                                            .max_rect(badge_rect.shrink(7.0)),
                                        |ui| {
                                            crate::theme::paint_logo(ui, 30.0, pal.header_bg);
                                        },
                                    );
                                    ui.add_space(10.0);
                                    ui.label(
                                        RichText::new("Welcome to PipeCraft Studio")
                                            .size(22.0)
                                            .strong()
                                            .color(pal.ink),
                                    );
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(
                                            "Sign in to sync with Control Center, or continue as Guest for local-only use without installing a server.",
                                        )
                                        .size(12.5)
                                        .color(pal.muted),
                                    );
                                });

                                ui.add_space(22.0);

                                if container_w >= 740.0 {
                                    let gap = 18.0;
                                    let left_w = ((container_w - gap) * 0.58).floor();
                                    let right_w = container_w - gap - left_w;
                                    ui.horizontal_top(|ui| {
                                        ui.vertical(|ui| {
                                            ui.set_width(left_w);
                                            self.show_gate_signin_card(
                                                ui,
                                                left_w,
                                                working,
                                                pal,
                                                &mut do_login,
                                                &mut do_cancel_restore,
                                            );
                                        });
                                        ui.add_space(gap);
                                        ui.vertical(|ui| {
                                            ui.set_width(right_w);
                                            self.show_gate_guest_card(ui, pal, &mut do_guest);
                                        });
                                    });
                                } else {
                                    self.show_gate_signin_card(
                                        ui,
                                        container_w,
                                        working,
                                        pal,
                                        &mut do_login,
                                        &mut do_cancel_restore,
                                    );
                                    ui.add_space(14.0);
                                    self.show_gate_guest_card(ui, pal, &mut do_guest);
                                }

                                ui.add_space(24.0);
                            });
                        });
                    });
            });

        if do_guest {
            self.enter_guest_mode();
            evt.toast = Some(("Signed in as Guest (local only).".into(), false));
            ctx.request_repaint();
        } else if do_cancel_restore {
            self.cancel_pending();
        } else if do_login {
            self.start_login(ctx, workspace);
        }
        evt
    }

    fn show_gate_signin_card(
        &mut self,
        ui: &mut egui::Ui,
        card_w: f32,
        working: bool,
        pal: &Palette,
        do_login: &mut bool,
        do_cancel_restore: &mut bool,
    ) {
        egui::Frame::none()
            .fill(pal.panel_bg)
            .stroke(Stroke::new(1.0_f32, pal.line_strong))
            .rounding(Rounding::same(10.0))
            .inner_margin(egui::Margin::same(18.0))
            .show(ui, |ui| {
                ui.set_width((card_w - 38.0).max(260.0));
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Sign in to Control Center")
                            .size(15.5)
                            .strong()
                            .color(pal.ink),
                    );
                    crate::theme::pill_badge(ui, "Config Sync", pal.accent_soft, pal.accent);
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Sign in to sync publish defaults and Studio preferences. Contexts and DB profiles stay local for enterprise accounts.",
                    )
                    .size(12.0)
                    .color(pal.muted),
                );
                ui.add_space(12.0);

                if self.restoring_session {
                    egui::Frame::none()
                        .fill(pal.surface_alt)
                        .stroke(Stroke::new(1.0_f32, pal.line))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(egui::Margin::same(14.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new("Restoring your saved Control Center session…")
                                            .size(12.5)
                                            .strong()
                                            .color(pal.ink),
                                    );
                                    ui.label(
                                        RichText::new(self.settings.console_url.as_str())
                                            .monospace()
                                            .size(11.5)
                                            .color(pal.muted),
                                    );
                                });
                            });
                            ui.add_space(10.0);
                            if ui.add(pal.secondary_button("Cancel")).clicked() {
                                *do_cancel_restore = true;
                            }
                        });
                } else {
                    let field_w = (card_w - 148.0).clamp(170.0, 310.0);
                    if self.show_login_form(ui, working, pal, "gate", field_w) {
                        *do_login = true;
                    }
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        let btn_lbl = if working {
                            "Signing in…"
                        } else {
                            "Sign in to Control Center"
                        };
                        if ui
                            .add_enabled(
                                !working,
                                pal.primary_button(btn_lbl).min_size(Vec2::new(186.0, 36.0)),
                            )
                            .clicked()
                        {
                            *do_login = true;
                        }
                        if working {
                            ui.spinner();
                        }
                    });
                }

                self.show_feedback_banners(ui, pal);
            });
    }

    fn show_gate_guest_card(
        &self,
        ui: &mut egui::Ui,
        pal: &Palette,
        do_guest: &mut bool,
    ) {
        egui::Frame::none()
            .fill(pal.panel_bg)
            .stroke(Stroke::new(1.0_f32, pal.line_strong))
            .rounding(Rounding::same(10.0))
            .inner_margin(egui::Margin::same(18.0))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Continue as Guest")
                            .size(15.5)
                            .strong()
                            .color(pal.ink),
                    );
                    crate::theme::pill_badge(
                        ui,
                        "No server required",
                        pal.green_bg,
                        pal.green_fg,
                    );
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Use PipeCraft Studio completely offline on this computer — no Control Center or Docker server installation needed.",
                    )
                    .size(12.0)
                    .color(pal.muted),
                );
                ui.add_space(12.0);

                for bullet in [
                    "• Build, preview, and run ETL pipelines locally",
                    "• Read & write CSV, TSV, JSON, XML, Excel, and ODBC DBs",
                    "• Save projects, contexts, DB profiles, and Git locally",
                    "• Export offline designs for private Git review",
                ] {
                    ui.label(RichText::new(bullet).size(12.0).color(pal.ink));
                    ui.add_space(3.0);
                }

                ui.add_space(10.0);
                egui::Frame::none()
                    .fill(pal.surface_alt)
                    .stroke(Stroke::new(1.0_f32, pal.line))
                    .rounding(Rounding::same(6.0))
                    .inner_margin(egui::Margin::same(10.0))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(
                                "Control Center config sync and remote server publishing stay disabled in Guest mode. You can sign in anytime from the top bar.",
                            )
                            .size(11.5)
                            .color(pal.muted),
                        );
                    });

                ui.add_space(14.0);
                let guest_btn = egui::Button::new(
                    RichText::new("Continue as Guest (Local only)")
                        .color(pal.ink)
                        .strong()
                        .size(13.0),
                )
                .fill(pal.card_bg)
                .stroke(Stroke::new(1.5_f32, pal.accent_border))
                .rounding(Rounding::same(6.0))
                .min_size(Vec2::new(ui.available_width(), 38.0));
                if ui.add(guest_btn).clicked() {
                    *do_guest = true;
                }
            });
    }

    fn show_feedback_banners(&self, ui: &mut egui::Ui, pal: &Palette) {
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
                                .color(pal.muted),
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
                    ui.label(RichText::new(err).size(12.0).color(pal.red_fg));
                });
        } else if let Some(ref status) = self.last_status {
            ui.add_space(8.0);
            egui::Frame::none()
                .fill(pal.green_bg)
                .stroke(Stroke::new(1.0_f32, pal.green_fg))
                .rounding(Rounding::same(6.0))
                .inner_margin(egui::Margin::same(10.0))
                .show(ui, |ui| {
                    ui.label(RichText::new(status).size(12.0).color(pal.green_fg));
                });
        }
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        dark_mode: bool,
        pal: &Palette,
    ) -> AccountDialogEvent {
        let mut evt = self.drain_messages(workspace);
        if self.rx.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
        if !self.open {
            return evt;
        }

        let working = self.rx.is_some();
        let mut open = self.open;
        let mut do_login = false;
        let mut do_logout = false;
        let mut do_leave_guest = false;
        let mut do_refresh = false;
        let mut do_pull = false;
        let mut do_push: Option<ConfigScope> = None;
        let mut do_close = false;

        let screen = ctx.screen_rect();
        let max_w = (screen.width() - 48.0).max(460.0);
        let max_h = (screen.height() - 48.0).max(380.0);
        let def_w = 600.0_f32.min(max_w);
        let def_h = 520.0_f32.min(max_h);
        let def_pos = egui::Pos2::new(
            screen.center().x - def_w * 0.5,
            screen.center().y - def_h * 0.5,
        );

        egui::Window::new("Control Center Account & Sync  ·  PipeCraft Studio")
            .id(egui::Id::new("pipecraft_account_dialog_window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .constrain(true)
            .default_pos(def_pos)
            .default_size(Vec2::new(def_w, def_h))
            .min_size(Vec2::new(480.0_f32.min(max_w), 360.0_f32.min(max_h)))
            .max_size(Vec2::new(max_w, max_h))
            .show(ctx, |ui| {
                egui::TopBottomPanel::bottom("account_dialog_footer")
                    .frame(egui::Frame::none().inner_margin(egui::Margin {
                        left: 0.0,
                        right: 0.0,
                        top: 8.0,
                        bottom: 0.0,
                    }))
                    .show_separator_line(true)
                    .show_inside(ui, |ui| {
                        ui.horizontal(|ui| {
                            if let Some(ref sess) = self.session {
                                if ui
                                    .add_enabled(!working, pal.secondary_button("Open Control Center"))
                                    .clicked()
                                {
                                    open_console_url(&sess.console_url);
                                }
                                if ui
                                    .add_enabled(!working, pal.danger_button("Sign out"))
                                    .clicked()
                                {
                                    do_logout = true;
                                }
                            } else if self.guest_mode
                                && ui
                                    .add_enabled(
                                        !working,
                                        pal.secondary_button("Switch to Sign-in screen"),
                                    )
                                    .clicked()
                            {
                                do_leave_guest = true;
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if self.session.is_none() {
                                        if ui
                                            .add_enabled(
                                                !working,
                                                pal.primary_button(if working {
                                                    "Signing in…"
                                                } else {
                                                    "Sign in"
                                                }),
                                            )
                                            .clicked()
                                        {
                                            do_login = true;
                                        }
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
                        if let Some(ref sess) = self.session.clone() {
                            self.show_signed_in(
                                ui,
                                &sess,
                                working,
                                pal,
                                &mut do_refresh,
                                &mut do_pull,
                                &mut do_push,
                            );
                        } else if self.show_signed_out(ui, working, pal) {
                            do_login = true;
                        }

                        self.show_feedback_banners(ui, pal);
                    });
            });

        if do_login {
            self.start_login(ctx, workspace);
        } else if do_logout {
            self.sign_out(workspace);
            open = false;
            evt.returned_to_login = true;
            evt.toast = Some(("Signed out.".into(), false));
        } else if do_leave_guest {
            self.leave_guest_mode();
            open = false;
            evt.returned_to_login = true;
        } else if do_refresh {
            self.start_refresh(ctx, workspace);
        } else if do_pull {
            self.start_pull(ctx, workspace);
        } else if let Some(scope) = do_push {
            self.start_push(ctx, workspace, dark_mode, scope);
        }
        if do_close {
            open = false;
        }
        self.open = open;
        evt
    }

    fn show_login_form(
        &mut self,
        ui: &mut egui::Ui,
        working: bool,
        pal: &Palette,
        id_prefix: &str,
        field_w: f32,
    ) -> bool {
        let mut submit = false;
        let secret_w = (field_w - 50.0).max(120.0);

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Sign-in method").size(12.0).strong().color(pal.ink));
            ui.radio_value(&mut self.use_token_mode, false, "Username & password");
            ui.radio_value(&mut self.use_token_mode, true, "Operator token");
        });
        ui.add_space(8.0);

        egui::Grid::new(format!("{id_prefix}_account_login_grid"))
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label(RichText::new("Console URL").size(12.0).color(pal.muted));
                let r = ui.add_enabled(
                    !working,
                    egui::TextEdit::singleline(&mut self.settings.console_url)
                        .desired_width(field_w)
                        .hint_text("https://localhost:8443"),
                );
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit = true;
                }
                ui.end_row();

                if !self.use_token_mode {
                    ui.label(RichText::new("Username").size(12.0).color(pal.muted));
                    let r = ui.add_enabled(
                        !working,
                        egui::TextEdit::singleline(&mut self.username)
                            .desired_width(field_w)
                            .hint_text("alice"),
                    );
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                    ui.end_row();

                    ui.label(RichText::new("Password").size(12.0).color(pal.muted));
                    ui.horizontal(|ui| {
                        let r = ui.add_enabled(
                            !working,
                            egui::TextEdit::singleline(&mut self.password)
                                .password(!self.show_secret)
                                .desired_width(secret_w)
                                .hint_text("Account password"),
                        );
                        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit = true;
                        }
                        if ui
                            .small_button(if self.show_secret { "Hide" } else { "Show" })
                            .clicked()
                        {
                            self.show_secret = !self.show_secret;
                        }
                    });
                    ui.end_row();
                } else {
                    ui.label(RichText::new("Operator token").size(12.0).color(pal.muted));
                    ui.horizontal(|ui| {
                        let r = ui.add_enabled(
                            !working,
                            egui::TextEdit::singleline(&mut self.operator_token)
                                .password(!self.show_secret)
                                .desired_width(secret_w)
                                .hint_text("Paste operator token"),
                        );
                        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit = true;
                        }
                        if ui
                            .small_button(if self.show_secret { "Hide" } else { "Show" })
                            .clicked()
                        {
                            self.show_secret = !self.show_secret;
                        }
                    });
                    ui.end_row();
                }
            });

        ui.add_space(8.0);
        ui.add_enabled(
            !working,
            egui::Checkbox::new(
                &mut self.auto_pull_on_login,
                "Pull synced configuration after sign in",
            ),
        );
        #[cfg(windows)]
        ui.add_enabled(
            !working,
            egui::Checkbox::new(
                &mut self.settings.remember_session,
                "Remember session on this Windows account (DPAPI encrypted)",
            ),
        );

        ui.add_space(6.0);
        egui::CollapsingHeader::new("TLS & Docker Compose")
            .id_salt(format!("{id_prefix}_tls_collapse"))
            .show(ui, |ui| {
                egui::Grid::new(format!("{id_prefix}_account_tls_grid"))
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("CA cert PEM").size(12.0).color(pal.muted));
                        ui.add_enabled(
                            !working,
                            egui::TextEdit::singleline(&mut self.settings.ca_cert_path)
                                .desired_width(field_w)
                                .hint_text("Auto-loads local Docker CA on localhost"),
                        );
                        ui.end_row();

                        ui.label(RichText::new("compose.yaml").size(12.0).color(pal.muted));
                        ui.add_enabled(
                            !working,
                            egui::TextEdit::singleline(&mut self.settings.compose_file)
                                .desired_width(field_w)
                                .hint_text("Auto-detected from workspace or local Docker"),
                        );
                        ui.end_row();
                    });
            });

        submit && !working
    }

    fn show_signed_out(&mut self, ui: &mut egui::Ui, working: bool, pal: &Palette) -> bool {
        if self.guest_mode {
            egui::Frame::none()
                .fill(pal.amber_bg)
                .stroke(Stroke::new(1.0_f32, pal.amber_fg))
                .rounding(Rounding::same(6.0))
                .inner_margin(egui::Margin::same(10.0))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(
                            "Guest mode (Local only) — No Control Center server is required. Sign in below to enable Control Center config sync and server publishing.",
                        )
                        .size(12.0)
                        .color(pal.amber_fg),
                    );
                });
            ui.add_space(10.0);
        } else {
            ui.label(
                RichText::new(
                    "Sign in with your account or operator token to sync publish defaults and Studio preferences.",
                )
                .size(12.0)
                .color(pal.muted),
            );
            ui.add_space(10.0);
        }

        self.show_login_form(ui, working, pal, "modal", 340.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn show_signed_in(
        &mut self,
        ui: &mut egui::Ui,
        sess: &CloudSession,
        working: bool,
        pal: &Palette,
        do_refresh: &mut bool,
        do_pull: &mut bool,
        do_push: &mut Option<ConfigScope>,
    ) {
        let can_read = sess.user.has_perm("studio:sync_read");
        let can_write = sess.user.has_perm("studio:sync_write");

        // Profile summary card
        egui::Frame::none()
            .fill(pal.card_bg)
            .stroke(Stroke::new(1.0_f32, pal.line))
            .rounding(Rounding::same(8.0))
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(sess.user.label())
                                    .size(15.0)
                                    .strong()
                                    .color(pal.ink),
                            );
                            ui.label(
                                RichText::new(format!("@{}", sess.user.username))
                                    .monospace()
                                    .size(12.0)
                                    .color(pal.muted),
                            );
                            crate::theme::pill_badge(
                                ui,
                                &sess.user.role_name,
                                pal.accent_soft,
                                pal.accent,
                            );
                        });
                        if !sess.user.email.is_empty() {
                            ui.label(
                                RichText::new(&sess.user.email)
                                    .size(11.5)
                                    .color(pal.muted),
                            );
                        }
                        ui.label(
                            RichText::new(format!(
                                "Server: {}  ·  Default scope: {}/{}/{} ({})",
                                sess.console_url,
                                sess.user.tenant,
                                sess.user.environment,
                                sess.user.pool,
                                sess.user.binding
                            ))
                            .size(11.5)
                            .color(pal.subtle),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!working, pal.secondary_button("Refresh"))
                            .clicked()
                        {
                            *do_refresh = true;
                        }
                    });
                });
                ui.add_space(6.0);
                if let Some(exp) = sess.expires_at {
                    let now = now_secs();
                    let rem_hours = exp.saturating_sub(now) / 3600;
                    ui.label(
                        RichText::new(format!(
                            "Session token expires in ~{}h",
                            rem_hours.max(1)
                        ))
                        .size(11.0)
                        .color(pal.subtle),
                    );
                }
                ui.label(
                    RichText::new(format!(
                        "Permissions: {}",
                        if sess.user.permissions.is_empty() {
                            "none".to_string()
                        } else {
                            sess.user.permissions.join(", ")
                        }
                    ))
                    .size(11.0)
                    .color(pal.muted),
                );
            });

        ui.add_space(10.0);

        // Sync card
        egui::Frame::none()
            .fill(pal.card_bg)
            .stroke(Stroke::new(1.0_f32, pal.line))
            .rounding(Rounding::same(8.0))
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Configuration sync")
                        .size(14.0)
                        .strong()
                        .color(pal.ink),
                );
                let (shared_ver, personal_ver) = self
                    .remote_snapshot
                    .as_ref()
                    .map(|r| (r.shared.version, r.personal.version))
                    .unwrap_or((
                        self.settings.last_shared_version,
                        self.settings.last_personal_version,
                    ));
                ui.label(
                    RichText::new(format!(
                        "Shared team config: v{shared_ver}  ·  Personal profile: v{personal_ver}"
                    ))
                    .size(11.5)
                    .color(pal.muted),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Select categories to pull or push:")
                        .size(12.0)
                        .color(pal.ink),
                );
                ui.checkbox(
                    &mut self.selection.publish_defaults,
                    "Publish & scope defaults (tenant, env, pool, binding, OS, TTL)",
                );
                if self.remote_snapshot.as_ref().is_some_and(|r| r.allows_local_data) {
                    ui.checkbox(
                        &mut self.selection.contexts,
                        "Reusable contexts and values (local development only)",
                    );
                    ui.checkbox(
                        &mut self.selection.connections,
                        "DB profile metadata (local development only)",
                    );
                    if self.selection.contexts || self.selection.connections {
                        ui.colored_label(pal.amber_fg, "Review these values before syncing with the local SQLite console. Keep credentials in worker bindings.");
                    }
                } else {
                    self.selection.contexts = false;
                    self.selection.connections = false;
                    ui.label(RichText::new("Contexts and DB profiles stay on this device.").size(11.5).color(pal.muted));
                }
                ui.checkbox(
                    &mut self.selection.preferences,
                    "Studio preferences (theme, favorites, saved references)",
                );

                if !can_write {
                    ui.add_space(4.0);
                    egui::Frame::none()
                        .fill(pal.amber_bg)
                        .stroke(Stroke::new(1.0_f32, pal.amber_fg))
                        .rounding(Rounding::same(6.0))
                        .inner_margin(egui::Margin::same(8.0))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(
                                    "Your role has read-only sync access (studio:sync_read). Pushing changes requires studio:sync_write.",
                                )
                                .size(11.5)
                                .color(pal.amber_fg),
                            );
                        });
                }

                ui.add_space(10.0);
                let any_selected = self.selection.publish_defaults
                    || self.selection.contexts
                    || self.selection.connections
                    || self.selection.preferences;
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !working && can_read && any_selected,
                            pal.primary_button("Pull from Control Center"),
                        )
                        .clicked()
                    {
                        *do_pull = true;
                    }
                    if ui
                        .add_enabled(
                            !working && can_write && any_selected,
                            pal.secondary_button("Push to Personal profile"),
                        )
                        .clicked()
                    {
                        *do_push = Some(ConfigScope::Personal);
                    }
                    if ui
                        .add_enabled(
                            !working && can_write && any_selected,
                            pal.secondary_button("Push to Shared team config"),
                        )
                        .clicked()
                    {
                        *do_push = Some(ConfigScope::Shared);
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_sync::UserProfile;

    fn temp_ws(tag: &str) -> (std::path::PathBuf, Arc<Workspace>) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("pipecraft-account-{tag}-{nanos}"));
        let ws = Arc::new(Workspace::open(&dir).unwrap());
        (dir, ws)
    }

    #[test]
    fn startup_starts_locked_and_guest_mode_needs_no_server() {
        let (dir, ws) = temp_ws("guest");
        let mut dlg = AccountDialogState::new(&ws);
        assert_eq!(dlg.access_mode(), StudioAccessMode::Locked);
        assert!(!dlg.is_unlocked());
        assert!(!dlg.is_guest());

        let ctx = egui::Context::default();
        dlg.try_auto_restore(&ctx, &ws);
        assert!(!dlg.is_working());
        assert!(!dlg.restoring_session);
        assert_eq!(dlg.access_mode(), StudioAccessMode::Locked);

        dlg.enter_guest_mode();
        assert_eq!(dlg.access_mode(), StudioAccessMode::Guest);
        assert!(dlg.is_unlocked());
        assert!(dlg.is_guest());

        dlg.leave_guest_mode();
        assert_eq!(dlg.access_mode(), StudioAccessMode::Locked);
        assert!(!dlg.is_unlocked());
        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_gate_renders_stably_in_light_and_dark_at_min_and_default_sizes() {
        let (dir, ws) = temp_ws("gate-ui");
        let mut dlg = AccountDialogState::new(&ws);
        for (size, dark, restoring) in [
            (Vec2::new(960.0, 620.0), false, false),
            (Vec2::new(1440.0, 900.0), false, false),
            (Vec2::new(960.0, 620.0), true, false),
            (Vec2::new(1440.0, 900.0), true, true),
        ] {
            let ctx = egui::Context::default();
            let pal = Palette::for_mode(dark);
            dlg.restoring_session = restoring;
            for _ in 0..4 {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                };
                let _ = ctx.run(input, |ctx| {
                    let _ = dlg.show_login_gate(ctx, &ws, None, &pal);
                });
            }
        }
        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_out_locks_studio_and_clears_remembered_token() {
        let (dir, ws) = temp_ws("signout");
        let mut dlg = AccountDialogState::new(&ws);
        dlg.settings.remember_session = true;
        dlg.settings.protected_token = "synthetic-protected-token".into();
        save_account_settings(&ws, &dlg.settings).unwrap();
        dlg.session = Some(CloudSession {
            console_url: "https://localhost:8443".into(),
            ca_cert_path: String::new(),
            compose_file: String::new(),
            access_token: "tok".into(),
            expires_at: None,
            user: UserProfile {
                username: "alice".into(),
                role_name: "Admin".into(),
                ..Default::default()
            },
        });
        assert_eq!(dlg.access_mode(), StudioAccessMode::Connected);

        dlg.sign_out(&ws);
        assert_eq!(dlg.access_mode(), StudioAccessMode::Locked);
        assert!(dlg.session.is_none());
        assert!(!dlg.guest_mode);
        assert!(dlg.settings.protected_token.is_empty());
        assert!(load_account_settings(&ws).protected_token.is_empty());
        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logged_in_preserves_protected_token_for_subsequent_sync_saves() {
        let (dir, ws) = temp_ws("token-preserve");
        let mut dlg = AccountDialogState::new(&ws);
        dlg.settings.remember_session = true;
        let (tx, rx) = mpsc::channel();
        let mut saved_settings = dlg.settings.clone();
        saved_settings.last_username = "alice".into();
        saved_settings.protected_token = "dpapi-encrypted-blob".into();
        tx.send(AccountMsg::LoggedIn {
            session: CloudSession {
                console_url: "https://localhost:8443".into(),
                ca_cert_path: String::new(),
                compose_file: String::new(),
                access_token: "tok".into(),
                expires_at: None,
                user: UserProfile {
                    username: "alice".into(),
                    role_name: "Engineer".into(),
                    ..Default::default()
                },
            },
            remote: None,
            applied: None,
            auto_pull_err: None,
            saved_settings,
        })
        .unwrap();
        dlg.rx = Some(rx);

        let _ = dlg.poll_events(&ws);
        assert_eq!(dlg.access_mode(), StudioAccessMode::Connected);
        assert_eq!(dlg.settings.protected_token, "dpapi-encrypted-blob");
        assert_eq!(dlg.settings.last_username, "alice");
        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_dialog_does_not_auto_grow_to_full_screen() {
        let (dir, ws) = temp_ws("modal-size");
        let mut dlg = AccountDialogState::new(&ws);
        dlg.open = true;
        dlg.guest_mode = true;
        let ctx = egui::Context::default();
        let pal = Palette::light();
        let mut prev_rect = None;
        for _ in 0..8 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(1280.0, 720.0),
                )),
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                let _ = dlg.show(ctx, &ws, false, &pal);
            });
            let rect = ctx
                .memory(|m| m.area_rect(egui::Id::new("pipecraft_account_dialog_window")))
                .expect("account dialog rect");
            if let Some(prev) = prev_rect {
                assert_eq!(rect.size(), prev, "dialog must not resize on idle frames");
            }
            prev_rect = Some(rect.size());
        }
        let sz = prev_rect.unwrap();
        assert!(sz.x < 1000.0 && sz.y < 680.0);
        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn named_accounts_only_switches_out_of_token_mode_with_clear_message() {
        let (dir, ws) = temp_ws("named-only");
        let mut dlg = AccountDialogState::new(&ws);
        dlg.use_token_mode = true;
        dlg.operator_token = "tokentokentokentokentoken".into();
        let (tx, rx) = mpsc::channel();
        tx.send(AccountMsg::NamedAccountsRequired(
            NAMED_ACCOUNTS_ONLY_MESSAGE.into(),
        ))
        .unwrap();
        dlg.rx = Some(rx);

        let evt = dlg.poll_events(&ws);
        assert!(!dlg.use_token_mode);
        assert!(dlg.operator_token.is_empty());
        let err = dlg.last_error.expect("error message set");
        assert!(err.contains("individual username and password"), "{err}");
        assert!(evt.toast.is_some_and(|(_, is_err)| is_err));
        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

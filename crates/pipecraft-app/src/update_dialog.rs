//! Software Update modal dialog for PipeCraft Studio.

use crate::cloud_sync::CloudSession;
use crate::theme::Palette;
use crate::updater::{
    check_for_updates, check_for_updates_via_console, download_and_verify_installer, format_bytes,
    is_current_exe_installed, launch_auto_install, launch_installer, load_update_prefs,
    open_release_url, save_update_prefs, updates_disabled_by_env, DownloadedInstaller,
    ReleaseInfo, UpdateCheckResult, UpdatePrefs, CURRENT_VERSION, DEFAULT_RELEASES_PAGE_URL,
};
use eframe::egui::{self, Align2, Color32, Margin, RichText, Rounding, Stroke, Vec2};
use pipecraft_core::workspace::Workspace;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

enum DownloadMsg {
    Progress(u64, Option<u64>),
    Done(Result<DownloadedInstaller, String>),
}

#[derive(Default)]
pub struct UpdateDialogEvent {
    pub toast: Option<(String, bool)>,
    pub request_close_app: bool,
}

pub struct UpdateDialogState {
    pub open: bool,
    prefs: UpdatePrefs,
    checking: bool,
    check_is_startup: bool,
    check_user_initiated: bool,
    auto_prompted: bool,
    check_succeeded: bool,
    console_retried: bool,
    available_release: Option<ReleaseInfo>,
    up_to_date_release: Option<ReleaseInfo>,
    downloading: bool,
    auto_install_pending: bool,
    downloaded_bytes: u64,
    download_total: Option<u64>,
    download_cancel: Option<Arc<AtomicBool>>,
    downloaded: Option<DownloadedInstaller>,
    last_error: Option<String>,
    last_status: Option<String>,
    check_rx: Option<Receiver<Result<UpdateCheckResult, String>>>,
    download_rx: Option<Receiver<DownloadMsg>>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn short_published_date(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 10 && trimmed.as_bytes()[4] == b'-' && trimmed.as_bytes()[7] == b'-' {
        &trimmed[..10]
    } else {
        trimmed
    }
}

impl UpdateDialogState {
    pub fn new(workspace: &Workspace) -> Self {
        Self {
            open: false,
            prefs: load_update_prefs(workspace),
            checking: false,
            check_is_startup: false,
            check_user_initiated: false,
            auto_prompted: false,
            check_succeeded: false,
            console_retried: false,
            available_release: None,
            up_to_date_release: None,
            downloading: false,
            auto_install_pending: false,
            downloaded_bytes: 0,
            download_total: None,
            download_cancel: None,
            downloaded: None,
            last_error: None,
            last_status: None,
            check_rx: None,
            download_rx: None,
        }
    }

    pub fn has_available_update(&self) -> Option<&str> {
        self.available_release.as_ref().map(|r| r.version.as_str())
    }

    pub fn is_working(&self) -> bool {
        self.checking || self.downloading
    }

    pub fn start_startup_check(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        session: Option<CloudSession>,
    ) {
        if !self.prefs.auto_check || updates_disabled_by_env() || self.checking || self.downloading {
            return;
        }
        self.spawn_check(ctx, workspace, session, true, false, false);
    }

    pub fn check_now(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        session: Option<CloudSession>,
        user_initiated: bool,
    ) {
        if self.checking || self.downloading {
            return;
        }
        if updates_disabled_by_env() {
            self.last_status =
                Some("Update checks are disabled via PIPECRAFT_UPDATE_CHECK.".into());
            self.last_error = None;
            return;
        }
        self.spawn_check(ctx, workspace, session, false, user_initiated, false);
    }

    pub fn retry_via_console_if_needed(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        session: CloudSession,
    ) {
        if self.checking
            || self.downloading
            || self.available_release.is_some()
            || self.console_retried
            || self.check_succeeded
            || updates_disabled_by_env()
        {
            return;
        }
        self.console_retried = true;
        self.spawn_check(
            ctx,
            workspace,
            Some(session),
            self.prefs.auto_check,
            false,
            true,
        );
    }

    pub fn open_dialog(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        session: Option<CloudSession>,
    ) {
        self.open = true;
        if !self.checking
            && !self.downloading
            && self.available_release.is_none()
            && self.up_to_date_release.is_none()
            && !updates_disabled_by_env()
        {
            self.check_now(ctx, workspace, session, true);
        }
    }

    fn spawn_check(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        session: Option<CloudSession>,
        is_startup: bool,
        user_initiated: bool,
        console_only: bool,
    ) {
        let ws = workspace.clone();
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        self.checking = true;
        self.check_is_startup = is_startup;
        self.check_user_initiated = user_initiated;
        self.last_error = None;
        if user_initiated {
            self.last_status = Some("Checking for updates…".into());
        }
        self.check_rx = Some(rx);

        std::thread::spawn(move || {
            let res = if console_only {
                match session.as_ref() {
                    Some(sess) => check_for_updates_via_console(&ws, sess),
                    None => Err("No active Control Center session.".into()),
                }
            } else {
                check_for_updates(&ws, session.as_ref())
            };
            let _ = tx.send(res);
            egui_ctx.request_repaint();
        });
    }

    fn start_download(&mut self, ctx: &egui::Context, release: ReleaseInfo) {
        if self.downloading || self.checking {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = cancel.clone();
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();

        self.downloading = true;
        self.downloaded_bytes = 0;
        self.download_total = release
            .installer_asset
            .as_ref()
            .and_then(|a| (a.size > 0).then_some(a.size));
        self.download_cancel = Some(cancel);
        self.downloaded = None;
        self.last_error = None;
        self.last_status = Some("Downloading and verifying installer…".into());
        self.download_rx = Some(rx);

        std::thread::spawn(move || {
            let res = download_and_verify_installer(&release, &cancel_bg, |done, total| {
                let _ = tx.send(DownloadMsg::Progress(done, total));
                egui_ctx.request_repaint();
            });
            let _ = tx.send(DownloadMsg::Done(res));
            egui_ctx.request_repaint();
        });
    }

    pub fn poll_events(&mut self, workspace: &Workspace) -> UpdateDialogEvent {
        let mut evt = UpdateDialogEvent::default();

        if let Some(rx) = self.check_rx.take() {
            match rx.try_recv() {
                Ok(result) => {
                    let was_startup = self.check_is_startup;
                    let was_user = self.check_user_initiated;
                    self.checking = false;
                    self.check_is_startup = false;
                    self.check_user_initiated = false;

                    match result {
                        Ok(UpdateCheckResult::Disabled) => {
                            self.check_succeeded = true;
                            self.last_error = None;
                            self.last_status = Some(
                                "Update checks are disabled via PIPECRAFT_UPDATE_CHECK.".into(),
                            );
                            if was_user {
                                evt.toast = Some((
                                    "Update checks are disabled via PIPECRAFT_UPDATE_CHECK.".into(),
                                    false,
                                ));
                            }
                        }
                        Ok(UpdateCheckResult::UpToDate {
                            current_version,
                            latest_version,
                            release,
                        }) => {
                            self.check_succeeded = true;
                            self.last_error = None;
                            self.available_release = None;
                            self.up_to_date_release = Some(release);
                            self.downloaded = None;
                            self.prefs.last_checked_at = Some(now_secs());
                            let _ = save_update_prefs(workspace, &self.prefs);
                            self.last_status = Some(format!(
                                "You are up to date (v{current_version}, latest v{latest_version})."
                            ));
                            if was_user {
                                evt.toast = Some((
                                    format!("PipeCraft Studio v{current_version} is up to date."),
                                    false,
                                ));
                            }
                        }
                        Ok(UpdateCheckResult::UpdateAvailable {
                            current_version: _,
                            release,
                        }) => {
                            self.check_succeeded = true;
                            self.last_error = None;
                            self.last_status = None;
                            let version = release.version.clone();
                            if self
                                .available_release
                                .as_ref()
                                .map(|r| r.version.as_str())
                                != Some(version.as_str())
                            {
                                self.downloaded = None;
                            }
                            self.available_release = Some(release);
                            self.up_to_date_release = None;
                            self.prefs.last_checked_at = Some(now_secs());
                            let _ = save_update_prefs(workspace, &self.prefs);

                            if was_startup
                                && version != self.prefs.skipped_version
                                && !self.auto_prompted
                            {
                                self.open = true;
                                self.auto_prompted = true;
                            } else if was_user && !self.open {
                                self.open = true;
                            }
                        }
                        Err(err) => {
                            self.last_error = Some(err.clone());
                            if was_user {
                                self.last_status = None;
                                evt.toast = Some((format!("Update check failed: {err}"), true));
                            }
                        }
                    }
                }
                Err(TryRecvError::Empty) => {
                    self.check_rx = Some(rx);
                }
                Err(TryRecvError::Disconnected) => {
                    let was_user = self.check_user_initiated;
                    self.checking = false;
                    self.check_is_startup = false;
                    self.check_user_initiated = false;
                    let msg = "Update check stopped unexpectedly.".to_string();
                    self.last_error = Some(msg.clone());
                    if was_user {
                        evt.toast = Some((msg, true));
                    }
                }
            }
        }

        if let Some(rx) = self.download_rx.take() {
            let mut finished = false;
            loop {
                match rx.try_recv() {
                    Ok(DownloadMsg::Progress(done, total)) => {
                        self.downloaded_bytes = done;
                        if total.is_some() {
                            self.download_total = total;
                        }
                    }
                    Ok(DownloadMsg::Done(res)) => {
                        finished = true;
                        self.downloading = false;
                        self.download_cancel = None;
                        match res {
                            Ok(installer) => {
                                self.downloaded_bytes = installer.size;
                                self.download_total = Some(installer.size);
                                self.downloaded = Some(installer);
                                self.last_error = None;
                                self.last_status = Some(
                                    "Installer downloaded and SHA-256 verified.".into(),
                                );
                            }
                            Err(err) => {
                                self.last_error = Some(err.clone());
                                self.last_status = None;
                                evt.toast =
                                    Some((format!("Update download failed: {err}"), true));
                            }
                        }
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        finished = true;
                        self.downloading = false;
                        self.download_cancel = None;
                        let msg = "Download stopped unexpectedly.".to_string();
                        self.last_error = Some(msg.clone());
                        evt.toast = Some((msg, true));
                        break;
                    }
                }
            }
            if !finished {
                self.download_rx = Some(rx);
            }
        }

        evt
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        workspace: &Arc<Workspace>,
        session: Option<CloudSession>,
        project_dirty: bool,
        pal: &Palette,
    ) -> UpdateDialogEvent {
        let mut evt = self.poll_events(workspace);
        if self.auto_install_pending {
            if let Some(dl) = self.downloaded.as_ref() {
                self.auto_install_pending = false;
                if !project_dirty && cfg!(windows) {
                    match launch_auto_install(&dl.path) {
                        Ok(()) => {
                            self.open = false;
                            evt.request_close_app = true;
                            evt.toast = Some((
                                "Installing update and restarting PipeCraft Studio…".into(),
                                false,
                            ));
                            return evt;
                        }
                        Err(err) => {
                            self.last_error = Some(err.clone());
                            evt.toast = Some((err, true));
                        }
                    }
                } else if project_dirty {
                    self.last_status = Some(
                        "Update downloaded & verified. Save your project, then click Install & Restart."
                            .into(),
                    );
                }
            } else if !self.downloading {
                self.auto_install_pending = false;
            }
        }
        if self.checking || self.downloading {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
        if !self.open {
            return evt;
        }

        let mut open = self.open;
        let mut do_download = false;
        let mut do_cancel_download = false;
        let mut do_launch = false;
        let mut do_launch_wizard = false;
        let mut do_open_page: Option<String> = None;
        let mut do_check_again = false;
        let mut do_skip_version: Option<String> = None;
        let mut do_remind_later = false;
        let mut auto_check_changed = false;

        let screen_w = ctx.screen_rect().width();
        let dialog_w = 540.0_f32.min((screen_w - 32.0).max(360.0));

        egui::Window::new("Software Update")
            .id(egui::Id::new("pipecraft_update_dialog_window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(dialog_w, 0.0))
            .show(ctx, |ui| {
                ui.set_width((dialog_w - 32.0).max(320.0));

                // Midnight Indigo brand header
                egui::Frame::none()
                    .fill(pal.header_bg)
                    .stroke(Stroke::new(1.0_f32, pal.header_divider))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::symmetric(14.0, 12.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            crate::theme::paint_logo(ui, 30.0, pal.header_bg);
                            ui.add_space(4.0);
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("PipeCraft Studio")
                                        .size(15.5)
                                        .strong()
                                        .color(pal.header_text),
                                );
                                let sub = if let Some(rel) = self.available_release.as_ref() {
                                    match rel.published_at.as_deref() {
                                        Some(dt) if !dt.is_empty() => format!(
                                            "Update available · Released {}",
                                            short_published_date(dt)
                                        ),
                                        _ => "A new version is ready to install".into(),
                                    }
                                } else {
                                    "Software Update".into()
                                };
                                ui.label(RichText::new(sub).size(11.5).color(pal.header_muted));
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if let Some(rel) = self.available_release.as_ref() {
                                        crate::theme::pill_badge(
                                            ui,
                                            &format!("v{} → v{}", CURRENT_VERSION, rel.version),
                                            pal.accent,
                                            Color32::WHITE,
                                        );
                                    } else {
                                        crate::theme::pill_badge(
                                            ui,
                                            &format!("v{CURRENT_VERSION}"),
                                            pal.header_surface,
                                            pal.sky,
                                        );
                                    }
                                },
                            );
                        });
                    });

                ui.add_space(10.0);

                // Status / error banners
                if self.checking {
                    egui::Frame::none()
                        .fill(pal.accent_soft)
                        .stroke(Stroke::new(1.0_f32, pal.accent_border))
                        .rounding(Rounding::same(7.0))
                        .inner_margin(Margin::symmetric(10.0, 8.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    RichText::new("Checking for PipeCraft Studio updates…")
                                        .size(12.0)
                                        .color(pal.ink),
                                );
                            });
                        });
                    ui.add_space(8.0);
                }

                if let Some(err) = self.last_error.as_deref() {
                    pal.error_callout(ui, err);
                    ui.add_space(8.0);
                }

                if updates_disabled_by_env() {
                    info_banner(
                        ui,
                        pal.surface_alt,
                        pal.line_strong,
                        pal.muted,
                        "Automatic update checks are disabled by PIPECRAFT_UPDATE_CHECK.",
                    );
                    ui.add_space(8.0);
                } else if self.available_release.is_none() && !self.checking {
                    if let Some(status) = self.last_status.as_deref() {
                        info_banner(
                            ui,
                            pal.green_bg,
                            pal.green_fg,
                            pal.green_fg,
                            status,
                        );
                        ui.add_space(8.0);
                    }
                }

                // Unsaved project warning when an update is available
                if project_dirty && self.available_release.is_some() {
                    info_banner(
                        ui,
                        pal.amber_bg,
                        pal.amber_fg,
                        pal.amber_fg,
                        "Save your project before installing the update, or click Remind me later.",
                    );
                    ui.add_space(8.0);
                }

                // Release notes section (available update takes precedence over up-to-date)
                let shown_release = self
                    .available_release
                    .as_ref()
                    .or(self.up_to_date_release.as_ref());
                if let Some(rel) = shown_release {
                    ui.horizontal(|ui| {
                        let title = if rel.name.trim().is_empty() {
                            format!("PipeCraft Studio {}", rel.tag_name)
                        } else {
                            rel.name.clone()
                        };
                        ui.label(RichText::new(title).size(13.5).strong().color(pal.ink));
                        if self.available_release.is_some()
                            && self.prefs.skipped_version == rel.version
                        {
                            crate::theme::pill_badge(ui, "Skipped", pal.track_bg, pal.muted);
                        }
                    });
                    ui.add_space(4.0);

                    pal.card_frame().show(ui, |ui| {
                        ui.set_width((dialog_w - 58.0).max(260.0));
                        pal.section_heading(ui, "RELEASE NOTES", None);
                        ui.add_space(4.0);
                        egui::ScrollArea::vertical()
                            .id_salt("update_release_notes_scroll")
                            .max_height(190.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                render_release_notes(ui, &rel.notes, pal);
                            });
                    });
                    ui.add_space(8.0);
                }

                // Installer details & mode preservation note
                if let Some(rel) = self.available_release.as_ref() {
                    pal.card_frame().show(ui, |ui| {
                        ui.set_width((dialog_w - 58.0).max(260.0));
                        if let Some(asset) = rel.installer_asset.as_ref() {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(&asset.name)
                                        .monospace()
                                        .size(11.5)
                                        .strong()
                                        .color(pal.ink),
                                );
                                if asset.size > 0 {
                                    crate::theme::pill_badge(
                                        ui,
                                        &format_bytes(asset.size),
                                        pal.accent_soft,
                                        pal.accent,
                                    );
                                }
                            });
                        } else {
                            ui.label(
                                RichText::new(
                                    "No Windows installer asset is attached to this release. Open the release page to view downloads.",
                                )
                                .size(11.5)
                                .color(pal.muted),
                            );
                        }
                        ui.add_space(4.0);
                        let mode_note = if is_current_exe_installed() {
                            "One-click update downloads, verifies SHA-256, installs silently, and restarts Studio automatically while keeping your workspaces, contexts, and settings intact."
                        } else {
                            "One-click update downloads, verifies SHA-256, installs PipeCraft Studio silently, and restarts automatically while preserving your existing workspaces and settings."
                        };
                        ui.label(RichText::new(mode_note).size(11.5).color(pal.muted));
                    });
                    ui.add_space(8.0);
                }

                // Download progress bar
                if self.downloading {
                    let frac = match self.download_total {
                        Some(total) if total > 0 => {
                            (self.downloaded_bytes as f32 / total as f32).clamp(0.0, 1.0)
                        }
                        _ => 0.0,
                    };
                    let progress_text = match self.download_total {
                        Some(total) if total > 0 => format!(
                            "{} / {} ({:.0}%)",
                            format_bytes(self.downloaded_bytes),
                            format_bytes(total),
                            frac * 100.0
                        ),
                        _ => format!("{} downloaded…", format_bytes(self.downloaded_bytes)),
                    };
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .text(progress_text)
                                .desired_width((dialog_w - 122.0).max(160.0)),
                        );
                        if ui.add(pal.danger_button("Cancel")).clicked() {
                            do_cancel_download = true;
                        }
                    });
                    ui.add_space(8.0);
                }

                // Verified badge after download
                if let Some(dl) = self.downloaded.as_ref() {
                    let short_hash = &dl.sha256[..dl.sha256.len().min(16)];
                    egui::Frame::none()
                        .fill(pal.green_bg)
                        .stroke(Stroke::new(1.0_f32, pal.green_fg))
                        .rounding(Rounding::same(7.0))
                        .inner_margin(Margin::symmetric(10.0, 7.0))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                crate::theme::pill_badge(
                                    ui,
                                    "SHA-256 Verified",
                                    pal.panel_bg,
                                    pal.green_fg,
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({short_hash}…)",
                                        format_bytes(dl.size)
                                    ))
                                    .monospace()
                                    .size(11.0)
                                    .color(pal.green_fg),
                                );
                            });
                        });
                    ui.add_space(8.0);
                }

                // Primary and secondary actions
                let release_page_url = self
                    .available_release
                    .as_ref()
                    .or(self.up_to_date_release.as_ref())
                    .map(|r| r.html_url.as_str())
                    .filter(|u| !u.trim().is_empty())
                    .unwrap_or(DEFAULT_RELEASES_PAGE_URL)
                    .to_string();
                let has_installer = self
                    .available_release
                    .as_ref()
                    .is_some_and(|r| r.installer_asset.is_some());
                let can_install_in_app = cfg!(windows) && has_installer;
                let primary_is_release_page =
                    self.available_release.is_some() && !can_install_in_app;

                ui.horizontal_wrapped(|ui| {
                    if let Some(rel) = self.available_release.as_ref() {
                        if self.downloaded.is_some() && cfg!(windows) {
                            if ui
                                .add(pal.primary_button("Install & Restart"))
                                .clicked()
                            {
                                do_launch = true;
                            }
                            if ui
                                .add(pal.secondary_button("Run Setup Wizard"))
                                .clicked()
                            {
                                do_launch_wizard = true;
                            }
                        } else if can_install_in_app {
                            let label = if self.downloading {
                                "Updating…"
                            } else {
                                "Update Now"
                            };
                            if ui
                                .add_enabled(
                                    !self.downloading && !self.checking,
                                    pal.primary_button(label),
                                )
                                .clicked()
                            {
                                do_download = true;
                            }
                        } else if ui
                            .add(pal.primary_button("Open Release Page"))
                            .clicked()
                        {
                            do_open_page = Some(release_page_url.clone());
                        }

                        if !primary_is_release_page
                            && ui.add(pal.secondary_button("Open Release Page")).clicked()
                        {
                            do_open_page = Some(release_page_url.clone());
                        }

                        if ui
                            .add_enabled(!self.is_working(), pal.secondary_button("Check Again"))
                            .clicked()
                        {
                            do_check_again = true;
                        }

                        if ui
                            .add_enabled(
                                !self.downloading,
                                pal.ghost_button("Skip this version", pal.muted),
                            )
                            .clicked()
                        {
                            do_skip_version = Some(rel.version.clone());
                        }

                        if ui
                            .add(pal.secondary_button("Remind me later"))
                            .clicked()
                        {
                            do_remind_later = true;
                        }
                    } else {
                        if ui
                            .add_enabled(!self.is_working(), pal.primary_button("Check Again"))
                            .clicked()
                        {
                            do_check_again = true;
                        }
                        if ui.add(pal.secondary_button("Open Release Page")).clicked() {
                            do_open_page = Some(release_page_url);
                        }
                        if ui.add(pal.secondary_button("Remind me later")).clicked() {
                            do_remind_later = true;
                        }
                    }
                });

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(2.0);
                if ui
                    .checkbox(
                        &mut self.prefs.auto_check,
                        RichText::new("Automatically check for updates on startup")
                            .size(12.0)
                            .color(pal.muted),
                    )
                    .changed()
                {
                    auto_check_changed = true;
                }
            });

        self.open = open;

        if auto_check_changed {
            if let Err(err) = save_update_prefs(workspace, &self.prefs) {
                evt.toast = Some((format!("Could not save update preference: {err}"), true));
            }
        }
        if do_cancel_download {
            self.auto_install_pending = false;
            if let Some(flag) = &self.download_cancel {
                flag.store(true, Ordering::Relaxed);
            }
            self.last_status = Some("Cancelling download…".into());
        } else if do_download {
            if let Some(rel) = self.available_release.clone() {
                self.auto_install_pending = true;
                self.start_download(ctx, rel);
            }
        } else if do_launch {
            if let Some(dl) = self.downloaded.as_ref() {
                match launch_auto_install(&dl.path) {
                    Ok(()) => {
                        self.open = false;
                        evt.request_close_app = true;
                        evt.toast = Some((
                            "Installing update and restarting PipeCraft Studio…".into(),
                            false,
                        ));
                    }
                    Err(err) => {
                        self.last_error = Some(err.clone());
                        evt.toast = Some((err, true));
                    }
                }
            }
        } else if do_launch_wizard {
            if let Some(dl) = self.downloaded.as_ref() {
                match launch_installer(&dl.path) {
                    Ok(()) => {
                        self.open = false;
                        evt.request_close_app = true;
                    }
                    Err(err) => {
                        self.last_error = Some(err.clone());
                        evt.toast = Some((err, true));
                    }
                }
            }
        } else if let Some(url) = do_open_page {
            if let Err(err) = open_release_url(&url) {
                self.last_error = Some(err.clone());
                evt.toast = Some((err, true));
            }
        } else if do_check_again {
            self.check_now(ctx, workspace, session, true);
        } else if let Some(ver) = do_skip_version {
            self.prefs.skipped_version = ver.clone();
            match save_update_prefs(workspace, &self.prefs) {
                Ok(()) => {
                    self.open = false;
                    evt.toast = Some((format!("Skipped PipeCraft Studio v{ver}."), false));
                }
                Err(err) => {
                    self.last_error = Some(err.clone());
                    evt.toast = Some((err, true));
                }
            }
        } else if do_remind_later {
            self.open = false;
        }

        evt
    }

    #[cfg(test)]
    pub fn seed_available_update_for_test(&mut self, release: ReleaseInfo) {
        self.available_release = Some(release);
        self.up_to_date_release = None;
        self.check_succeeded = true;
        self.last_error = None;
    }

    #[cfg(test)]
    fn skip_version_for_test(&mut self, workspace: &Workspace, version: &str) -> Result<(), String> {
        self.prefs.skipped_version = version.to_string();
        save_update_prefs(workspace, &self.prefs)
    }
}

fn info_banner(ui: &mut egui::Ui, bg: Color32, border: Color32, fg: Color32, text: &str) {
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(7.0))
        .inner_margin(Margin::symmetric(10.0, 7.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(12.0).color(fg));
        });
}

fn render_release_notes(ui: &mut egui::Ui, notes: &str, pal: &Palette) {
    let trimmed = notes.trim();
    if trimmed.is_empty() {
        ui.label(
            RichText::new("No release notes were provided for this version.")
                .size(12.0)
                .italics()
                .color(pal.muted),
        );
        return;
    }

    for line in trimmed.lines() {
        let s = line.trim();
        if s.is_empty() {
            ui.add_space(4.0);
        } else if s.starts_with('#') {
            let heading = s.trim_start_matches('#').trim();
            if !heading.is_empty() {
                ui.add_space(2.0);
                ui.label(RichText::new(heading).size(12.5).strong().color(pal.ink));
            }
        } else if let Some(item) = s.strip_prefix("- ").or_else(|| s.strip_prefix("* ")) {
            ui.horizontal_top(|ui| {
                ui.add_space(4.0);
                ui.label(RichText::new("•").size(12.0).color(pal.accent));
                ui.label(RichText::new(item.trim()).size(12.0).color(pal.ink));
            });
        } else {
            ui.label(RichText::new(s).size(12.0).color(pal.muted));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::updater::ReleaseAsset;

    fn temp_workspace(tag: &str) -> (std::path::PathBuf, Workspace) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("pipecraft-update-dlg-{tag}-{nanos}"));
        let ws = Workspace::open(&dir).expect("open temp workspace");
        (dir, ws)
    }

    fn sample_release(version: &str) -> ReleaseInfo {
        ReleaseInfo {
            tag_name: format!("v{version}"),
            version: version.to_string(),
            name: format!("PipeCraft Studio {version}"),
            notes: "## What's New\n- Faster pipeline execution\n* Improved TLS handling\nFull changelog online."
                .into(),
            html_url: format!(
                "https://github.com/hstpark/PipeCraft-Rust/releases/tag/v{version}"
            ),
            published_at: Some("2026-12-27T10:00:00Z".into()),
            installer_asset: Some(ReleaseAsset {
                name: format!("pipecraft-studio-setup-{version}.exe"),
                size: 18 * 1024 * 1024,
                download_url: format!(
                    "https://github.com/hstpark/PipeCraft-Rust/releases/download/v{version}/pipecraft-studio-setup-{version}.exe"
                ),
                sha256: Some("a".repeat(64)),
            }),
            checksums_asset: None,
            all_assets: Vec::new(),
        }
    }

    fn inject_check_result(
        state: &mut UpdateDialogState,
        res: Result<UpdateCheckResult, String>,
        is_startup: bool,
        user_initiated: bool,
    ) {
        let (tx, rx) = mpsc::channel();
        tx.send(res).unwrap();
        state.checking = true;
        state.check_is_startup = is_startup;
        state.check_user_initiated = user_initiated;
        state.check_rx = Some(rx);
    }

    #[test]
    fn auto_popup_triggers_once_for_newer_unskipped_version() {
        let (dir, ws) = temp_workspace("auto-popup");
        let mut state = UpdateDialogState::new(&ws);
        assert!(!state.open);

        inject_check_result(
            &mut state,
            Ok(UpdateCheckResult::UpdateAvailable {
                current_version: CURRENT_VERSION.into(),
                release: sample_release("9.9.0"),
            }),
            true,
            false,
        );
        let _ = state.poll_events(&ws);
        assert!(state.open, "first startup detection should open dialog");
        assert!(state.auto_prompted);

        // User dismisses dialog; subsequent startup check must not re-open it.
        state.open = false;
        inject_check_result(
            &mut state,
            Ok(UpdateCheckResult::UpdateAvailable {
                current_version: CURRENT_VERSION.into(),
                release: sample_release("9.9.0"),
            }),
            true,
            false,
        );
        let _ = state.poll_events(&ws);
        assert!(!state.open, "auto popup must only fire once per session");

        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_popup_suppressed_for_skipped_version_and_persists() {
        let (dir, ws) = temp_workspace("skipped");
        let mut state = UpdateDialogState::new(&ws);
        state.skip_version_for_test(&ws, "9.9.0").expect("skip save");

        let reloaded_prefs = load_update_prefs(&ws);
        assert_eq!(reloaded_prefs.skipped_version, "9.9.0");

        let mut state2 = UpdateDialogState::new(&ws);
        inject_check_result(
            &mut state2,
            Ok(UpdateCheckResult::UpdateAvailable {
                current_version: CURRENT_VERSION.into(),
                release: sample_release("9.9.0"),
            }),
            true,
            false,
        );
        let _ = state2.poll_events(&ws);
        assert!(!state2.open, "skipped version must not auto-open");
        assert_eq!(state2.has_available_update(), Some("9.9.0"));

        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_popup_suppressed_when_up_to_date() {
        let (dir, ws) = temp_workspace("uptodate");
        let mut state = UpdateDialogState::new(&ws);
        inject_check_result(
            &mut state,
            Ok(UpdateCheckResult::UpToDate {
                current_version: CURRENT_VERSION.into(),
                latest_version: CURRENT_VERSION.into(),
                release: sample_release(CURRENT_VERSION),
            }),
            true,
            false,
        );
        let _ = state.poll_events(&ws);
        assert!(!state.open);
        assert!(state.has_available_update().is_none());

        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_cleanly_in_light_and_dark_mode() {
        let (dir, ws_raw) = temp_workspace("render");
        let ws = Arc::new(ws_raw);
        for dark in [false, true] {
            let ctx = egui::Context::default();
            crate::theme::apply_studio_visuals(&ctx, dark);
            let pal = Palette::for_mode(dark);
            let mut state = UpdateDialogState::new(&ws);
            state.seed_available_update_for_test(sample_release("1.2.3"));
            state.open = true;

            for _ in 0..2 {
                let raw = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(1024.0, 768.0),
                    )),
                    ..Default::default()
                };
                let _ = ctx.run(raw, |ctx| {
                    let _ = state.show(ctx, &ws, None, true, &pal);
                });
            }
        }

        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_install_waits_when_project_is_dirty() {
        let (dir, ws_raw) = temp_workspace("dirty-auto-install");
        let ws = Arc::new(ws_raw);
        let ctx = egui::Context::default();
        crate::theme::apply_studio_visuals(&ctx, false);
        let pal = Palette::for_mode(false);
        let mut state = UpdateDialogState::new(&ws);
        state.seed_available_update_for_test(sample_release("1.2.3"));
        state.open = true;
        state.auto_install_pending = true;
        state.downloaded = Some(DownloadedInstaller {
            path: dir.join("PipeCraft-Studio-Setup-1.2.3-x64.exe"),
            sha256: "a".repeat(64),
            size: 1024,
        });

        let mut evt = UpdateDialogEvent::default();
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(1024.0, 768.0),
            )),
            ..Default::default()
        };
        let _ = ctx.run(raw, |ctx| {
            evt = state.show(ctx, &ws, None, true, &pal);
        });

        assert!(!evt.request_close_app);
        assert!(state.open);
        assert!(!state.auto_install_pending);
        assert!(state.downloaded.is_some());
        assert!(state
            .last_status
            .as_deref()
            .is_some_and(|s| s.contains("Save your project")));

        drop(ws);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

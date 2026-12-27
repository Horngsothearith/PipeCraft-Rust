use crate::theme::{self, Palette};
use eframe::egui::{self, RichText, Rounding, Stroke, Vec2};
use pipecraft_core::error::CancelFlag;
use pipecraft_core::git::{self, GitStatusInfo};
use pipecraft_core::workspace::Workspace;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

struct PendingGitOp {
    cancel: CancelFlag,
    rx: Receiver<(Result<String, String>, Option<GitStatusInfo>)>,
}

pub struct GitDialogState {
    pub open: bool,
    pub status: GitStatusInfo,
    pub init_branch: String,
    pub init_remote: String,
    pub setup_feedback: String,
    pub remote_box: String,
    pub author_name: String,
    pub author_email: String,
    pub commit_message: String,
    pub output_text: String,
    pub output_is_error: bool,
    pub show_new_branch: bool,
    pub new_branch_name: String,
    pub new_branch_error: Option<String>,
    pending: Option<PendingGitOp>,
}

impl Default for GitDialogState {
    fn default() -> Self {
        Self {
            open: false,
            status: GitStatusInfo::default(),
            init_branch: "main".into(),
            init_remote: String::new(),
            setup_feedback: String::new(),
            remote_box: String::new(),
            author_name: String::new(),
            author_email: String::new(),
            commit_message: String::new(),
            output_text: String::new(),
            output_is_error: false,
            show_new_branch: false,
            new_branch_name: String::new(),
            new_branch_error: None,
            pending: None,
        }
    }
}

impl GitDialogState {
    pub fn open_dialog(&mut self, ctx: &egui::Context, workspace: &Arc<Workspace>) {
        self.open = true;
        self.setup_feedback.clear();
        self.show_new_branch = false;
        self.new_branch_error = None;
        self.run_op(ctx, workspace, |_ws, _c| Ok(String::new()));
    }

    pub fn cancel(&mut self) {
        if let Some(ref p) = self.pending {
            p.cancel.cancel();
        }
        self.pending = None;
    }

    fn apply_status(&mut self, st: GitStatusInfo) {
        self.remote_box = st.remote_url.clone();
        if self.author_name.trim().is_empty() {
            self.author_name = st.user_name.clone();
        }
        if self.author_email.trim().is_empty() {
            self.author_email = st.user_email.clone();
        }
        self.status = st;
    }

    fn run_op<F>(&mut self, ctx: &egui::Context, workspace: &Arc<Workspace>, work: F)
    where
        F: FnOnce(&Workspace, &CancelFlag) -> Result<String, String> + Send + 'static,
    {
        if self.pending.is_some() {
            return;
        }
        let cancel = CancelFlag::new();
        let cancel_bg = cancel.clone();
        let ws = workspace.clone();
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = work(&ws, &cancel_bg);
            let latest = git::inspect(&ws, &CancelFlag::new()).ok();
            let _ = tx.send((res, latest));
            egui_ctx.request_repaint();
        });
        self.pending = Some(PendingGitOp { cancel, rx });
    }

    pub fn show(&mut self, ctx: &egui::Context, workspace: &Arc<Workspace>, pal: &Palette) -> bool {
        if !self.open {
            return false;
        }

        if let Some(ref p) = self.pending {
            if let Ok((res, latest)) = p.rx.try_recv() {
                self.pending = None;
                let was_setup = !self.status.initialized;
                if let Some(st) = latest {
                    self.apply_status(st);
                }
                match res {
                    Ok(msg) => {
                        if !msg.trim().is_empty() {
                            self.output_text = msg;
                            self.output_is_error = false;
                        }
                        self.setup_feedback.clear();
                    }
                    Err(err) => {
                        if was_setup && !self.status.initialized {
                            self.setup_feedback = err;
                        } else {
                            self.output_text = err;
                            self.output_is_error = true;
                        }
                    }
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
        }

        let working = self.pending.is_some();
        let mut open = self.open;
        let mut close_clicked = false;
        let mut action: Option<GitAction> = None;

        let screen = ctx.screen_rect();
        let max_w = (screen.width() - 48.0).max(560.0);
        let max_h = (screen.height() - 48.0).max(420.0);
        let def_w = 860.0_f32.min(max_w);
        let def_h = 600.0_f32.min(max_h);
        let def_pos = egui::Pos2::new(
            screen.center().x - def_w * 0.5,
            screen.center().y - def_h * 0.5,
        );

        egui::Window::new("Git repository  ·  PipeCraft Studio")
            .id(egui::Id::new("pipecraft_git_dialog_window"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .constrain(true)
            .default_pos(def_pos)
            .default_size(Vec2::new(def_w, def_h))
            .min_size(Vec2::new(660.0_f32.min(max_w), 460.0_f32.min(max_h)))
            .max_size(Vec2::new(max_w, max_h))
            .show(ctx, |ui| {
                egui::TopBottomPanel::top("git_dialog_header")
                    .frame(egui::Frame::none().inner_margin(egui::Margin {
                        left: 0.0,
                        right: 0.0,
                        top: 0.0,
                        bottom: 8.0,
                    }))
                    .show_separator_line(true)
                    .show_inside(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Workspace Git repository")
                                        .size(17.0)
                                        .strong()
                                        .color(pal.ink),
                                );
                                ui.label(
                                    RichText::new(workspace.root.display().to_string())
                                        .size(11.5)
                                        .color(pal.muted),
                                );
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .add_enabled(!working, pal.secondary_button("Refresh"))
                                    .clicked()
                                {
                                    action = Some(GitAction::Refresh);
                                }
                                if working {
                                    ui.spinner();
                                }
                            });
                        });
                    });

                egui::TopBottomPanel::bottom("git_dialog_footer")
                    .frame(egui::Frame::none().inner_margin(egui::Margin {
                        left: 0.0,
                        right: 0.0,
                        top: 8.0,
                        bottom: 0.0,
                    }))
                    .show_separator_line(true)
                    .show_inside(ui, |ui| {
                        ui.horizontal(|ui| {
                            if self.status.initialized {
                                let has_remote = !self.status.remote_url.trim().is_empty()
                                    || !self.remote_box.trim().is_empty();
                                if ui
                                    .add_enabled(
                                        !working && has_remote,
                                        pal.secondary_button("Pull"),
                                    )
                                    .clicked()
                                {
                                    action = Some(GitAction::Pull);
                                }
                                if ui
                                    .add_enabled(
                                        !working && has_remote && !self.status.history.is_empty(),
                                        pal.secondary_button("Push"),
                                    )
                                    .clicked()
                                {
                                    action = Some(GitAction::Push);
                                }
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.add(pal.secondary_button("Close")).clicked() {
                                    close_clicked = true;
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
                        if !self.status.git_available {
                            pal.error_callout(
                                ui,
                                "Git was not found on this computer. Install Git for Windows and reopen this window.",
                            );
                        } else if !self.status.initialized {
                            egui::ScrollArea::vertical()
                                .id_salt("git_init_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    pal.card_frame().show(ui, |ui| {
                                        ui.set_max_width(560.0);
                                        ui.label(
                                            RichText::new("Initialize a Git repository for this workspace")
                                                .size(15.0)
                                                .strong()
                                                .color(pal.ink),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new("Track your saved jobs, contexts, and inputs with Git so you can commit and push when your work is done. PipeCraft Studio automatically creates a .gitignore that excludes .session, Output/, Connections/ (credentials), and temporary files.")
                                                .size(12.0)
                                                .color(pal.muted),
                                        );
                                        ui.add_space(12.0);
                                        ui.label(RichText::new("Initial branch name").size(12.0).strong());
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.init_branch)
                                                .desired_width(ui.available_width()),
                                        );
                                        ui.add_space(8.0);
                                        ui.label(
                                            RichText::new("Remote origin URL (optional — you can add this later)")
                                                .size(12.0)
                                                .strong(),
                                        );
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.init_remote)
                                                .hint_text("https://github.com/user/repo.git")
                                                .desired_width(ui.available_width()),
                                        );
                                        if !self.setup_feedback.is_empty() {
                                            ui.add_space(6.0);
                                            pal.error_callout(ui, &self.setup_feedback);
                                        }
                                        ui.add_space(12.0);
                                        if ui
                                            .add_enabled(
                                                !working,
                                                pal.primary_button("Initialize Git repository")
                                                    .min_size(Vec2::new(186.0, 32.0)),
                                            )
                                            .clicked()
                                        {
                                            action = Some(GitAction::Init);
                                        }
                                    });
                                });
                        } else {
                            egui::TopBottomPanel::top("git_branch_card")
                                .frame(egui::Frame::none().inner_margin(egui::Margin {
                                    left: 0.0,
                                    right: 0.0,
                                    top: 0.0,
                                    bottom: 10.0,
                                }))
                                .show_separator_line(false)
                                .show_inside(ui, |ui| {
                                    pal.card_frame().show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new("Branch").size(12.0).strong());
                                            let current_branch = self.status.branch.clone();
                                            let mut chosen_branch = current_branch.clone();
                                            egui::ComboBox::from_id_salt("git_branch_combo")
                                                .selected_text(&current_branch)
                                                .width(160.0)
                                                .show_ui(ui, |ui| {
                                                    for b in &self.status.branches {
                                                        ui.selectable_value(&mut chosen_branch, b.clone(), b);
                                                    }
                                                });
                                            if chosen_branch != current_branch && !working {
                                                action = Some(GitAction::SwitchBranch(chosen_branch));
                                            }
                                            if ui
                                                .add_enabled(!working, pal.secondary_button("+ New branch"))
                                                .clicked()
                                            {
                                                self.show_new_branch = !self.show_new_branch;
                                                self.new_branch_name.clear();
                                                self.new_branch_error = None;
                                            }

                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                let count = self.status.changes.len();
                                                let mut sync = if count == 0 {
                                                    "Clean".to_string()
                                                } else if count == 1 {
                                                    "1 change".to_string()
                                                } else {
                                                    format!("{} changes", count)
                                                };
                                                if self.status.ahead > 0 {
                                                    sync.push_str(&format!("  ·  {} ahead", self.status.ahead));
                                                }
                                                if self.status.behind > 0 {
                                                    sync.push_str(&format!("  ·  {} behind", self.status.behind));
                                                }
                                                if self.status.remote_url.trim().is_empty() {
                                                    sync.push_str("  ·  No remote");
                                                }
                                                let (bg, fg) = if count > 0 {
                                                    (pal.amber_bg, pal.amber_fg)
                                                } else {
                                                    (pal.green_bg, pal.green_fg)
                                                };
                                                theme::pill_badge(ui, &sync, bg, fg);
                                            });
                                        });

                                        if self.show_new_branch {
                                            ui.add_space(6.0);
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new("New branch:").size(12.0));
                                                ui.add(
                                                    egui::TextEdit::singleline(&mut self.new_branch_name)
                                                        .hint_text("feature/sales-job")
                                                        .desired_width(220.0),
                                                );
                                                if ui
                                                    .add_enabled(!working, pal.primary_button("Create"))
                                                    .clicked()
                                                {
                                                    match git::validate_branch(&self.new_branch_name) {
                                                        Ok(()) => {
                                                            let b = self.new_branch_name.trim().to_string();
                                                            self.show_new_branch = false;
                                                            self.new_branch_error = None;
                                                            action = Some(GitAction::CreateBranch(b));
                                                        }
                                                        Err(e) => {
                                                            self.new_branch_error = Some(e.to_string());
                                                        }
                                                    }
                                                }
                                                if ui.add(pal.secondary_button("Cancel")).clicked() {
                                                    self.show_new_branch = false;
                                                }
                                            });
                                            if let Some(ref err) = self.new_branch_error {
                                                pal.error_callout(ui, err);
                                            }
                                        }

                                        ui.add_space(8.0);
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new("Remote (origin)").size(12.0).strong());
                                            ui.add(
                                                egui::TextEdit::singleline(&mut self.remote_box)
                                                    .hint_text("https://github.com/user/repo.git")
                                                    .desired_width((ui.available_width() - 108.0).max(160.0)),
                                            );
                                            if ui
                                                .add_enabled(!working, pal.secondary_button("Save remote"))
                                                .clicked()
                                            {
                                                action = Some(GitAction::SaveRemote);
                                            }
                                        });
                                    });
                                });

                            let missing_identity = self.status.user_name.trim().is_empty()
                                || self.status.user_email.trim().is_empty();
                            let has_changes = !self.status.changes.is_empty();
                            let has_remote = !self.status.remote_url.trim().is_empty()
                                || !self.remote_box.trim().is_empty();
                            let half_w = (ui.available_width() * 0.5).max(220.0);

                            egui::SidePanel::left("git_changes_col")
                                .resizable(false)
                                .exact_width(half_w)
                                .frame(egui::Frame::none().inner_margin(egui::Margin {
                                    left: 0.0,
                                    right: 8.0,
                                    top: 0.0,
                                    bottom: 0.0,
                                }))
                                .show_separator_line(false)
                                .show_inside(ui, |ui| {
                                    egui::TopBottomPanel::top("git_changes_hdr")
                                        .frame(egui::Frame::none().inner_margin(egui::Margin {
                                            left: 0.0,
                                            right: 0.0,
                                            top: 0.0,
                                            bottom: 4.0,
                                        }))
                                        .show_separator_line(false)
                                        .show_inside(ui, |ui| {
                                            pal.section_heading(
                                                ui,
                                                "WORKSPACE CHANGES",
                                                Some(self.status.changes.len()),
                                            );
                                        });

                                    egui::TopBottomPanel::bottom("git_commit_box")
                                        .frame(egui::Frame::none().inner_margin(egui::Margin {
                                            left: 0.0,
                                            right: 0.0,
                                            top: 8.0,
                                            bottom: 0.0,
                                        }))
                                        .show_separator_line(false)
                                        .show_inside(ui, |ui| {
                                            if missing_identity {
                                                ui.columns(2, |ic| {
                                                    ic[0].label(
                                                        RichText::new("Author name")
                                                            .size(11.0)
                                                            .strong()
                                                            .color(pal.muted),
                                                    );
                                                    ic[0].add(
                                                        egui::TextEdit::singleline(&mut self.author_name)
                                                            .desired_width(ic[0].available_width()),
                                                    );
                                                    ic[1].label(
                                                        RichText::new("Author email")
                                                            .size(11.0)
                                                            .strong()
                                                            .color(pal.muted),
                                                    );
                                                    ic[1].add(
                                                        egui::TextEdit::singleline(&mut self.author_email)
                                                            .desired_width(ic[1].available_width()),
                                                    );
                                                });
                                                ui.add_space(6.0);
                                            }

                                            ui.label(RichText::new("Commit message").size(12.0).strong());
                                            let msg_resp = ui.add(
                                                egui::TextEdit::singleline(&mut self.commit_message)
                                                    .hint_text("Describe your job changes…")
                                                    .desired_width(ui.available_width()),
                                            );
                                            if msg_resp.lost_focus()
                                                && ui.input(|i| {
                                                    i.key_pressed(egui::Key::Enter)
                                                        && !i.events.iter().any(|e| {
                                                            matches!(e, egui::Event::Ime(_))
                                                        })
                                                })
                                                && !working
                                                && has_changes
                                                && !self.commit_message.trim().is_empty()
                                            {
                                                action = Some(GitAction::Commit);
                                            }
                                            ui.label(
                                                RichText::new(
                                                    ".gitignore excludes .session, Output/, Connections/ and *.tmp.",
                                                )
                                                .size(11.0)
                                                .color(pal.muted),
                                            );
                                            ui.add_space(6.0);
                                            ui.horizontal(|ui| {
                                                if ui
                                                    .add_enabled(
                                                        !working && has_changes,
                                                        pal.secondary_button("Commit"),
                                                    )
                                                    .clicked()
                                                {
                                                    action = Some(GitAction::Commit);
                                                }
                                                if ui
                                                    .add_enabled(
                                                        !working && has_changes && has_remote,
                                                        pal.primary_button("Commit & Push"),
                                                    )
                                                    .clicked()
                                                {
                                                    action = Some(GitAction::CommitPush);
                                                }
                                            });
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
                                                .id_salt("git_changes_scroll")
                                                .auto_shrink([false, false])
                                                .show(ui, |ui| {
                                                    if self.status.changes.is_empty() {
                                                        ui.label(
                                                            RichText::new(
                                                                "No uncommitted changes in this workspace.",
                                                            )
                                                            .size(12.0)
                                                            .color(pal.muted),
                                                        );
                                                    } else {
                                                        for ch in &self.status.changes {
                                                            let (bg, fg) = if ch.code.contains('?')
                                                                || ch.code.contains('A')
                                                            {
                                                                (pal.green_bg, pal.green_fg)
                                                            } else if ch.code.contains('D') {
                                                                (pal.red_soft_bg, pal.red_fg)
                                                            } else {
                                                                (pal.amber_bg, pal.amber_fg)
                                                            };
                                                            ui.horizontal(|ui| {
                                                                theme::pill_badge(ui, &ch.code, bg, fg);
                                                                ui.label(
                                                                    RichText::new(&ch.path)
                                                                        .size(12.0)
                                                                        .color(pal.ink),
                                                                );
                                                            });
                                                        }
                                                    }
                                                });
                                        });
                                });

                            egui::CentralPanel::default()
                                .frame(egui::Frame::none().inner_margin(egui::Margin {
                                    left: 4.0,
                                    right: 0.0,
                                    top: 0.0,
                                    bottom: 0.0,
                                }))
                                .show_inside(ui, |ui| {
                                    let out_h = (ui.available_height() * 0.36).clamp(90.0, 180.0);
                                    egui::TopBottomPanel::top("git_hist_hdr")
                                        .frame(egui::Frame::none().inner_margin(egui::Margin {
                                            left: 0.0,
                                            right: 0.0,
                                            top: 0.0,
                                            bottom: 4.0,
                                        }))
                                        .show_separator_line(false)
                                        .show_inside(ui, |ui| {
                                            pal.section_heading(
                                                ui,
                                                "RECENT COMMITS",
                                                Some(self.status.history.len()),
                                            );
                                        });

                                    egui::TopBottomPanel::bottom("git_output_pane")
                                        .exact_height(out_h)
                                        .frame(egui::Frame::none().inner_margin(egui::Margin {
                                            left: 0.0,
                                            right: 0.0,
                                            top: 8.0,
                                            bottom: 0.0,
                                        }))
                                        .show_separator_line(false)
                                        .show_inside(ui, |ui| {
                                            egui::TopBottomPanel::top("git_output_hdr")
                                                .frame(egui::Frame::none().inner_margin(
                                                    egui::Margin {
                                                        left: 0.0,
                                                        right: 0.0,
                                                        top: 0.0,
                                                        bottom: 4.0,
                                                    },
                                                ))
                                                .show_separator_line(false)
                                                .show_inside(ui, |ui| {
                                                    pal.section_heading(ui, "GIT OUTPUT", None);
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
                                                        .id_salt("git_output_scroll")
                                                        .auto_shrink([false, false])
                                                        .show(ui, |ui| {
                                                            let col = if self.output_is_error {
                                                                pal.red_fg
                                                            } else {
                                                                pal.ink
                                                            };
                                                            ui.label(
                                                                RichText::new(&self.output_text)
                                                                    .monospace()
                                                                    .size(11.5)
                                                                    .color(col),
                                                            );
                                                        });
                                                });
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
                                                .id_salt("git_history_scroll")
                                                .auto_shrink([false, false])
                                                .show(ui, |ui| {
                                                    if self.status.history.is_empty() {
                                                        ui.label(
                                                            RichText::new("No commits yet. Write a commit message and click Commit.")
                                                                .size(12.0)
                                                                .color(pal.muted),
                                                        );
                                                    } else {
                                                        for item in &self.status.history {
                                                            ui.label(
                                                                RichText::new(&item.message)
                                                                    .size(12.0)
                                                                    .strong()
                                                                    .color(pal.ink),
                                                            );
                                                            ui.label(
                                                                RichText::new(format!(
                                                                    "{}  ·  {}  ·  {}",
                                                                    item.hash, item.date, item.author
                                                                ))
                                                                .size(11.0)
                                                                .color(pal.muted),
                                                            );
                                                            ui.add_space(4.0);
                                                        }
                                                    }
                                                });
                                        });
                                });
                        }
                    });
            });

        if let Some(act) = action {
            match act {
                GitAction::Refresh => {
                    self.run_op(ctx, workspace, |_ws, _c| Ok("Status refreshed.".into()));
                }
                GitAction::Init => {
                    let b = self.init_branch.clone();
                    let r = self.init_remote.clone();
                    self.run_op(ctx, workspace, move |ws, c| {
                        git::initialize(ws, &b, &r, c).map_err(|e| e.to_string())
                    });
                }
                GitAction::SaveRemote => {
                    let u = self.remote_box.clone();
                    self.run_op(ctx, workspace, move |ws, c| {
                        git::set_remote(ws, &u, c).map_err(|e| e.to_string())
                    });
                }
                GitAction::SwitchBranch(b) => {
                    self.run_op(ctx, workspace, move |ws, c| {
                        git::switch_or_create_branch(ws, &b, false, c).map_err(|e| e.to_string())
                    });
                }
                GitAction::CreateBranch(b) => {
                    self.run_op(ctx, workspace, move |ws, c| {
                        git::switch_or_create_branch(ws, &b, true, c).map_err(|e| e.to_string())
                    });
                }
                GitAction::Commit => {
                    let msg = self.commit_message.clone();
                    let an = self.author_name.clone();
                    let ae = self.author_email.clone();
                    self.commit_message.clear();
                    self.run_op(ctx, workspace, move |ws, c| {
                        git::commit_all(ws, &msg, Some(&an), Some(&ae), c)
                            .map_err(|e| e.to_string())
                    });
                }
                GitAction::CommitPush => {
                    let msg = self.commit_message.clone();
                    let an = self.author_name.clone();
                    let ae = self.author_email.clone();
                    let url = self.remote_box.clone();
                    self.commit_message.clear();
                    self.run_op(ctx, workspace, move |ws, c| {
                        if !url.trim().is_empty() {
                            git::set_remote(ws, &url, c).map_err(|e| e.to_string())?;
                        }
                        let co = git::commit_all(ws, &msg, Some(&an), Some(&ae), c)
                            .map_err(|e| e.to_string())?;
                        let pu = git::push(ws, c).map_err(|e| e.to_string())?;
                        Ok(format!("{}\n\n{}", co, pu))
                    });
                }
                GitAction::Push => {
                    let url = self.remote_box.clone();
                    self.run_op(ctx, workspace, move |ws, c| {
                        if !url.trim().is_empty() {
                            git::set_remote(ws, &url, c).map_err(|e| e.to_string())?;
                        }
                        git::push(ws, c).map_err(|e| e.to_string())
                    });
                }
                GitAction::Pull => {
                    let url = self.remote_box.clone();
                    self.run_op(ctx, workspace, move |ws, c| {
                        if !url.trim().is_empty() {
                            git::set_remote(ws, &url, c).map_err(|e| e.to_string())?;
                        }
                        git::pull(ws, c).map_err(|e| e.to_string())
                    });
                }
            }
        }

        if !open || close_clicked {
            self.open = false;
            self.cancel();
            return true;
        }
        false
    }
}

enum GitAction {
    Refresh,
    Init,
    SaveRemote,
    SwitchBranch(String),
    CreateBranch(String),
    Commit,
    CommitPush,
    Push,
    Pull,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Palette;

    #[test]
    fn git_dialog_does_not_auto_grow_to_full_screen() {
        let tmp = std::env::temp_dir().join(format!(
            "pipecraft_git_dialog_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let ws = Arc::new(Workspace::open(&tmp).unwrap());
        let mut dlg = GitDialogState::default();
        dlg.open = true;
        dlg.status.git_available = true;
        dlg.status.initialized = true;
        dlg.status.branch = "main".into();
        dlg.status.branches = vec!["main".into()];

        let ctx = egui::Context::default();
        crate::theme::apply_studio_visuals(&ctx, false);
        let pal = Palette::light();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(1440.0, 900.0));
        let win_id = egui::Id::new("pipecraft_git_dialog_window");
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
        let r5 = rect_frame5.expect("git dialog rect at frame 5");
        let r25 = rect_frame25.expect("git dialog rect at frame 25");
        assert!(
            r25.width() < 960.0 && r25.height() < 720.0,
            "git dialog expanded unexpectedly: {:?} (frame 5: {:?})",
            r25,
            r5
        );
        assert!(
            (r25.width() - r5.width()).abs() < 1.0 && (r25.height() - r5.height()).abs() < 1.0,
            "git dialog kept growing between frame 5 ({:?}) and frame 25 ({:?})",
            r5,
            r25
        );
    }
}

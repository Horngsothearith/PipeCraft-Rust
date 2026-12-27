#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod account_dialog;
mod cloud_sync;
mod db_dialog;
mod flow_builder;
mod git_dialog;
mod publish;
mod publish_dialog;
mod theme;
mod update_dialog;
mod updater;

use account_dialog::{AccountDialogEvent, AccountDialogState, StudioAccessMode};
use ahash::AHashSet;
use db_dialog::DbDialogState;
use eframe::egui::{self, Color32, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use flow_builder::{change_caption, change_choices, insert_choices, FlowBuilderState, WelcomeAction};
use git_dialog::GitDialogState;
use publish_dialog::PublishDialogState;
use pipecraft_core::context;
use pipecraft_core::engine::{run_project_with_progress, RunEvent, RunResult};
use pipecraft_core::error::CancelFlag;
use pipecraft_core::extra::{self, MAP_HELP};
use pipecraft_core::finder;
use pipecraft_core::git;
use pipecraft_core::graph::{ExecutionGraph, Link};
use pipecraft_core::project::{component_by_id, ComponentDef, Project, Step, COMPONENTS, MAX_STEPS};
use pipecraft_core::table::{Snapshot, Table};
use pipecraft_core::workspace::{check_name, Workspace};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};
use theme::Palette;

const NODE_W: f32 = 228.0;
const NODE_H: f32 = 88.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftTab {
    Palette,
    Repository,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResultTab {
    Data,
    Rejects,
    Schema,
    Log,
}

struct WireDrag {
    from_idx: usize,
    reject: bool,
}

enum RunMsg {
    Event(RunEvent),
    Done(RunResult),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum StepRunPhase {
    #[default]
    Idle,
    Running,
    Done,
    Failed,
    Canceled,
}

#[derive(Clone, Debug, Default)]
struct StepTelemetry {
    phase: StepRunPhase,
    live_rows: usize,
    live_total: Option<usize>,
    started_at: Option<Instant>,
    elapsed_us: Option<u128>,
    rows_per_sec: Option<f64>,
}

impl StepTelemetry {
    fn current_elapsed_us(&self) -> Option<u128> {
        if self.phase == StepRunPhase::Running {
            self.started_at.map(|st| st.elapsed().as_micros())
        } else {
            self.elapsed_us
        }
    }
}

struct PendingRun {
    seq: u64,
    export: bool,
    manual: bool,
    cancel: CancelFlag,
    rx: Receiver<RunMsg>,
}

enum ComponentPickerMode {
    ChangeStep(usize),
    InsertOnLink(usize),
}

struct ComponentPickerState {
    mode: ComponentPickerMode,
    title: String,
    hint: String,
    choices: Vec<&'static ComponentDef>,
    selected_idx: usize,
}

enum PromptKind {
    RenameStep(usize),
    RenameLink(usize),
    SaveContext,
}

struct PromptModalState {
    kind: PromptKind,
    title: String,
    hint: String,
    value: String,
    error: Option<String>,
}

enum LeaveAction {
    NewProject,
    OpenProject(String),
    SalesExample,
    BranchExample,
}

struct Toast {
    message: String,
    is_error: bool,
    until: Instant,
}

struct PipeCraftApp {
    workspace: Arc<Workspace>,
    dark_mode: bool,
    project: Project,
    saved_name: Option<String>,
    dirty: bool,
    undo_stack: Vec<(Project, Option<usize>)>,
    redo_stack: Vec<(Project, Option<usize>)>,
    edit_undo_unit: Option<(usize, usize)>,
    selected: Option<usize>,
    clipboard_node: Option<Step>,

    // Sidebar
    left_tab: LeftTab,
    palette_query: String,
    only_favorites: bool,
    favorites: AHashSet<String>,
    saved_references: AHashSet<String>,
    focus_search_next: bool,
    armed_component: Option<&'static ComponentDef>,
    palette_drag: Option<&'static ComponentDef>,
    input_files: Vec<String>,
    saved_projects: Vec<String>,
    saved_contexts: Vec<String>,
    saved_connections: Vec<String>,
    is_git_repo: bool,

    // Canvas camera & interaction
    pan: Vec2,
    zoom: f32,
    last_canvas_size: Vec2,
    fit_on_next_frame: bool,
    wire_drag: Option<WireDrag>,
    flow_builder: FlowBuilderState,

    // Execution & preview
    run_seq: u64,
    active_run: Option<PendingRun>,
    run_started_at: Option<Instant>,
    preview_due: Option<Instant>,
    last_elapsed_us: Option<u128>,
    last_run_rows: Option<usize>,
    frames: Vec<Option<Snapshot>>,
    rejected: ahash::AHashMap<String, Snapshot>,
    step_telemetry: Vec<StepTelemetry>,
    flow_pulse_until: Option<Instant>,
    last_error: Option<String>,
    failed_index: isize,
    run_log: String,
    status_text: String,
    status_error: bool,
    toast: Option<Toast>,
    result_tab: ResultTab,
    preview_expanded: bool,
    preview_filter: String,

    // Dialogs & modals
    db_dialog: DbDialogState,
    git_dialog: GitDialogState,
    publish_dialog: PublishDialogState,
    account_dialog: AccountDialogState,
    did_auto_restore: bool,
    update_dialog: update_dialog::UpdateDialogState,
    did_auto_check_updates: bool,

    show_finder: bool,
    finder_query: String,
    finder_family: String,
    finder_only_local: bool,
    finder_only_saved: bool,
    finder_selected_name: Option<String>,

    show_context: bool,
    context_draft: String,
    context_error: Option<String>,
    context_load_pick: String,

    show_open_project: bool,
    open_project_selected: Option<String>,

    show_save_as: bool,
    save_as_name: String,
    save_as_error: Option<String>,

    show_folders: bool,

    show_map_editor: Option<usize>,
    map_draft: String,
    map_preview: Option<Result<Snapshot, String>>,
    map_help_open: bool,

    component_picker: Option<ComponentPickerState>,
    prompt_modal: Option<PromptModalState>,
    pending_leave: Option<LeaveAction>,
    last_window_title: String,
}

fn read_theme_pref(workspace: &Workspace) -> bool {
    let path = workspace.root.join(".ui-theme");
    std::fs::read_to_string(path)
        .map(|s| s.trim().eq_ignore_ascii_case("dark"))
        .unwrap_or(false)
}

fn write_theme_pref(workspace: &Workspace, dark: bool) {
    let path = workspace.root.join(".ui-theme");
    let _ = std::fs::write(path, if dark { "dark\n" } else { "light\n" });
}

impl PipeCraftApp {
    fn new(workspace: Workspace, dark_mode: bool) -> Self {
        let favorites = workspace.read_saved();
        let saved_references = workspace.read_saved_references();
        let input_files = workspace.list_inputs(&[]).unwrap_or_default();
        let saved_projects = workspace.list_projects().unwrap_or_default();
        let saved_contexts = workspace.list_contexts().unwrap_or_default();
        let saved_connections = workspace.list_connections().unwrap_or_default();
        let is_git_repo = git::is_repository(&workspace.root);
        let account_dialog = AccountDialogState::new(&workspace);
        let update_dialog = update_dialog::UpdateDialogState::new(&workspace);
        Self {
            workspace: Arc::new(workspace),
            dark_mode,
            project: Project::default(),
            saved_name: None,
            dirty: false,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            edit_undo_unit: None,
            selected: None,
            clipboard_node: None,
            left_tab: LeftTab::Palette,
            palette_query: String::new(),
            only_favorites: false,
            favorites,
            saved_references,
            focus_search_next: false,
            armed_component: None,
            palette_drag: None,
            input_files,
            saved_projects,
            saved_contexts,
            saved_connections,
            is_git_repo,
            pan: Vec2::new(24.0, 24.0),
            zoom: 1.0,
            last_canvas_size: Vec2::new(900.0, 480.0),
            fit_on_next_frame: false,
            wire_drag: None,
            flow_builder: FlowBuilderState::default(),
            run_seq: 0,
            active_run: None,
            run_started_at: None,
            preview_due: None,
            last_elapsed_us: None,
            last_run_rows: None,
            frames: Vec::new(),
            rejected: ahash::AHashMap::new(),
            step_telemetry: Vec::new(),
            flow_pulse_until: None,
            last_error: None,
            failed_index: -1,
            run_log: String::new(),
            status_text: "Ready. All project data stays in this workspace.".into(),
            status_error: false,
            toast: None,
            result_tab: ResultTab::Data,
            preview_expanded: false,
            preview_filter: String::new(),
            db_dialog: DbDialogState::default(),
            git_dialog: GitDialogState::default(),
            publish_dialog: PublishDialogState::default(),
            account_dialog,
            did_auto_restore: false,
            update_dialog,
            did_auto_check_updates: false,
            show_finder: false,
            finder_query: String::new(),
            finder_family: "All families".into(),
            finder_only_local: false,
            finder_only_saved: false,
            finder_selected_name: None,
            show_context: false,
            context_draft: String::new(),
            context_error: None,
            context_load_pick: String::new(),
            show_open_project: false,
            open_project_selected: None,
            show_save_as: false,
            save_as_name: String::new(),
            save_as_error: None,
            show_folders: false,
            show_map_editor: None,
            map_draft: String::new(),
            map_preview: None,
            map_help_open: false,
            component_picker: None,
            prompt_modal: None,
            pending_leave: None,
            last_window_title: String::new(),
        }
    }

    fn set_status(&mut self, msg: impl Into<String>, error: bool) {
        self.status_text = msg.into();
        self.status_error = error;
    }

    fn notify(&mut self, msg: impl Into<String>, error: bool) {
        let m = msg.into();
        self.status_text = m.clone();
        self.status_error = error;
        self.toast = Some(Toast {
            message: m,
            is_error: error,
            until: Instant::now() + Duration::from_millis(if error { 3600 } else { 2300 }),
        });
    }

    fn toggle_theme(&mut self, ctx: &egui::Context) {
        self.dark_mode = !self.dark_mode;
        theme::apply_studio_visuals(ctx, self.dark_mode);
        write_theme_pref(&self.workspace, self.dark_mode);
    }

    fn refresh_workspace_lists(&mut self) {
        self.input_files = self.workspace.list_inputs(&[]).unwrap_or_default();
        self.saved_projects = self.workspace.list_projects().unwrap_or_default();
        self.saved_contexts = self.workspace.list_contexts().unwrap_or_default();
        self.saved_connections = self.workspace.list_connections().unwrap_or_default();
        self.is_git_repo = git::is_repository(&self.workspace.root);
    }

    fn request_leave(&mut self, action: LeaveAction) {
        if self.active_run.is_some() {
            return;
        }
        if self.dirty && !self.project.steps.is_empty() {
            self.pending_leave = Some(action);
        } else {
            self.execute_leave(action);
        }
    }

    fn execute_leave(&mut self, action: LeaveAction) {
        match action {
            LeaveAction::NewProject => self.load_project(Project::default(), false, false),
            LeaveAction::OpenProject(name) => self.open_named_project_unchecked(&name),
            LeaveAction::SalesExample => self.load_project(Project::example(), false, true),
            LeaveAction::BranchExample => {
                self.load_project(Project::branching_example(), false, true);
                self.selected = Some(1);
            }
        }
    }

    fn toggle_favorite(&mut self, id: &str, name: &str) {
        let mut next = self.favorites.clone();
        let added = next.insert(id.to_string());
        if !added {
            next.remove(id);
        }
        match self.workspace.write_saved(&next) {
            Ok(()) => {
                self.favorites = next;
                self.notify(
                    format!(
                        "{}{}",
                        name,
                        if added {
                            " saved to favorites."
                        } else {
                            " removed from favorites."
                        }
                    ),
                    false,
                );
            }
            Err(e) => self.notify(e.to_string(), true),
        }
    }

    fn toggle_saved_reference(&mut self, name: &str) {
        let mut next = self.saved_references.clone();
        let added = next.insert(name.to_string());
        if !added {
            next.remove(name);
        }
        match self.workspace.write_saved_references(&next) {
            Ok(()) => {
                self.saved_references = next;
                self.notify(
                    format!(
                        "{}{}",
                        name,
                        if added {
                            " saved."
                        } else {
                            " removed from Saved."
                        }
                    ),
                    false,
                );
            }
            Err(e) => self.notify(e.to_string(), true),
        }
    }

    fn push_undo(&mut self) {
        self.undo_stack.push((self.project.clone(), self.selected));
        if self.undo_stack.len() > 40 {
            self.undo_stack.remove(0);
        }
        self.redo_stack.clear();
        self.dirty = true;
    }

    fn undo(&mut self) {
        if self.active_run.is_some() {
            return;
        }
        if let Some((mut prev, prev_sel)) = self.undo_stack.pop() {
            let was_empty = self.project.steps.is_empty();
            self.redo_stack.push((self.project.clone(), self.selected));
            prev.name = self.project.name.clone();
            self.project = prev;
            self.selected = prev_sel.filter(|&s| s < self.project.steps.len());
            self.edit_undo_unit = None;
            self.armed_component = None;
            self.wire_drag = None;
            self.dirty = true;
            self.queue_preview();
            if was_empty && !self.project.steps.is_empty() {
                self.fit_on_next_frame = true;
            }
        }
    }

    fn redo(&mut self) {
        if self.active_run.is_some() {
            return;
        }
        if let Some((mut next, next_sel)) = self.redo_stack.pop() {
            let was_empty = self.project.steps.is_empty();
            self.undo_stack.push((self.project.clone(), self.selected));
            next.name = self.project.name.clone();
            self.project = next;
            self.selected = next_sel.filter(|&s| s < self.project.steps.len());
            self.edit_undo_unit = None;
            self.armed_component = None;
            self.wire_drag = None;
            self.dirty = true;
            self.queue_preview();
            if was_empty && !self.project.steps.is_empty() {
                self.fit_on_next_frame = true;
            }
        }
    }

    fn load_project(&mut self, mut project: Project, saved: bool, dirty: bool) {
        let _ = project.ensure_graph();
        self.cancel_run();
        self.saved_name = if saved { Some(project.name.clone()) } else { None };
        self.project = project;
        self.dirty = dirty;
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.edit_undo_unit = None;
        self.frames.clear();
        self.rejected.clear();
        self.step_telemetry.clear();
        self.flow_pulse_until = None;
        self.last_error = None;
        self.failed_index = -1;
        self.run_started_at = None;
        self.last_elapsed_us = None;
        self.last_run_rows = None;
        self.run_log.clear();
        self.armed_component = None;
        self.palette_drag = None;
        self.wire_drag = None;
        self.preview_expanded = false;
        self.preview_filter.clear();
        self.selected = self.project.steps.len().checked_sub(1);
        self.ensure_positions();
        if self.project.steps.len() > 1 {
            self.fit_on_next_frame = true;
        }
        if !self.project.steps.is_empty() {
            self.queue_preview();
            if saved {
                self.notify(format!("Opened {}.", self.project.name), false);
            } else {
                self.set_status("Ready. All project data stays in this workspace.", false);
            }
        } else {
            self.set_status("Ready. All project data stays in this workspace.", false);
        }
    }

    fn ensure_positions(&mut self) {
        if self.project.steps.iter().any(|s| s.x < 0.0 || s.y < 0.0) {
            self.auto_arrange();
        }
    }

    fn auto_arrange(&mut self) {
        let n = self.project.steps.len();
        if n == 0 {
            return;
        }
        let mut depth = vec![0usize; n];
        if let Ok(g) = ExecutionGraph::build(&self.project, None) {
            for &idx in &g.order {
                let mut d = 0;
                for inp in &g.nodes[idx].inputs {
                    if let Some(o) = inp {
                        d = d.max(depth[o.source_index] + 1);
                    }
                }
                depth[idx] = d;
            }
        }
        let mut lane_count: ahash::AHashMap<usize, usize> = ahash::AHashMap::new();
        for i in 0..n {
            let col = depth[i];
            let row = *lane_count.entry(col).or_insert(0);
            *lane_count.get_mut(&col).unwrap() += 1;
            self.project.steps[i].x = 56.0 + (col as f64) * 288.0;
            self.project.steps[i].y = 70.0 + (row as f64) * 140.0;
        }
        self.fit_graph();
    }

    fn fit_graph(&mut self) {
        if self.project.steps.is_empty() {
            self.pan = Vec2::new(24.0, 24.0);
            self.zoom = 1.0;
            return;
        }
        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for s in &self.project.steps {
            let x = s.x as f32;
            let y = s.y as f32;
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x + NODE_W);
            max_y = max_y.max(y + NODE_H);
        }
        let content_w = (max_x - min_x).max(NODE_W);
        let content_h = (max_y - min_y).max(NODE_H);
        let pad = 54.0;
        let avail_w = (self.last_canvas_size.x - pad * 2.0).max(200.0);
        let avail_h = (self.last_canvas_size.y - pad * 2.0).max(120.0);
        let z = (avail_w / content_w)
            .min(avail_h / content_h)
            .clamp(0.45, 1.02);
        self.zoom = z;
        let scaled_w = content_w * z;
        let scaled_h = content_h * z;
        self.pan = Vec2::new(
            (self.last_canvas_size.x - scaled_w) * 0.5 - min_x * z,
            (self.last_canvas_size.y - scaled_h) * 0.5 - min_y * z,
        );
    }

    fn new_link(&self, from: &str, to: &str, port: usize, reject: bool) -> Link {
        let prefix = if reject {
            "reject"
        } else if port == 1 {
            "lookup"
        } else {
            "row"
        };
        let mut next = 1usize;
        while self.project.links.iter().any(|l| {
            l.name
                .as_deref()
                .map(|n| n.eq_ignore_ascii_case(&format!("{}{}", prefix, next)))
                .unwrap_or(false)
        }) {
            next += 1;
        }
        let mut link = Link::new(from, to, port, reject);
        link.name = Some(format!("{}{}", prefix, next));
        link
    }

    fn incoming_link(&self, step_key: &str, port: usize) -> Option<(usize, &Link)> {
        self.project
            .links
            .iter()
            .enumerate()
            .find(|(_, l)| l.to == step_key && l.port == port)
    }

    fn add_node(&mut self, mut step: Step, pos: Option<(f64, f64)>, insert_on_link: Option<usize>) {
        if self.active_run.is_some() {
            return;
        }
        if self.project.steps.len() >= MAX_STEPS {
            self.notify("The job has reached its component limit.", true);
            return;
        }
        let Some(def) = component_by_id(&step.id) else { return };
        self.armed_component = None;
        self.palette_drag = None;
        self.wire_drag = None;
        self.preview_expanded = false;
        self.edit_undo_unit = None;
        self.push_undo();

        if let Some(link_idx) = insert_on_link {
            if link_idx < self.project.links.len() && def.input_count() == 1 && !def.is_output() {
                let old_to = self.project.links[link_idx].to.clone();
                let old_port = self.project.links[link_idx].port;
                let from_pos = self
                    .project
                    .steps
                    .iter()
                    .find(|s| s.key == self.project.links[link_idx].from)
                    .map(|s| (s.x, s.y));
                let to_pos = self
                    .project
                    .steps
                    .iter()
                    .find(|s| s.key == old_to)
                    .map(|s| (s.x, s.y));
                let new_key = step.key.clone();
                self.project.links[link_idx].to = new_key.clone();
                self.project.links[link_idx].port = 0;
                let downstream = self.new_link(&new_key, &old_to, old_port, false);
                self.project.links.push(downstream);
                if let (Some((fx, fy)), Some((tx, ty))) = (from_pos, to_pos) {
                    step.x = ((fx + tx) * 0.5).max(12.0);
                    step.y = ((fy + ty) * 0.5).max(12.0);
                }
                let insert_at = self
                    .project
                    .steps
                    .iter()
                    .position(|s| s.key == old_to)
                    .unwrap_or(self.project.steps.len());
                self.project.steps.insert(insert_at, step);
                self.selected = Some(insert_at);
                self.auto_arrange();
                self.queue_preview();
                self.notify(format!("Inserted {} on connection.", def.name), false);
                return;
            }
        }

        let prev_sel = self.selected;
        if let Some((x, y)) = pos {
            step.x = ((x - NODE_W as f64 * 0.5) / 10.0).round().max(0.0) * 10.0;
            step.y = ((y - NODE_H as f64 * 0.5) / 10.0).round().max(0.0) * 10.0;
        } else if let Some(pi) = prev_sel {
            if let Some(prev) = self.project.steps.get(pi) {
                step.x = prev.x + 288.0;
                step.y = prev.y;
            } else {
                step.x = 60.0;
                step.y = 120.0;
            }
        } else {
            step.x = 60.0 + (self.project.steps.len() as f64) * 40.0;
            step.y = 120.0 + (self.project.steps.len() as f64) * 24.0;
        }

        let new_key = step.key.clone();

        if pos.is_none() && !def.is_source() {
            if let Some(pi) = prev_sel {
                if let Some(parent) = self.project.steps.get(pi).cloned() {
                    if let Some(pdef) = component_by_id(&parent.id) {
                        let mut before_idx: Option<usize> = if pdef.is_output() {
                            self.incoming_link(&parent.key, 0).map(|(idx, _)| idx)
                        } else {
                            None
                        };
                        if !pdef.is_output() && !def.is_output() {
                            let forward: Vec<usize> = self
                                .project
                                .links
                                .iter()
                                .enumerate()
                                .filter(|(_, l)| l.from == parent.key && !l.reject && l.port == 0)
                                .map(|(i, _)| i)
                                .collect();
                            if forward.len() == 1 {
                                let dest_key = &self.project.links[forward[0]].to;
                                if self.project.steps.iter().any(|s| {
                                    s.key == *dest_key
                                        && component_by_id(&s.id)
                                            .map(|d| d.is_output())
                                            .unwrap_or(false)
                                }) {
                                    before_idx = Some(forward[0]);
                                }
                            }
                        }
                        if let Some(bi) = before_idx {
                            if !def.is_output() && def.input_count() == 1 {
                                let dest_key = self.project.links[bi].to.clone();
                                let old_port = self.project.links[bi].port;
                                self.project.links[bi].to = new_key.clone();
                                self.project.links[bi].port = 0;
                                let downstream = self.new_link(&new_key, &dest_key, old_port, false);
                                self.project.links.push(downstream);
                                let dest_idx = self
                                    .project
                                    .steps
                                    .iter()
                                    .position(|s| s.key == dest_key)
                                    .unwrap_or(self.project.steps.len());
                                if let Some(dest) = self.project.steps.get_mut(dest_idx) {
                                    step.x = dest.x;
                                    step.y = dest.y;
                                    dest.x += 288.0;
                                }
                                self.project.steps.insert(dest_idx, step);
                                self.selected = Some(dest_idx);
                                self.queue_preview();
                                self.notify(format!("Added {}.", def.name), false);
                                return;
                            }
                        }
                        if !pdef.is_output() {
                            let link = self.new_link(&parent.key, &new_key, 0, false);
                            self.project.steps.push(step);
                            let idx = self.project.steps.len() - 1;
                            if self.project.can_connect(&link).is_ok() {
                                self.project.links.push(link);
                            }
                            self.selected = Some(idx);
                            self.queue_preview();
                            self.notify(format!("Added {}.", def.name), false);
                            return;
                        }
                    }
                }
            }
        }

        self.project.steps.push(step);
        self.selected = Some(self.project.steps.len() - 1);
        self.queue_preview();
        self.notify(format!("Added {}.", def.name), false);
    }

    fn try_connect(
        &mut self,
        from: usize,
        to: usize,
        port: usize,
        reject: bool,
        replace: bool,
    ) -> bool {
        if self.active_run.is_some()
            || from >= self.project.steps.len()
            || to >= self.project.steps.len()
        {
            return false;
        }
        let source = self.project.steps[from].clone();
        let target = self.project.steps[to].clone();
        let prev_idx = self.incoming_link(&target.key, port).map(|(i, _)| i);
        if let Some(pi) = prev_idx {
            let prev = &self.project.links[pi];
            if prev.from == source.key && prev.reject == reject {
                self.set_status("This connection already exists.", false);
                return false;
            }
        }
        let link = self.new_link(&source.key, &target.key, port, reject);
        let mut draft = self.project.clone();
        if replace {
            if let Some(pi) = prev_idx {
                draft.links.remove(pi);
            }
        }
        if let Err(reason) = draft.can_connect(&link) {
            self.notify(reason, true);
            return false;
        }
        self.push_undo();
        if let Some(pi) = prev_idx {
            self.project.links.remove(pi);
        }
        let lname = link.name.clone().unwrap_or_default();
        self.project.links.push(link);
        self.selected = Some(to);
        self.queue_preview();
        self.notify(
            format!(
                "Connected {} → {} · {}.",
                source.display_name(),
                target.display_name(),
                lname
            ),
            false,
        );
        true
    }

    fn cut_link(&mut self, link_idx: usize) {
        if self.active_run.is_some() || link_idx >= self.project.links.len() {
            return;
        }
        self.push_undo();
        let to_key = self.project.links[link_idx].to.clone();
        self.project.links.remove(link_idx);
        if let Some(ti) = self.project.steps.iter().position(|s| s.key == to_key) {
            self.selected = Some(ti);
        }
        self.queue_preview();
        self.notify("Connection removed. Use Undo to restore.", false);
    }

    fn neighbor(&self, direction: isize) -> Option<usize> {
        let sel = self.selected?;
        let a = self.project.steps.get(sel)?;
        let edges: Vec<&Link> = self
            .project
            .links
            .iter()
            .filter(|l| {
                if direction < 0 {
                    l.to == a.key
                } else {
                    l.from == a.key
                }
            })
            .collect();
        if edges.len() != 1 || edges[0].reject || edges[0].port != 0 {
            return None;
        }
        let other_key = if direction < 0 {
            &edges[0].from
        } else {
            &edges[0].to
        };
        let neighbor_idx = self.project.steps.iter().position(|s| s.key == *other_key)?;
        for node in [a, &self.project.steps[neighbor_idx]] {
            let def = component_by_id(&node.id)?;
            if def.input_count() != 1
                || def.is_output()
                || self.project.links.iter().any(|l| l.from == node.key && l.reject)
                || self.project.links.iter().filter(|l| l.from == node.key).count() > 1
            {
                return None;
            }
        }
        Some(neighbor_idx)
    }

    fn move_selected(&mut self, direction: isize) {
        if self.active_run.is_some() {
            return;
        }
        let Some(sel) = self.selected else { return };
        let Some(target) = self.neighbor(direction) else { return };
        self.push_undo();
        let key_a = self.project.steps[sel].key.clone();
        let key_b = self.project.steps[target].key.clone();
        for l in &mut self.project.links {
            if l.from == key_a {
                l.from = key_b.clone();
            } else if l.from == key_b {
                l.from = key_a.clone();
            }
            if l.to == key_a {
                l.to = key_b.clone();
            } else if l.to == key_b {
                l.to = key_a.clone();
            }
        }
        let ax = self.project.steps[sel].x;
        let ay = self.project.steps[sel].y;
        self.project.steps[sel].x = self.project.steps[target].x;
        self.project.steps[sel].y = self.project.steps[target].y;
        self.project.steps[target].x = ax;
        self.project.steps[target].y = ay;
        self.project.steps.swap(sel, target);
        self.selected = Some(target);
        self.queue_preview();
    }

    fn remove_selected(&mut self) {
        if self.active_run.is_some() {
            return;
        }
        let Some(idx) = self.selected else { return };
        if idx >= self.project.steps.len() {
            return;
        }
        self.push_undo();
        self.wire_drag = None;
        self.edit_undo_unit = None;
        let node = self.project.steps[idx].clone();
        let def = component_by_id(&node.id);
        let input = self
            .project
            .links
            .iter()
            .find(|l| l.to == node.key && l.port == 0)
            .cloned();
        let next: Vec<Link> = self
            .project
            .links
            .iter()
            .filter(|l| l.from == node.key)
            .cloned()
            .collect();
        self.project
            .links
            .retain(|l| l.from != node.key && l.to != node.key);
        self.project.steps.remove(idx);

        if def.map(|d| d.input_count() == 1).unwrap_or(false) && next.len() == 1 && !next[0].reject
        {
            if let Some(inp) = input {
                let mut bypass = Link::new(&inp.from, &next[0].to, next[0].port, inp.reject);
                bypass.name = inp.name;
                if self.project.can_connect(&bypass).is_ok() {
                    self.project.links.push(bypass);
                }
            }
        }
        self.selected = if self.project.steps.is_empty() {
            None
        } else {
            Some(idx.min(self.project.steps.len() - 1))
        };
        self.queue_preview();
        self.notify(
            format!("Removed {}. Use Undo to restore it.", node.display_name()),
            false,
        );
    }

    fn copy_selected(&mut self) {
        if let Some(idx) = self.selected {
            if let Some(step) = self.project.steps.get(idx) {
                self.clipboard_node = Some(step.clone());
                let name = component_by_id(&step.id)
                    .map(|d| d.name)
                    .unwrap_or(&step.id);
                self.notify(format!("Copied {}.", name), false);
            }
        }
    }

    fn clone_step(&mut self, orig: &Step) {
        if self.active_run.is_some() || self.project.steps.len() >= MAX_STEPS {
            return;
        }
        let mut copy = orig.clone();
        copy.key = pipecraft_core::project::new_key();
        let x = orig.x;
        let mut y = orig.y + NODE_H as f64 + 48.0;
        while self
            .project
            .steps
            .iter()
            .any(|s| (s.x - x).abs() < NODE_W as f64 && (s.y - y).abs() < NODE_H as f64)
        {
            y += NODE_H as f64 + 48.0;
        }
        self.add_node(
            copy,
            Some((x + NODE_W as f64 * 0.5, y + NODE_H as f64 * 0.5)),
            None,
        );
    }

    fn open_change_component(&mut self, step_idx: usize) {
        if self.active_run.is_some() {
            return;
        }
        let Some(step) = self.project.steps.get(step_idx) else { return };
        let Some(def) = component_by_id(&step.id) else { return };
        let choices = change_choices(&self.project, step_idx);
        if choices.is_empty() {
            self.notify("No compatible replacement components available.", true);
            return;
        }
        self.component_picker = Some(ComponentPickerState {
            mode: ComponentPickerMode::ChangeStep(step_idx),
            title: change_caption(def).to_string(),
            hint: format!(
                "Replace {} with a new step. Its settings will reset. Connections and other steps stay in place.",
                def.name
            ),
            choices,
            selected_idx: 0,
        });
    }

    fn open_insert_transformation(&mut self, link_idx: usize) {
        if self.active_run.is_some() || link_idx >= self.project.links.len() {
            return;
        }
        if self.project.steps.len() >= MAX_STEPS {
            self.notify("The job has reached its component limit.", true);
            return;
        }
        let link = &self.project.links[link_idx];
        let from_name = self
            .project
            .steps
            .iter()
            .find(|s| s.key == link.from)
            .map(|s| s.display_name())
            .unwrap_or_default();
        let to_name = self
            .project
            .steps
            .iter()
            .find(|s| s.key == link.to)
            .map(|s| s.display_name())
            .unwrap_or_default();
        self.component_picker = Some(ComponentPickerState {
            mode: ComponentPickerMode::InsertOnLink(link_idx),
            title: "Insert transformation".to_string(),
            hint: format!("Add a step between {} and {}.", from_name, to_name),
            choices: insert_choices(),
            selected_idx: 0,
        });
    }

    fn cancel_run(&mut self) {
        let was_active = self.active_run.is_some();
        if let Some(ref run) = self.active_run {
            run.cancel.cancel();
        }
        self.active_run = None;
        self.flow_pulse_until = None;
        if let Some(started) = self.run_started_at.take() {
            self.last_elapsed_us = Some(started.elapsed().as_micros());
        }
        for tel in &mut self.step_telemetry {
            if tel.phase == StepRunPhase::Running {
                tel.phase = StepRunPhase::Canceled;
                tel.elapsed_us = tel
                    .started_at
                    .take()
                    .map(|st| st.elapsed().as_micros())
                    .or(tel.elapsed_us);
            }
        }
        if was_active {
            self.run_log.push_str("Stopped by user.\n");
        }
    }

    fn queue_preview(&mut self) {
        if self.project.steps.is_empty() {
            self.frames.clear();
            self.rejected.clear();
            self.step_telemetry.clear();
            self.flow_pulse_until = None;
            self.last_error = None;
            self.run_started_at = None;
            self.last_elapsed_us = None;
            self.last_run_rows = None;
            return;
        }
        self.preview_due = Some(Instant::now() + Duration::from_millis(240));
    }

    fn start_run(&mut self, ctx: &egui::Context, export: bool, manual: bool) {
        if self.project.steps.is_empty() {
            return;
        }
        self.preview_due = None;
        self.cancel_run();
        self.run_seq += 1;
        let seq = self.run_seq;
        let cancel = CancelFlag::new();
        let cancel_bg = cancel.clone();
        let ws = self.workspace.clone();
        let proj = self.project.clone();
        let step_count = proj.steps.len();
        let egui_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();

        self.step_telemetry = vec![StepTelemetry::default(); step_count];
        self.run_started_at = Some(Instant::now());
        self.flow_pulse_until = None;
        if manual {
            self.frames = vec![None; step_count];
            self.rejected.clear();
            self.last_error = None;
            self.failed_index = -1;
            self.run_log = format!(
                "{}  ·  {}  ·  running…\n",
                if export { "Run" } else { "Preview" },
                self.project.name
            );
        } else if self.frames.len() != step_count {
            self.frames.resize(step_count, None);
        }

        self.set_status(
            if export {
                "Running flow…"
            } else {
                "Refreshing preview…"
            },
            false,
        );

        std::thread::spawn(move || {
            let tx_ev = tx.clone();
            let egui_ctx_ev = egui_ctx.clone();
            let res = run_project_with_progress(&ws, &proj, export, &cancel_bg, move |ev| {
                let _ = tx_ev.send(RunMsg::Event(ev));
                egui_ctx_ev.request_repaint();
            });
            let _ = tx.send(RunMsg::Done(res));
            egui_ctx.request_repaint();
        });

        self.active_run = Some(PendingRun {
            seq,
            export,
            manual,
            cancel,
            rx,
        });
    }

    fn apply_run_event(&mut self, export: bool, ev: RunEvent) {
        let step_count = self.project.steps.len();
        if self.step_telemetry.len() != step_count {
            self.step_telemetry.resize(step_count, StepTelemetry::default());
        }
        if self.frames.len() < step_count {
            self.frames.resize(step_count, None);
        }
        match ev {
            RunEvent::StepStarted { step_index } => {
                if let Some(tel) = self.step_telemetry.get_mut(step_index) {
                    tel.phase = StepRunPhase::Running;
                    tel.live_rows = 0;
                    tel.live_total = None;
                    tel.started_at = Some(Instant::now());
                    tel.elapsed_us = None;
                    tel.rows_per_sec = None;
                }
                if let Some(step) = self.project.steps.get(step_index) {
                    self.set_status(
                        format!(
                            "{} {}…",
                            if export { "Running" } else { "Previewing" },
                            step.display_name()
                        ),
                        false,
                    );
                }
            }
            RunEvent::StepProgress {
                step_index,
                rows,
                total,
            } => {
                let mut rate_opt = None;
                let mut elapsed_str = String::new();
                if let Some(tel) = self.step_telemetry.get_mut(step_index) {
                    tel.phase = StepRunPhase::Running;
                    tel.live_rows = rows;
                    tel.live_total = total;
                    if let Some(st) = tel.started_at {
                        let us = st.elapsed().as_micros();
                        elapsed_str = theme::format_duration_us(us);
                        let secs = us as f64 / 1_000_000.0;
                        if secs >= 0.05 && rows > 0 {
                            rate_opt = Some(rows as f64 / secs);
                            tel.rows_per_sec = rate_opt;
                        }
                    }
                }
                self.last_run_rows = Some(rows);
                if let Some(step) = self.project.steps.get(step_index) {
                    let count_str = match total {
                        Some(t) if t > 0 => format!(
                            "{} / {} rows",
                            theme::format_count(rows),
                            theme::format_count(t)
                        ),
                        _ => format!("{} rows", theme::format_count(rows)),
                    };
                    let time_str = if elapsed_str.is_empty() {
                        String::new()
                    } else {
                        format!("  ·  {}", elapsed_str)
                    };
                    let rate_str = rate_opt
                        .map(theme::format_rate)
                        .filter(|s| !s.is_empty())
                        .map(|s| format!("  ·  {}", s))
                        .unwrap_or_default();
                    self.set_status(
                        format!(
                            "{} {}  ·  {}{}{}",
                            if export { "Running" } else { "Previewing" },
                            step.display_name(),
                            count_str,
                            time_str,
                            rate_str
                        ),
                        false,
                    );
                }
            }
            RunEvent::StepFinished {
                step_index,
                step_key,
                frame,
                rejected,
                elapsed_us,
            } => {
                let total_rows = frame.total_rows;
                let rate = if elapsed_us >= 500 && total_rows > 0 {
                    Some(total_rows as f64 / (elapsed_us as f64 / 1_000_000.0))
                } else {
                    None
                };
                if let Some(tel) = self.step_telemetry.get_mut(step_index) {
                    tel.phase = StepRunPhase::Done;
                    tel.live_rows = total_rows;
                    tel.live_total = Some(total_rows);
                    tel.elapsed_us = Some(elapsed_us);
                    tel.rows_per_sec = rate;
                }
                self.last_run_rows = Some(total_rows);
                if step_index < self.frames.len() {
                    self.frames[step_index] = Some(frame);
                }
                let rej_note = if let Some(rej) = rejected {
                    let rc = rej.total_rows;
                    self.rejected.insert(step_key, rej);
                    format!("  ·  {} rejected", theme::format_count(rc))
                } else {
                    String::new()
                };
                let dur = theme::format_duration_us(elapsed_us);
                if let Some(step) = self.project.steps.get(step_index) {
                    self.run_log.push_str(&format!(
                        "{:02}  {:<22}  {} rows{}  ({})\n",
                        step_index + 1,
                        step.display_name(),
                        theme::format_count(total_rows),
                        rej_note,
                        dur
                    ));
                    self.set_status(
                        format!(
                            "{}  ·  {} rows{}  ·  {}",
                            step.display_name(),
                            theme::format_count(total_rows),
                            rej_note,
                            dur
                        ),
                        false,
                    );
                }
            }
            RunEvent::StepFailed {
                step_index,
                message,
            } => {
                if let Some(tel) = self.step_telemetry.get_mut(step_index) {
                    tel.phase = StepRunPhase::Failed;
                    tel.elapsed_us = tel
                        .started_at
                        .take()
                        .map(|st| st.elapsed().as_micros())
                        .or(tel.elapsed_us);
                }
                self.failed_index = step_index as isize;
                self.last_error = Some(message);
            }
        }
    }

    fn poll_run(&mut self, ctx: &egui::Context) {
        if let Some(due) = self.preview_due {
            if Instant::now() >= due && self.active_run.is_none() {
                self.start_run(ctx, false, false);
            } else {
                ctx.request_repaint_after(Duration::from_millis(60));
            }
        }

        let mut events: Vec<(bool, RunEvent)> = Vec::new();
        let mut finished: Option<(u64, bool, bool, RunResult)> = None;
        if let Some(ref run) = self.active_run {
            let seq = run.seq;
            let export = run.export;
            let manual = run.manual;
            while let Ok(msg) = run.rx.try_recv() {
                match msg {
                    RunMsg::Event(ev) => {
                        if seq == self.run_seq {
                            events.push((export, ev));
                        }
                    }
                    RunMsg::Done(res) => {
                        finished = Some((seq, export, manual, res));
                        break;
                    }
                }
            }
        }

        for (export, ev) in events {
            self.apply_run_event(export, ev);
        }

        if let Some((seq, export, manual, res)) = finished {
            if seq == self.run_seq {
                self.active_run = None;
                self.apply_run_result(export, manual, res);
                self.flow_pulse_until = Some(Instant::now() + Duration::from_millis(1400));
            }
        }

        if self.active_run.is_some() {
            ctx.request_repaint_after(Duration::from_millis(24));
        } else if let Some(until) = self.flow_pulse_until {
            if Instant::now() < until {
                ctx.request_repaint_after(Duration::from_millis(24));
            } else {
                self.flow_pulse_until = None;
            }
        }
    }

    fn apply_run_result(&mut self, export: bool, manual: bool, res: RunResult) {
        self.frames = res.frames;
        self.rejected = res.rejected;
        self.last_error = res.error.clone();
        self.failed_index = res.failed_index;
        self.run_started_at = None;
        self.last_elapsed_us = Some(res.elapsed_us);
        self.last_run_rows = res
            .order
            .last()
            .and_then(|&i| self.frames.get(i))
            .and_then(|f| f.as_ref())
            .map(|f| f.total_rows);

        if manual
            && res.error.is_some()
            && res.failed_index >= 0
            && (res.failed_index as usize) < self.project.steps.len()
        {
            self.selected = Some(res.failed_index as usize);
        } else if manual && export && !res.order.is_empty() {
            self.selected = res.order.last().copied();
        }

        let mut log = String::new();
        log.push_str(&format!(
            "{}  ·  {}  ·  {}\n",
            if export { "Run" } else { "Preview" },
            self.project.name,
            theme::format_duration_us(res.elapsed_us)
        ));
        for &i in &res.order {
            if let Some(step) = self.project.steps.get(i) {
                let rows = self
                    .frames
                    .get(i)
                    .and_then(|f| f.as_ref())
                    .map(|f| f.total_rows)
                    .unwrap_or(0);
                let rej_note = self
                    .rejected
                    .get(&step.key)
                    .map(|r| format!("  ·  {} rejected", theme::format_count(r.total_rows)))
                    .unwrap_or_default();
                let step_dur = self
                    .step_telemetry
                    .get(i)
                    .and_then(|t| t.elapsed_us)
                    .map(|us| format!("  ·  {}", theme::format_duration_us(us)))
                    .unwrap_or_default();
                log.push_str(&format!(
                    "{:02}  {:<22}  {} rows{}{}\n",
                    i + 1,
                    step.display_name(),
                    theme::format_count(rows),
                    rej_note,
                    step_dur
                ));
                if step.id == "log" && export {
                    if let Some(Some(frame)) = self.frames.get(i) {
                        log.push_str(&format!("    {}\n", frame.headers.join("  |  ")));
                        for row in &frame.rows {
                            let clean: Vec<String> = row
                                .iter()
                                .map(|c| c.replace(['\r', '\n'], " "))
                                .collect();
                            log.push_str(&format!("    {}\n", clean.join("  |  ")));
                        }
                        if frame.rows.len() != frame.total_rows || frame.shortened {
                            log.push_str("    [preview limit reached]\n");
                        }
                    }
                }
            }
        }

        let mut pending_widen = 0usize;
        let mut accepting_changes = 0usize;
        let mut schema_warning: Option<String> = None;
        for frame in self.frames.iter().flatten() {
            if let Some(ref rep) = frame.schema {
                if let Some(ref warn) = rep.warning {
                    schema_warning = Some(warn.clone());
                    log.push_str(&format!("{}\n", warn));
                }
                for col in &rep.columns {
                    if col.problem.is_none()
                        && (col.action == "Match" || col.action == "No declaration")
                    {
                        continue;
                    }
                    log.push_str(&format!("Schema  {}\n", rep.describe(col)));
                    if col.alter.is_some() && !rep.applied {
                        pending_widen += 1;
                    }
                    if col.previous.as_deref().map(|p| p != col.source).unwrap_or(false)
                        && !rep.applied
                    {
                        accepting_changes += 1;
                    }
                }
            }
        }

        let message = if let Some(ref err) = res.error {
            if res.failed_index < 0 {
                format!("Job · {}", err)
            } else {
                format!("Step {} · {}", res.failed_index + 1, err)
            }
        } else if !res.exported_files.is_empty() || !res.db_writes.is_empty() {
            for f in &res.exported_files {
                log.push_str(&format!("Saved  Workspace\\Output\\{}\n", f));
            }
            for db in &res.db_writes {
                log.push_str(&format!("Database  {}\n", db));
            }
            if res.exported_files.len() == 1 && res.db_writes.is_empty() {
                format!("Wrote Workspace\\Output\\{}.", res.exported_files[0])
            } else if res.db_writes.len() == 1 && res.exported_files.is_empty() {
                format!("Database write complete · {}.", res.db_writes[0])
            } else {
                format!(
                    "Wrote {} outputs. See Run log for details.",
                    res.exported_files.len() + res.db_writes.len()
                )
            }
        } else if export {
            "Run complete. See Run log for results.".to_string()
        } else if pending_widen > 0 {
            format!(
                "Preview · {} {} widen on Run. Review Schema before running.",
                pending_widen,
                if pending_widen == 1 {
                    "column will"
                } else {
                    "columns will"
                }
            )
        } else if accepting_changes > 0 {
            "Preview · Source schema changed. Review the changes in Schema before running."
                .to_string()
        } else {
            let has_writes = self.project.steps.iter().any(|s| {
                component_by_id(&s.id).map(|d| d.is_writer()).unwrap_or(false)
                    || s.id == "dbOutput"
                    || s.id == "dbRow"
            });
            if has_writes {
                "Preview ready. Run flow to write outputs.".to_string()
            } else {
                "Preview ready. No files written.".to_string()
            }
        };

        log.push_str(&format!("{}\n{} ms\n", message, res.elapsed_ms));
        self.run_log = log;

        if res.error.is_none() && schema_warning.is_some() {
            self.notify(schema_warning.unwrap(), true);
        } else if export || res.error.is_some() {
            self.notify(message, res.error.is_some());
        } else {
            self.set_status(message, false);
        }

        let sel_has_schema = self
            .selected
            .and_then(|i| self.frames.get(i))
            .and_then(|f| f.as_ref())
            .and_then(|f| f.schema.as_ref());
        if let Some(rep) = sel_has_schema {
            if manual
                || (self.selected.map(|i| i as isize) == Some(self.failed_index)
                    && rep.error().is_some())
            {
                self.result_tab = ResultTab::Schema;
                return;
            }
        }
        if manual
            && export
            && res.error.is_none()
            && self.project.steps.iter().any(|s| s.id == "log")
        {
            self.result_tab = ResultTab::Log;
        }
    }

    fn input_headers_for(&self, step_idx: usize, port: usize) -> Vec<String> {
        let Some(step) = self.project.steps.get(step_idx) else {
            return Vec::new();
        };
        let Some((_, link)) = self.incoming_link(&step.key, port) else {
            return Vec::new();
        };
        let Some(src_idx) = self.project.steps.iter().position(|s| s.key == link.from) else {
            return Vec::new();
        };
        if link.reject {
            self.rejected
                .get(&link.from)
                .map(|s| s.headers.clone())
                .unwrap_or_default()
        } else {
            self.frames
                .get(src_idx)
                .and_then(|f| f.as_ref())
                .map(|s| s.headers.clone())
                .unwrap_or_default()
        }
    }

    fn save_current(&mut self, force_save_as: bool) -> bool {
        if self.active_run.is_some() {
            return false;
        }
        if force_save_as || self.saved_name.is_none() {
            self.save_as_name = self.project.name.clone();
            self.save_as_error = None;
            self.show_save_as = true;
            return false;
        }
        let name = self.saved_name.clone().unwrap();
        self.save_named(&name)
    }

    fn save_named(&mut self, name: &str) -> bool {
        let trimmed = name.trim();
        let overwrite = self
            .saved_name
            .as_deref()
            .map(|s| s.to_lowercase() == trimmed.to_lowercase())
            .unwrap_or(false);
        let mut clone = self.project.clone();
        clone.name = trimmed.to_string();
        match self.workspace.save_project(&clone, overwrite) {
            Ok(()) => {
                self.project.name = trimmed.to_string();
                self.saved_name = Some(trimmed.to_string());
                self.dirty = false;
                self.refresh_workspace_lists();
                self.notify(format!("Saved {} in Workspace\\Projects.", trimmed), false);
                true
            }
            Err(e) => {
                self.notify(e.to_string(), true);
                false
            }
        }
    }

    fn open_named_project(&mut self, name: &str) {
        self.request_leave(LeaveAction::OpenProject(name.to_string()));
    }

    fn open_named_project_unchecked(&mut self, name: &str) {
        if self.active_run.is_some() {
            return;
        }
        match self.workspace.open_project(name) {
            Ok(p) => self.load_project(p, true, false),
            Err(e) => self.notify(format!("Could not open project. {}", e), true),
        }
    }

    fn open_map_editor(&mut self, idx: usize) {
        if let Some(step) = self.project.steps.get(idx) {
            if step.id == "map" {
                self.show_map_editor = Some(idx);
                self.map_draft = step.values.first().cloned().unwrap_or_default();
                self.recompute_map_preview(idx);
            }
        }
    }

    fn recompute_map_preview(&mut self, idx: usize) {
        let Some(step) = self.project.steps.get(idx) else { return };
        let Some((_, link)) = self.incoming_link(&step.key, 0) else {
            self.map_preview = Some(Err("Connect an input and preview the job first.".into()));
            return;
        };
        let Some(src_idx) = self.project.steps.iter().position(|s| s.key == link.from) else {
            return;
        };
        let snap = if link.reject {
            self.rejected.get(&link.from)
        } else {
            self.frames.get(src_idx).and_then(|f| f.as_ref())
        };
        let Some(snap) = snap else {
            self.map_preview = Some(Err("No input preview yet.".into()));
            return;
        };
        let mut tbl = match Table::new(&snap.headers) {
            Ok(t) => t,
            Err(e) => {
                self.map_preview = Some(Err(e.to_string()));
                return;
            }
        };
        for (i, spec) in snap.columns.iter().enumerate() {
            tbl.set_column_spec(i, spec.clone());
        }
        for row in snap.rows.iter().take(25) {
            let _ = tbl.push_row(row);
        }
        let cancel = CancelFlag::new();
        match extra::exec_map(&tbl, &self.map_draft, &cancel) {
            Ok(out) => self.map_preview = Some(Ok(Snapshot::from_table(&out))),
            Err(e) => self.map_preview = Some(Err(e.to_string())),
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let busy = self.active_run.is_some();
        let editing = ctx.wants_keyboard_input();

        let mut do_run = false;
        let mut do_preview = false;
        let mut do_cancel = false;
        let mut do_esc = false;
        let mut do_finder = false;
        let mut do_focus_search = false;
        let mut do_git = false;
        let mut do_publish = false;
        let mut do_account = false;
        let mut do_db = false;
        let mut do_context = false;
        let mut do_save = false;
        let mut do_save_as = false;
        let mut do_open = false;
        let mut do_new = false;
        let mut do_undo = false;
        let mut do_redo = false;
        let mut do_fit = false;
        let mut do_zoom_in = false;
        let mut do_zoom_out = false;
        let mut do_copy = false;
        let mut do_cut = false;
        let mut do_paste = false;
        let mut do_delete = false;
        let mut do_rename = false;

        ctx.input(|i| {
            let ctrl = i.modifiers.ctrl;
            let shift = i.modifiers.shift;
            let alt = i.modifiers.alt;
            let ime_active = i.events.iter().any(|e| matches!(e, egui::Event::Ime(_)));
            if i.key_pressed(egui::Key::F5) && !busy {
                do_run = true;
            } else if i.key_pressed(egui::Key::F6) && !busy {
                do_preview = true;
            } else if i.key_pressed(egui::Key::Escape) && !ime_active && !editing {
                if busy {
                    do_cancel = true;
                } else {
                    do_esc = true;
                }
            } else if ctrl && alt && i.key_pressed(egui::Key::K) && !busy && !editing {
                do_finder = true;
            } else if ctrl && !alt && !shift && i.key_pressed(egui::Key::K) {
                do_focus_search = true;
            } else if ctrl && !alt && shift && i.key_pressed(egui::Key::G) && !busy {
                do_git = true;
            } else if ctrl && !alt && shift && i.key_pressed(egui::Key::U) && !busy {
                do_publish = true;
            } else if ctrl && !alt && shift && i.key_pressed(egui::Key::L) && !busy {
                do_account = true;
            } else if ctrl && !alt && shift && i.key_pressed(egui::Key::D) && !busy {
                do_db = true;
            } else if ctrl && !alt && shift && i.key_pressed(egui::Key::P) && !busy {
                do_context = true;
            } else if ctrl && !alt && shift && i.key_pressed(egui::Key::S) && !busy {
                do_save_as = true;
            } else if ctrl && !alt && !shift && i.key_pressed(egui::Key::S) && !busy {
                do_save = true;
            } else if ctrl && !alt && !shift && i.key_pressed(egui::Key::O) && !busy {
                do_open = true;
            } else if ctrl && !alt && !shift && i.key_pressed(egui::Key::N) && !busy {
                do_new = true;
            } else if i.key_pressed(egui::Key::F2) && !editing && !busy {
                do_rename = true;
            } else if ctrl && !alt && i.key_pressed(egui::Key::Z) && !editing {
                do_undo = true;
            } else if ctrl && !alt && i.key_pressed(egui::Key::Y) && !editing {
                do_redo = true;
            } else if ctrl && !alt && i.key_pressed(egui::Key::Num0) {
                do_fit = true;
            } else if ctrl && !alt && (i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals))
            {
                do_zoom_in = true;
            } else if ctrl && !alt && i.key_pressed(egui::Key::Minus) {
                do_zoom_out = true;
            } else if ctrl && !alt && !shift && i.key_pressed(egui::Key::C) && !editing {
                do_copy = true;
            } else if ctrl && !alt && !shift && i.key_pressed(egui::Key::X) && !editing {
                do_cut = true;
            } else if ctrl && !alt && !shift && i.key_pressed(egui::Key::V) && !editing {
                do_paste = true;
            } else if i.key_pressed(egui::Key::Delete) && !editing {
                do_delete = true;
            }
        });

        if do_run {
            self.start_run(ctx, true, true);
        } else if do_preview {
            self.refresh_workspace_lists();
            self.start_run(ctx, false, true);
        } else if do_cancel {
            self.cancel_run();
            self.notify("Stopped. No output file was created.", false);
        } else if do_esc {
            if !self.palette_query.is_empty() && !self.show_finder {
                self.palette_query.clear();
            } else {
                self.armed_component = None;
                self.palette_drag = None;
                self.wire_drag = None;
                self.show_finder = false;
                self.show_context = false;
                self.show_open_project = false;
                self.show_save_as = false;
                self.show_folders = false;
                self.show_map_editor = None;
                self.component_picker = None;
                self.prompt_modal = None;
                self.pending_leave = None;
                self.set_status("Ready.", false);
            }
        } else if do_finder {
            self.show_finder = true;
        } else if do_focus_search {
            self.left_tab = LeftTab::Palette;
            self.focus_search_next = true;
        } else if do_git {
            self.git_dialog.open_dialog(ctx, &self.workspace);
        } else if do_publish {
            self.publish_dialog
                .open_dialog(&self.workspace, &self.project, self.saved_name.as_deref());
        } else if do_account {
            self.account_dialog.open_dialog(ctx, &self.workspace);
        } else if do_db {
            self.db_dialog.open_dialog(&self.workspace, None, None);
        } else if do_context {
            self.refresh_workspace_lists();
            self.context_draft = self.project.context.clone().unwrap_or_default();
            self.context_error = None;
            self.context_load_pick.clear();
            self.show_context = true;
        } else if do_save {
            self.save_current(false);
        } else if do_save_as {
            self.save_current(true);
        } else if do_open {
            self.refresh_workspace_lists();
            if self.saved_projects.is_empty() {
                self.notify("No saved projects yet. Choose Save to create one.", false);
            } else {
                self.open_project_selected = self.saved_projects.first().cloned();
                self.show_open_project = true;
            }
        } else if do_new {
            self.request_leave(LeaveAction::NewProject);
        } else if do_rename {
            if let Some(sel) = self.selected {
                self.open_rename_step(sel);
            } else {
                self.save_current(true);
            }
        } else if do_undo {
            self.undo();
        } else if do_redo {
            self.redo();
        } else if do_fit {
            self.fit_graph();
        } else if do_zoom_in {
            self.zoom = (self.zoom * 1.15).clamp(0.45, 1.8);
        } else if do_zoom_out {
            self.zoom = (self.zoom / 1.15).clamp(0.45, 1.8);
        } else if do_copy {
            self.copy_selected();
        } else if do_cut {
            self.copy_selected();
            self.remove_selected();
        } else if do_paste {
            if let Some(clip) = self.clipboard_node.clone() {
                self.clone_step(&clip);
            }
        } else if do_delete {
            self.remove_selected();
        }
    }

    fn open_rename_step(&mut self, idx: usize) {
        let Some(step) = self.project.steps.get(idx) else { return };
        let def_name = component_by_id(&step.id).map(|d| d.name).unwrap_or(&step.id);
        self.prompt_modal = Some(PromptModalState {
            kind: PromptKind::RenameStep(idx),
            title: "Rename component".into(),
            hint: format!("Leave this blank to restore “{}”.", def_name),
            value: step.label.clone().unwrap_or_default(),
            error: None,
        });
    }

    fn open_rename_link(&mut self, link_idx: usize) {
        let Some(link) = self.project.links.get(link_idx) else { return };
        self.prompt_modal = Some(PromptModalState {
            kind: PromptKind::RenameLink(link_idx),
            title: "Name connection".into(),
            hint: "Use a short name to identify this row stream.".into(),
            value: link.name.clone().unwrap_or_default(),
            error: None,
        });
    }
    fn close_all_workspace_modals(&mut self) {
        self.db_dialog.open = false;
        self.git_dialog.open = false;
        self.publish_dialog.open = false;
        self.show_finder = false;
        self.show_context = false;
        self.show_open_project = false;
        self.show_save_as = false;
        self.show_folders = false;
        self.show_map_editor = None;
        self.component_picker = None;
        self.prompt_modal = None;
        self.pending_leave = None;
    }

    fn apply_account_event(&mut self, ctx: &egui::Context, acct_event: AccountDialogEvent) {
        if acct_event.toggle_theme {
            self.toggle_theme(ctx);
        }
        if acct_event.returned_to_login {
            self.close_all_workspace_modals();
            ctx.request_repaint();
        }
        if let Some(report) = acct_event.applied_sync {
            self.refresh_workspace_lists();
            self.favorites = self.workspace.read_saved();
            self.saved_references = self.workspace.read_saved_references();
            self.publish_dialog.settings_loaded = false;
            if let Some(dark) = report.dark_mode {
                if dark != self.dark_mode {
                    self.dark_mode = dark;
                    theme::apply_studio_visuals(ctx, self.dark_mode);
                    write_theme_pref(&self.workspace, self.dark_mode);
                }
            }
        }
        if acct_event.open_update_dialog {
            self.update_dialog.open_dialog(
                ctx,
                &self.workspace,
                self.account_dialog.session.clone(),
            );
        }
        if let Some((msg, is_err)) = acct_event.toast {
            self.notify(&msg, is_err);
        }
        if let Some(sess) = self.account_dialog.session.clone() {
            self.update_dialog
                .retry_via_console_if_needed(ctx, &self.workspace, sess);
        }
    }
}

/// Single-line `TextEdit` isolated in a fixed-width child `Ui` so egui 0.30's
/// `TextEdit` overflow `allocate_rect` (builder.rs) cannot widen enclosing
/// `ScrollArea`s or `SidePanel`s when text exceeds the input box width.
fn clipped_singleline(
    ui: &mut egui::Ui,
    text: &mut String,
    hint: Option<&str>,
) -> egui::Response {
    let w = ui.available_width().max(40.0);
    let h = (ui.text_style_height(&egui::TextStyle::Body) + 6.0)
        .max(ui.spacing().interact_size.y);
    let (_, rect) = ui.allocate_space(Vec2::new(w, h));
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    child.set_clip_rect(rect.expand(2.0).intersect(ui.clip_rect()));
    let mut edit = egui::TextEdit::singleline(text)
        .desired_width(f32::INFINITY)
        .min_size(Vec2::new(0.0, h));
    if let Some(h_text) = hint {
        edit = edit.hint_text(h_text);
    }
    child.add(edit)
}

impl eframe::App for PipeCraftApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        Palette::for_mode(self.dark_mode)
            .canvas_bg
            .to_normalized_gamma_f32()
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.render_ui(ctx);
    }
}

impl PipeCraftApp {
    fn render_ui(&mut self, ctx: &egui::Context) {
        if !self.did_auto_restore {
            self.did_auto_restore = true;
            self.account_dialog.try_auto_restore(ctx, &self.workspace);
        }
        if !self.did_auto_check_updates {
            self.did_auto_check_updates = true;
            self.update_dialog.start_startup_check(
                ctx,
                &self.workspace,
                self.account_dialog.session.clone(),
            );
        }
        let upd_evt = self.update_dialog.poll_events(&self.workspace);
        if let Some((msg, is_err)) = upd_evt.toast {
            self.notify(&msg, is_err);
        }
        if upd_evt.request_close_app {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if self.update_dialog.is_working() {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
        let pending_acct = self.account_dialog.poll_events(&self.workspace);
        self.apply_account_event(ctx, pending_acct);
        if self.account_dialog.is_working() {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
        if !self.account_dialog.is_unlocked() {
            let pal = Palette::for_mode(self.dark_mode);
            let title = "Sign in  ·  PipeCraft Studio".to_string();
            if title != self.last_window_title {
                self.last_window_title = title.clone();
                ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
            }
            let gate_evt = self.account_dialog.show_login_gate(
                ctx,
                &self.workspace,
                self.update_dialog.has_available_update(),
                &pal,
            );
            self.apply_account_event(ctx, gate_evt);
            let modal_evt = self
                .update_dialog
                .show(ctx, &self.workspace, None, false, &pal);
            if let Some((msg, is_err)) = modal_evt.toast {
                self.notify(&msg, is_err);
            }
            if modal_evt.request_close_app {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            return;
        }
        self.poll_run(ctx);
        self.handle_shortcuts(ctx);

        // Expire toast if due
        if let Some(ref toast) = self.toast {
            if Instant::now() >= toast.until {
                self.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(120));
            }
        }

        let pal = Palette::for_mode(self.dark_mode);
        let title = if self.account_dialog.is_guest() {
            format!(
                "{}{}  ·  PipeCraft Studio (Guest)",
                if self.dirty { "* " } else { "" },
                self.project.name
            )
        } else {
            format!(
                "{}{}  ·  PipeCraft Studio",
                if self.dirty { "* " } else { "" },
                self.project.name
            )
        };
        if title != self.last_window_title {
            self.last_window_title = title.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        }

        let busy = self.active_run.is_some();
        let mut toggle_theme_now = false;

        // Top Midnight Indigo Header Bar
        egui::TopBottomPanel::top("header_bar")
            .exact_height(54.0)
            .frame(
                egui::Frame::none()
                    .fill(pal.header_bg)
                    .inner_margin(Margin::symmetric(16.0, 0.0)),
            )
            .show(ctx, |ui| {
                let header_rect = ui.max_rect();
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    theme::paint_logo(ui, 30.0, pal.header_bg);
                    ui.label(
                        RichText::new("PipeCraft Studio")
                            .color(Color32::WHITE)
                            .size(16.5)
                            .strong(),
                    );
                    let (div, _) = ui.allocate_exact_size(Vec2::new(1.0, 22.0), Sense::hover());
                    ui.painter().rect_filled(div, 0.0, pal.header_divider);

                    // Project identity pill
                    let proj_label = if self.dirty {
                        format!("●  {}", self.project.name)
                    } else {
                        self.project.name.clone()
                    };
                    let proj_btn = egui::Button::new(
                        RichText::new(proj_label)
                            .color(if self.dirty { pal.sky } else { pal.header_text })
                            .size(13.5)
                            .strong(),
                    )
                    .fill(pal.header_surface)
                    .stroke(Stroke::new(1.0_f32, pal.header_divider))
                    .rounding(Rounding::same(6.0));
                    if ui
                        .add_enabled(!busy, proj_btn)
                        .on_hover_text(if self.dirty {
                            "Unsaved changes · Click to Save As (F2)"
                        } else {
                            "Click to Save As (F2)"
                        })
                        .clicked()
                    {
                        self.save_current(true);
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if busy {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("■ Cancel").color(Color32::WHITE).strong(),
                                    )
                                    .fill(pal.red)
                                    .min_size(Vec2::new(104.0, 34.0))
                                    .rounding(Rounding::same(6.0)),
                                )
                                .on_hover_text("Stop the flow (Esc)")
                                .clicked()
                            {
                                self.cancel_run();
                                self.notify("Stopped. No output file was created.", false);
                            }
                            ui.spinner();
                            if let Some(started) = self.run_started_at {
                                let elapsed = theme::format_duration_us(started.elapsed().as_micros());
                                let live_lbl = match self.last_run_rows {
                                    Some(r) => format!(
                                        "{}  ·  {} {}",
                                        elapsed,
                                        theme::format_count(r),
                                        if r == 1 { "row" } else { "rows" }
                                    ),
                                    None => elapsed,
                                };
                                theme::pill_badge(
                                    ui,
                                    &live_lbl,
                                    pal.header_surface,
                                    pal.sky,
                                );
                            }
                        } else {
                            let run_btn = egui::Button::new(
                                RichText::new("▶ Run flow").color(pal.sky_text).strong(),
                            )
                            .fill(pal.sky)
                            .min_size(Vec2::new(106.0, 34.0))
                            .rounding(Rounding::same(6.0));
                            if ui
                                .add_enabled(!self.project.steps.is_empty(), run_btn)
                                .on_hover_text("Run all steps (F5)")
                                .clicked()
                            {
                                self.start_run(ctx, true, true);
                            }
                        }

                        // Light / Dark theme toggle
                        let theme_lbl = if self.dark_mode { "Light" } else { "Dark" };
                        if ui
                            .add(pal.header_pill_button(theme_lbl, None))
                            .on_hover_text("Switch between Studio Light and Midnight Dark theme")
                            .clicked()
                        {
                            toggle_theme_now = true;
                        }

                        if let Some(ver) = self.update_dialog.has_available_update() {
                            let ver_owned = ver.to_string();
                            let upd_lbl = format!("↑ Update v{ver_owned}");
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(upd_lbl)
                                            .color(pal.sky_text)
                                            .size(12.5)
                                            .strong(),
                                    )
                                    .fill(pal.sky)
                                    .rounding(Rounding::same(6.0))
                                    .min_size(Vec2::new(0.0, 28.0)),
                                )
                                .on_hover_text(format!(
                                    "PipeCraft Studio v{ver_owned} is available · Click to view release notes and update"
                                ))
                                .clicked()
                            {
                                self.update_dialog.open_dialog(
                                    ctx,
                                    &self.workspace,
                                    self.account_dialog.session.clone(),
                                );
                            }
                        }

                        let (div2, _) = ui.allocate_exact_size(Vec2::new(1.0, 22.0), Sense::hover());
                        ui.painter().rect_filled(div2, 0.0, pal.header_divider);

                        if ui
                            .add_enabled(!busy, pal.header_button("Save"))
                            .on_hover_text("Save project (Ctrl+S)")
                            .clicked()
                        {
                            self.save_current(false);
                        }
                        if ui
                            .add_enabled(!busy, pal.header_button("Open"))
                            .on_hover_text("Open project (Ctrl+O)")
                            .clicked()
                        {
                            self.refresh_workspace_lists();
                            if self.saved_projects.is_empty() {
                                self.notify(
                                    "No saved projects yet. Choose Save to create one.",
                                    false,
                                );
                            } else {
                                self.open_project_selected = self.saved_projects.first().cloned();
                                self.show_open_project = true;
                            }
                        }
                        if ui
                            .add_enabled(!busy, pal.header_button("New"))
                            .on_hover_text("New project (Ctrl+N)")
                            .clicked()
                        {
                            self.request_leave(LeaveAction::NewProject);
                        }

                        let (div3, _) = ui.allocate_exact_size(Vec2::new(1.0, 22.0), Sense::hover());
                        ui.painter().rect_filled(div3, 0.0, pal.header_divider);

                        let has_ctx = self
                            .project
                            .context
                            .as_deref()
                            .map(|c| !c.trim().is_empty())
                            .unwrap_or(false);
                        if ui
                            .add_enabled(
                                !busy,
                                pal.header_pill_button("Context", has_ctx.then_some(pal.sky)),
                            )
                            .on_hover_text("Job context values (Ctrl+Shift+P)")
                            .clicked()
                        {
                            self.refresh_workspace_lists();
                            self.context_draft = self.project.context.clone().unwrap_or_default();
                            self.context_error = None;
                            self.context_load_pick.clear();
                            self.show_context = true;
                        }

                        let db_lbl = if self.saved_connections.is_empty() {
                            "Databases".to_string()
                        } else {
                            format!("Databases ({})", self.saved_connections.len())
                        };
                        if ui
                            .add_enabled(!busy, pal.header_pill_button(&db_lbl, None))
                            .on_hover_text("Database connections (Ctrl+Shift+D)")
                            .clicked()
                        {
                            self.db_dialog.open_dialog(&self.workspace, None, None);
                        }

                        if ui
                            .add_enabled(
                                !busy,
                                pal.header_pill_button(
                                    "Git",
                                    self.is_git_repo
                                        .then_some(Color32::from_rgb(0x4A, 0xDE, 0x80)),
                                ),
                            )
                            .on_hover_text(
                                "Git repository: commit and push workspace jobs (Ctrl+Shift+G)",
                            )
                            .clicked()
                        {
                            self.git_dialog.open_dialog(ctx, &self.workspace);
                        }

                        if ui
                            .add_enabled(
                                !busy,
                                pal.header_pill_button(
                                    "Publish",
                                    self.publish_dialog.last_outcome.as_ref().map(|_| pal.sky),
                                ),
                            )
                            .on_hover_text(
                                "Export a design to private Git or publish locally (Ctrl+Shift+U)",
                            )
                            .clicked()
                        {
                            self.publish_dialog.open_dialog(
                                &self.workspace,
                                &self.project,
                                self.saved_name.as_deref(),
                            );
                        }

                        let (acct_lbl, acct_dot, acct_tip) = match self.account_dialog.access_mode() {
                            StudioAccessMode::Connected => {
                                if let Some(ref sess) = self.account_dialog.session {
                                    (
                                        format!("@{}", sess.user.username),
                                        Some(Color32::from_rgb(0x4A, 0xDE, 0x80)),
                                        format!(
                                            "Signed in as {} ({}) · Click to manage account, sync config, or sign out (Ctrl+Shift+L)",
                                            sess.user.label(),
                                            sess.user.role_name
                                        ),
                                    )
                                } else {
                                    (
                                        "Sign in".to_string(),
                                        None,
                                        "Sign in to Control Center and sync Studio configuration (Ctrl+Shift+L)".to_string(),
                                    )
                                }
                            }
                            StudioAccessMode::Guest => (
                                "Guest (Local)".to_string(),
                                Some(Color32::from_rgb(0xFB, 0xBF, 0x24)),
                                "Guest mode (local only — no server required) · Click to sign in to Control Center or switch mode (Ctrl+Shift+L)".to_string(),
                            ),
                            StudioAccessMode::Locked => (
                                "Sign in".to_string(),
                                None,
                                "Sign in to Control Center and sync Studio configuration (Ctrl+Shift+L)".to_string(),
                            ),
                        };
                        if ui
                            .add_enabled(!busy, pal.header_pill_button(&acct_lbl, acct_dot))
                            .on_hover_text(acct_tip)
                            .clicked()
                        {
                            self.account_dialog.open_dialog(ctx, &self.workspace);
                        }
                    });
                });

                // Subtle animated activity bar along the bottom 2px edge while running
                if busy {
                    let t = ctx.input(|i| i.time) as f32;
                    let w = header_rect.width();
                    let seg = w * 0.28;
                    let x0 = header_rect.left() + ((t * 420.0) % (w + seg)) - seg;
                    let bar = Rect::from_min_max(
                        Pos2::new(x0.max(header_rect.left()), header_rect.bottom() - 2.5),
                        Pos2::new((x0 + seg).min(header_rect.right()), header_rect.bottom()),
                    );
                    ui.painter().rect_filled(bar, 0.0, pal.sky);
                    ctx.request_repaint();
                }
            });

        if toggle_theme_now {
            self.toggle_theme(ctx);
        }

        // Bottom Status Bar
        egui::TopBottomPanel::bottom("status_bar")
            .exact_height(28.0)
            .frame(
                egui::Frame::none()
                    .fill(pal.panel_bg)
                    .stroke(Stroke::new(1.0_f32, pal.line))
                    .inner_margin(Margin::symmetric(14.0, 0.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                    ui.painter().circle_filled(dot.center(), 3.5, pal.accent);
                    ui.label(
                        RichText::new("Local workspace")
                            .size(12.0)
                            .strong()
                            .color(pal.accent),
                    );
                    if let Some(ref sess) = self.account_dialog.session {
                        ui.separator();
                        theme::pill_badge(
                            ui,
                            &format!("Connected: @{} ({})", sess.user.username, sess.user.role_name),
                            pal.green_bg,
                            pal.green_fg,
                        );
                    } else if self.account_dialog.is_guest() {
                        ui.separator();
                        ui.horizontal(|ui| {
                            theme::pill_badge(
                                ui,
                                "Guest · Local only",
                                pal.amber_bg,
                                pal.amber_fg,
                            );
                        })
                        .response
                        .on_hover_text(
                            "Local workspace only — no Control Center server required",
                        );
                    }
                    ui.separator();
                    let col = if self.status_error {
                        pal.red
                    } else {
                        pal.muted
                    };
                    ui.label(RichText::new(&self.status_text).size(12.0).color(col));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(pal.ghost_button("Workspace folders", pal.muted))
                            .on_hover_text("View and copy local workspace directory paths")
                            .clicked()
                        {
                            self.show_folders = true;
                        }
                        ui.separator();
                        let (ver_lbl, ver_color, ver_tip) = match self
                            .update_dialog
                            .has_available_update()
                        {
                            Some(ver) => (
                                format!("Update v{ver}"),
                                pal.accent,
                                format!("PipeCraft Studio v{ver} is available · Click to update"),
                            ),
                            None => (
                                format!("v{}", updater::CURRENT_VERSION),
                                pal.muted,
                                "Check for PipeCraft Studio updates".to_string(),
                            ),
                        };
                        if ui
                            .add(pal.ghost_button(&ver_lbl, ver_color))
                            .on_hover_text(ver_tip)
                            .clicked()
                        {
                            self.update_dialog.open_dialog(
                                ctx,
                                &self.workspace,
                                self.account_dialog.session.clone(),
                            );
                        }
                    });
                });
            });

        // Left Sidebar: Palette & Repository
        egui::SidePanel::left("left_sidebar")
            .resizable(true)
            .default_width(262.0)
            .min_width(216.0)
            .max_width(350.0)
            .frame(
                egui::Frame::none()
                    .fill(pal.panel_bg)
                    .stroke(Stroke::new(1.0_f32, pal.line))
                    .inner_margin(Margin::symmetric(10.0, 8.0)),
            )
            .show(ctx, |ui| {
                self.draw_left_sidebar(ui, ctx, &pal);
            });

        // Right Inspector Panel
        egui::SidePanel::right("inspector")
            .resizable(true)
            .default_width(316.0)
            .min_width(256.0)
            .max_width(440.0)
            .frame(
                egui::Frame::none()
                    .fill(pal.panel_bg)
                    .stroke(Stroke::new(1.0_f32, pal.line))
                    .inner_margin(Margin::symmetric(12.0, 8.0)),
            )
            .show(ctx, |ui| {
                self.draw_inspector(ui, ctx, &pal);
            });

        // Bottom Results Dock (visible when job has steps)
        if !self.project.steps.is_empty() {
            let screen_h = ctx.screen_rect().height();
            let dock_h = if self.preview_expanded {
                (screen_h - 140.0).max(340.0)
            } else {
                256.0
            };
            egui::TopBottomPanel::bottom("preview_dock")
                .resizable(!self.preview_expanded)
                .default_height(dock_h)
                .min_height(if self.preview_expanded { dock_h } else { 130.0 })
                .max_height((screen_h - 120.0).max(400.0))
                .frame(
                    egui::Frame::none()
                        .fill(pal.panel_bg)
                        .stroke(Stroke::new(1.0_f32, pal.line))
                        .inner_margin(Margin::symmetric(12.0, 8.0)),
                )
                .show(ctx, |ui| {
                    self.draw_preview_dock(ui, ctx, &pal);
                });
        }

        // Center Designer Panel
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(pal.canvas_bg))
            .show(ctx, |ui| {
                self.draw_designer_area(ui, ctx, &pal);
            });

        // Floating Ghost Card when dragging a component from Palette
        if let Some(drag_comp) = self.palette_drag {
            if let Some(pos) = ctx.pointer_latest_pos() {
                let layer = egui::LayerId::new(
                    egui::Order::Tooltip,
                    egui::Id::new("palette_drag_ghost"),
                );
                let painter = ctx.layer_painter(layer);
                let r = Rect::from_center_size(pos + Vec2::new(12.0, 12.0), Vec2::new(184.0, 44.0));
                painter.rect_filled(
                    r.translate(Vec2::new(0.0, 3.0)),
                    Rounding::same(8.0),
                    Color32::from_black_alpha(if pal.dark { 90 } else { 26 }),
                );
                painter.rect_filled(r, Rounding::same(8.0), pal.node_bg);
                painter.rect_stroke(r, Rounding::same(8.0), Stroke::new(1.6_f32, pal.accent));
                let tile_r = Rect::from_min_size(r.min + Vec2::new(8.0, 8.0), Vec2::splat(28.0));
                theme::paint_family_tile(&painter, tile_r, &pal, drag_comp.family, drag_comp.id);
                painter.text(
                    Pos2::new(r.left() + 44.0, r.center().y),
                    egui::Align2::LEFT_CENTER,
                    drag_comp.name,
                    egui::FontId::proportional(13.0),
                    pal.ink,
                );
            }
            if ctx.input(|i| i.pointer.any_released()) {
                self.palette_drag = None;
            }
        }

        // Modals
        if let Some((target_field, saved_conn)) = self.db_dialog.show(ctx, &self.workspace, &pal) {
            self.refresh_workspace_lists();
            if let Some((si, fi)) = target_field {
                if let Some(step) = self.project.steps.get_mut(si) {
                    if fi < step.values.len() {
                        step.values[fi] = saved_conn;
                        self.dirty = true;
                        self.queue_preview();
                    }
                }
            }
        }
        if self.git_dialog.show(ctx, &self.workspace, &pal) {
            self.refresh_workspace_lists();
        }
        let pub_evt = self.publish_dialog.show(
            ctx,
            &self.workspace,
            &self.project,
            self.account_dialog.session.as_ref(),
            self.account_dialog.is_guest(),
            &pal,
        );
        if let Some(msg) = pub_evt.toast {
            self.notify(&msg, false);
        }
        if pub_evt.open_account_dialog {
            self.account_dialog.open_dialog(ctx, &self.workspace);
        }
        let acct_event = self
            .account_dialog
            .show(ctx, &self.workspace, self.dark_mode, &pal);
        self.apply_account_event(ctx, acct_event);
        let upd_modal_evt = self.update_dialog.show(
            ctx,
            &self.workspace,
            self.account_dialog.session.clone(),
            self.dirty,
            &pal,
        );
        if let Some((msg, is_err)) = upd_modal_evt.toast {
            self.notify(&msg, is_err);
        }
        if upd_modal_evt.request_close_app {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.draw_finder_modal(ctx, &pal);
        self.draw_context_modal(ctx, &pal);
        self.draw_open_project_modal(ctx, &pal);
        self.draw_save_as_modal(ctx, &pal);
        self.draw_folders_modal(ctx, &pal);
        self.draw_map_modal(ctx, &pal);
        self.draw_component_picker_modal(ctx, &pal);
        self.draw_prompt_modal(ctx, &pal);
        self.draw_leave_confirm_modal(ctx, &pal);
    }
}

impl PipeCraftApp {
    fn draw_left_sidebar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        let busy = self.active_run.is_some();

        // Segmented Pill Tab Track
        egui::Frame::none()
            .fill(pal.track_bg)
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::same(3.0))
            .show(ui, |ui| {
                ui.columns(2, |cols| {
                    let pal_active = self.left_tab == LeftTab::Palette;
                    let pal_btn = egui::Button::new(
                        RichText::new("Palette")
                            .strong()
                            .size(12.5)
                            .color(if pal_active { pal.accent } else { pal.muted }),
                    )
                    .fill(if pal_active {
                        pal.panel_bg
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(if pal_active {
                        Stroke::new(1.0_f32, pal.line)
                    } else {
                        Stroke::NONE
                    })
                    .rounding(Rounding::same(6.0))
                    .min_size(Vec2::new(cols[0].available_width(), 26.0));
                    if cols[0].add(pal_btn).clicked() {
                        self.left_tab = LeftTab::Palette;
                    }

                    let repo_active = self.left_tab == LeftTab::Repository;
                    let repo_btn = egui::Button::new(
                        RichText::new("Repository")
                            .strong()
                            .size(12.5)
                            .color(if repo_active { pal.accent } else { pal.muted }),
                    )
                    .fill(if repo_active {
                        pal.panel_bg
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(if repo_active {
                        Stroke::new(1.0_f32, pal.line)
                    } else {
                        Stroke::NONE
                    })
                    .rounding(Rounding::same(6.0))
                    .min_size(Vec2::new(cols[1].available_width(), 26.0));
                    if cols[1].add(repo_btn).clicked() {
                        self.left_tab = LeftTab::Repository;
                        self.refresh_workspace_lists();
                    }
                });
            });

        ui.add_space(8.0);

        match self.left_tab {
            LeftTab::Palette => {
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.spacing_mut().button_padding = Vec2::new(6.0, 4.0);
                        let star_btn = egui::Button::new(
                            RichText::new(if self.only_favorites { "★ Saved" } else { "☆" })
                                .size(11.5)
                                .color(if self.only_favorites {
                                    pal.gold
                                } else {
                                    pal.muted
                                }),
                        )
                        .fill(if self.only_favorites {
                            pal.gold_soft_bg
                        } else {
                            Color32::TRANSPARENT
                        })
                        .stroke(Stroke::NONE)
                        .rounding(Rounding::same(6.0));
                        if ui
                            .add(star_btn)
                            .on_hover_text(if self.only_favorites {
                                "Show all components"
                            } else {
                                "Show saved components only"
                            })
                            .clicked()
                        {
                            self.only_favorites = !self.only_favorites;
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            if ui
                                .add_enabled(
                                    !busy,
                                    pal.ghost_button("Find component (571)…", pal.accent)
                                        .truncate(),
                                )
                                .on_hover_text("Open Component finder (Ctrl+Alt+K)")
                                .clicked()
                            {
                                self.show_finder = true;
                            }
                        });
                    });
                });

                ui.add_space(4.0);
                let mut clear_now = false;
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        if !self.palette_query.is_empty() {
                            ui.spacing_mut().button_padding = Vec2::new(6.0, 2.0);
                            if ui.small_button("×").clicked() {
                                clear_now = true;
                            }
                        }
                        let resp = clipped_singleline(
                            ui,
                            &mut self.palette_query,
                            Some("Search 44 components (Ctrl+K)…"),
                        );
                        if self.focus_search_next {
                            resp.request_focus();
                            self.focus_search_next = false;
                        }
                    });
                });
                if clear_now {
                    self.palette_query.clear();
                }
                ui.add_space(8.0);

                let q = self.palette_query.trim().to_lowercase();
                let mut total_shown = 0usize;
                let mut to_add: Option<&'static ComponentDef> = None;
                let mut to_star: Option<(&'static str, &'static str)> = None;
                let mut to_arm: Option<&'static ComponentDef> = None;

                let list_w = ui.available_width().max(120.0);
                egui::ScrollArea::vertical()
                    .id_salt("palette_scroll")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - 32.0).max(120.0))
                    .show(ui, |ui| {
                        let row_w = list_w.min(ui.available_width());
                        ui.set_max_width(row_w);
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for family in ["Sources", "Prepare", "Transform", "Combine", "Output"] {
                            let matching: Vec<&ComponentDef> = COMPONENTS
                                .iter()
                                .filter(|c| c.family == family)
                                .filter(|c| !self.only_favorites || self.favorites.contains(c.id))
                                .filter(|c| {
                                    q.is_empty()
                                        || q.split_whitespace().all(|term| {
                                            c.name.to_lowercase().contains(term)
                                                || c.tags.to_lowercase().contains(term)
                                                || c.id.to_lowercase().contains(term)
                                                || c.help.to_lowercase().contains(term)
                                        })
                                })
                                .collect();
                            if matching.is_empty() {
                                continue;
                            }
                            ui.add_space(6.0);
                            pal.section_heading(ui, &family.to_uppercase(), Some(matching.len()));
                            ui.add_space(3.0);

                            for comp in matching {
                                total_shown += 1;
                                let is_fav = self.favorites.contains(comp.id);
                                const STAR_W: f32 = 24.0;
                                const ROW_GAP: f32 = 4.0;
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = ROW_GAP;
                                    let body_w = (row_w - STAR_W - ROW_GAP).max(60.0);
                                    let (row_rect, resp) = ui.allocate_exact_size(
                                        Vec2::new(body_w, 30.0),
                                        Sense::click_and_drag(),
                                    );
                                    let row_painter = ui.painter_at(row_rect);
                                    if resp.hovered() && !busy {
                                        row_painter.rect_filled(
                                            row_rect,
                                            Rounding::same(6.0),
                                            pal.hover_row_bg,
                                        );
                                    }
                                    let tile_r = Rect::from_min_size(
                                        Pos2::new(
                                            row_rect.left() + 4.0,
                                            row_rect.center().y - 11.0,
                                        ),
                                        Vec2::splat(22.0),
                                    );
                                    theme::paint_family_tile(
                                        &row_painter,
                                        tile_r,
                                        pal,
                                        comp.family,
                                        comp.id,
                                    );
                                    row_painter.text(
                                        Pos2::new(row_rect.left() + 34.0, row_rect.center().y),
                                        egui::Align2::LEFT_CENTER,
                                        comp.name,
                                        egui::FontId::proportional(12.5),
                                        pal.ink,
                                    );

                                    let resp = resp.on_hover_text(format!(
                                        "{}\n\nClick to connect · Drag onto canvas or a wire to place",
                                        comp.help
                                    ));
                                    if !busy {
                                        if resp.drag_started() {
                                            self.palette_drag = Some(comp);
                                        } else if resp.clicked() {
                                            to_add = Some(comp);
                                        } else if resp.secondary_clicked() {
                                            to_arm = Some(comp);
                                        }
                                    }

                                    let (star_rect, star_resp) = ui.allocate_exact_size(
                                        Vec2::new(STAR_W, 26.0),
                                        Sense::click(),
                                    );
                                    if star_resp.hovered() {
                                        ui.painter().rect_filled(
                                            star_rect,
                                            Rounding::same(6.0),
                                            pal.hover_row_bg,
                                        );
                                    }
                                    ui.painter().text(
                                        star_rect.center(),
                                        egui::Align2::CENTER_CENTER,
                                        if is_fav { "★" } else { "☆" },
                                        egui::FontId::proportional(12.0),
                                        if is_fav { pal.gold } else { pal.subtle },
                                    );
                                    if star_resp
                                        .on_hover_text(if is_fav {
                                            "Remove from Saved"
                                        } else {
                                            "Save component"
                                        })
                                        .clicked()
                                    {
                                        to_star = Some((comp.id, comp.name));
                                    }
                                });
                            }
                        }
                        if total_shown == 0 {
                            ui.add_space(12.0);
                            let msg = if self.only_favorites && self.favorites.is_empty() {
                                "No saved components yet. Click ☆ beside a component to save it."
                            } else {
                                "No matches. Clear the search or try another name."
                            };
                            ui.label(RichText::new(msg).size(12.0).color(pal.muted));
                        }
                    });

                if let Some(comp) = to_add {
                    self.add_node(Step::new(comp.id, &[]), None, None);
                }
                if let Some(comp) = to_arm {
                    self.armed_component = Some(comp);
                    self.set_status(
                        format!(
                            "Click the canvas or a wire to place {}. Press Esc to cancel.",
                            comp.name
                        ),
                        false,
                    );
                }
                if let Some((id, name)) = to_star {
                    self.toggle_favorite(id, name);
                }
            }
            LeftTab::Repository => {
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!busy, pal.secondary_button("+ New job"))
                        .clicked()
                    {
                        self.request_leave(LeaveAction::NewProject);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(pal.ghost_button("Refresh", pal.muted)).clicked() {
                            self.refresh_workspace_lists();
                        }
                    });
                });
                ui.add_space(8.0);

                let list_w = ui.available_width().max(120.0);
                egui::ScrollArea::vertical()
                    .id_salt("repo_scroll")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - 32.0).max(120.0))
                    .show(ui, |ui| {
                        let row_w = list_w.min(ui.available_width());
                        ui.set_max_width(row_w);
                        pal.card_frame().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(if self.is_git_repo {
                                        "Git repository"
                                    } else {
                                        "Git sync"
                                    })
                                    .size(12.5)
                                    .strong()
                                    .color(pal.ink),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if self.is_git_repo {
                                            theme::pill_badge(
                                                ui,
                                                "Active",
                                                pal.green_bg,
                                                pal.green_fg,
                                            );
                                        } else {
                                            theme::pill_badge(
                                                ui,
                                                "Off",
                                                pal.track_bg,
                                                pal.muted,
                                            );
                                        }
                                    },
                                );
                            });
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(if self.is_git_repo {
                                    "Commit & push saved jobs and contexts."
                                } else {
                                    "Initialize Git to version-control this workspace."
                                })
                                .size(11.5)
                                .color(pal.muted),
                            );
                            ui.add_space(8.0);
                            let card_btn_w = ui.available_width().min((row_w - 26.0).max(60.0));
                            let btn = if self.is_git_repo {
                                pal.primary_button("Commit & Push")
                                    .truncate()
                                    .min_size(Vec2::new(card_btn_w, 28.0))
                            } else {
                                pal.secondary_button("Setup Git repo")
                                    .truncate()
                                    .min_size(Vec2::new(card_btn_w, 28.0))
                            };
                            if ui.add_enabled(!busy, btn).clicked() {
                                self.git_dialog.open_dialog(ctx, &self.workspace);
                            }
                        });

                        ui.add_space(12.0);
                        let jobs = self.saved_projects.clone();
                        pal.section_heading(ui, "JOB DESIGNS", Some(jobs.len()));
                        ui.add_space(3.0);
                        if jobs.is_empty() {
                            ui.label(
                                RichText::new("Save a job (Ctrl+S) to see it here.")
                                    .size(11.5)
                                    .color(pal.muted),
                            );
                        } else {
                            for name in jobs {
                                let is_cur = self
                                    .saved_name
                                    .as_deref()
                                    .map(|s| s.to_lowercase() == name.to_lowercase())
                                    .unwrap_or(false);
                                let btn = egui::Button::new(
                                    RichText::new(&name)
                                        .size(12.5)
                                        .color(if is_cur { pal.accent } else { pal.ink }),
                                )
                                .fill(if is_cur {
                                    pal.accent_soft
                                } else {
                                    Color32::TRANSPARENT
                                })
                                .stroke(Stroke::NONE)
                                .truncate()
                                .min_size(Vec2::new(row_w, 26.0));
                                if ui.add_enabled(!busy, btn).clicked() {
                                    self.open_named_project(&name);
                                }
                            }
                        }

                        ui.add_space(12.0);
                        let files = self.input_files.clone();
                        pal.section_heading(ui, "INPUT FILES", Some(files.len()));
                        ui.add_space(3.0);
                        if files.is_empty() {
                            ui.label(
                                RichText::new(
                                    "Put CSV, TSV, XLSX, JSON, JSONL or XML in Input and refresh.",
                                )
                                .size(11.5)
                                .color(pal.muted),
                            );
                        } else {
                            for fname in files {
                                if ui
                                    .add_enabled(
                                        !busy,
                                        pal.ghost_button(&fname, pal.ink)
                                            .truncate()
                                            .min_size(Vec2::new(row_w, 25.0)),
                                    )
                                    .on_hover_text("Click to add matching reader step")
                                    .clicked()
                                {
                                    let lower = fname.to_ascii_lowercase();
                                    let step = if lower.ends_with(".xlsx") {
                                        Step::new("readExcel", &[&fname])
                                    } else if lower.ends_with(".json") {
                                        Step::new("readJson", &[&fname, "JSON"])
                                    } else if lower.ends_with(".jsonl") {
                                        Step::new("readJson", &[&fname, "JSONL"])
                                    } else if lower.ends_with(".xml") {
                                        Step::new("readXml", &[&fname])
                                    } else {
                                        Step::new("read", &[&fname])
                                    };
                                    self.add_node(step, None, None);
                                }
                            }
                        }

                        ui.add_space(12.0);
                        let ctxs = self.saved_contexts.clone();
                        pal.section_heading(ui, "CONTEXTS", Some(ctxs.len()));
                        ui.add_space(3.0);
                        if ctxs.is_empty() {
                            ui.label(
                                RichText::new("Save reusable context sets from Context.")
                                    .size(11.5)
                                    .color(pal.muted),
                            );
                        } else {
                            for cname in ctxs {
                                if ui
                                    .add_enabled(
                                        !busy,
                                        pal.ghost_button(&cname, pal.accent)
                                            .truncate()
                                            .min_size(Vec2::new(row_w, 25.0)),
                                    )
                                    .on_hover_text(format!("Apply context {} to current job", cname))
                                    .clicked()
                                {
                                    match self.workspace.open_context(&cname) {
                                        Ok(loaded) => {
                                            self.push_undo();
                                            self.project.context = Some(loaded);
                                            self.queue_preview();
                                            self.notify(
                                                format!("Applied context “{}”.", cname),
                                                false,
                                            );
                                        }
                                        Err(e) => self.notify(e.to_string(), true),
                                    }
                                }
                            }
                        }

                        ui.add_space(12.0);
                        let conns = self.saved_connections.clone();
                        pal.section_heading(ui, "DB CONNECTIONS", Some(conns.len()));
                        ui.add_space(3.0);
                        if conns.is_empty() {
                            ui.label(
                                RichText::new("Create a SQL Server, PostgreSQL, MySQL or ODBC profile.")
                                    .size(11.5)
                                    .color(pal.muted),
                            );
                        } else {
                            for dbname in conns {
                                if ui
                                    .add_enabled(
                                        !busy,
                                        pal.ghost_button(&dbname, pal.ink)
                                            .truncate()
                                            .min_size(Vec2::new(row_w, 25.0)),
                                    )
                                    .on_hover_text(format!("Add DB Input using {}", dbname))
                                    .clicked()
                                {
                                    self.add_node(
                                        Step::new("dbInput", &[&dbname, "SELECT * FROM "]),
                                        None,
                                        None,
                                    );
                                }
                            }
                        }
                        ui.add_space(8.0);
                        if ui
                            .add_enabled(
                                !busy,
                                pal.secondary_button("Manage DB connections")
                                    .truncate()
                                    .min_size(Vec2::new(row_w, 28.0)),
                            )
                            .clicked()
                        {
                            self.db_dialog.open_dialog(&self.workspace, None, None);
                        }
                        ui.add_space(4.0);
                        if ui
                            .add(
                                pal.ghost_button("Copy input folder path", pal.muted)
                                    .truncate()
                                    .min_size(Vec2::new(row_w, 26.0)),
                            )
                            .clicked()
                        {
                            ctx.copy_text(self.workspace.input_dir().display().to_string());
                            self.notify("Input folder path copied.", false);
                        }
                    });
            }
        }

        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            let tip = if self.left_tab == LeftTab::Repository {
                "Open a job, apply a context, or push to Git.".to_string()
            } else if let Some(armed) = self.armed_component {
                format!("Click canvas to place {}. Esc cancels.", armed.name)
            } else {
                "Click to connect · Drag onto canvas or wire.".to_string()
            };
            ui.label(RichText::new(tip).size(11.0).color(pal.muted));
            ui.separator();
        });
    }

    fn draw_designer_area(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        let busy = self.active_run.is_some();
        let has_steps = !self.project.steps.is_empty();

        // Designer sub-toolbar
        egui::Frame::none()
            .fill(pal.panel_bg)
            .stroke(Stroke::new(1.0_f32, pal.line))
            .inner_margin(Margin::symmetric(16.0, 7.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Designer").size(15.0).strong().color(pal.ink));
                    let n = self.project.steps.len();
                    theme::pill_badge(
                        ui,
                        &format!("{} {}", n, if n == 1 { "step" } else { "steps" }),
                        pal.track_bg,
                        pal.muted,
                    );
                    if busy {
                        if let Some(started) = self.run_started_at {
                            let elapsed = theme::format_duration_us(started.elapsed().as_micros());
                            let live_lbl = match self.last_run_rows {
                                Some(r) => format!(
                                    "▶ {}  ·  {} {}",
                                    elapsed,
                                    theme::format_count(r),
                                    if r == 1 { "row" } else { "rows" }
                                ),
                                None => format!("▶ {}", elapsed),
                            };
                            theme::pill_badge(ui, &live_lbl, pal.green_bg, pal.green_fg);
                        }
                    } else if let Some(us) = self.last_elapsed_us {
                        if has_steps {
                            let dur = theme::format_duration_us(us);
                            let lbl = match self.last_run_rows {
                                Some(r) => format!(
                                    "{}  ·  {} {}",
                                    dur,
                                    theme::format_count(r),
                                    if r == 1 { "row" } else { "rows" }
                                ),
                                None => dur,
                            };
                            theme::pill_badge(ui, &lbl, pal.green_bg, pal.green_fg);
                        }
                    }
                    if let Some(armed) = self.armed_component {
                        theme::pill_badge(
                            ui,
                            &format!("Placing {} · click canvas or wire", armed.name),
                            pal.accent_soft,
                            pal.accent,
                        );
                    } else if has_steps {
                        let find_pill = egui::Button::new(
                            RichText::new("Search components…  Ctrl+Alt+K")
                                .size(11.5)
                                .color(pal.muted),
                        )
                        .fill(pal.surface_alt)
                        .stroke(Stroke::new(1.0_f32, pal.line))
                        .rounding(Rounding::same(12.0));
                        if ui.add_enabled(!busy, find_pill).clicked() {
                            self.show_finder = true;
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!busy && has_steps, pal.secondary_button("Preview"))
                            .on_hover_text(
                                "Reload files and refresh all previews without writing (F6)",
                            )
                            .clicked()
                        {
                            self.refresh_workspace_lists();
                            self.start_run(ctx, false, true);
                        }
                        ui.separator();
                        if ui
                            .add_enabled(
                                !self.redo_stack.is_empty() && !busy,
                                pal.ghost_button("Redo", pal.ink),
                            )
                            .on_hover_text("Redo (Ctrl+Y)")
                            .clicked()
                        {
                            self.redo();
                        }
                        if ui
                            .add_enabled(
                                !self.undo_stack.is_empty() && !busy,
                                pal.ghost_button("Undo", pal.ink),
                            )
                            .on_hover_text("Undo (Ctrl+Z)")
                            .clicked()
                        {
                            self.undo();
                        }
                        ui.separator();
                        if ui
                            .add_enabled(has_steps, pal.ghost_button("Fit", pal.ink))
                            .on_hover_text("Fit job to canvas (Ctrl+0)")
                            .clicked()
                        {
                            self.fit_graph();
                        }
                        if ui
                            .add_enabled(has_steps && !busy, pal.ghost_button("Arrange", pal.ink))
                            .on_hover_text("Arrange nodes in execution order")
                            .clicked()
                        {
                            self.auto_arrange();
                        }
                    });
                });
            });

        self.draw_canvas(ui, pal);
    }

    fn draw_canvas(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        if self.project.steps.is_empty()
            && self.armed_component.is_none()
            && self.palette_drag.is_none()
        {
            if let Some(act) = self.flow_builder.show(ui, pal) {
                match act {
                    WelcomeAction::CreateFlow {
                        steps,
                        links,
                        selected,
                    } => {
                        self.push_undo();
                        self.project.steps = steps;
                        self.project.links = links;
                        self.selected = Some(selected);
                        self.auto_arrange();
                        self.fit_on_next_frame = true;
                        self.queue_preview();
                        self.notify("Created transformation flow.", false);
                    }
                    WelcomeAction::StartFile => {
                        self.add_node(Step::new("read", &[]), Some((180.0, 180.0)), None);
                    }
                    WelcomeAction::StartPaste => {
                        self.add_node(Step::new("paste", &[]), Some((180.0, 180.0)), None);
                    }
                    WelcomeAction::SalesExample => {
                        self.request_leave(LeaveAction::SalesExample);
                    }
                    WelcomeAction::BranchExample => {
                        self.request_leave(LeaveAction::BranchExample);
                    }
                }
            }
            return;
        }

        let (rect, bg_resp) = ui.allocate_exact_size(ui.available_size(), Sense::click_and_drag());
        self.last_canvas_size = rect.size();
        if self.fit_on_next_frame {
            self.fit_on_next_frame = false;
            self.fit_graph();
        }

        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, pal.canvas_bg);

        // Pan & zoom (before screen projection)
        if bg_resp.double_clicked() && self.armed_component.is_none() {
            self.fit_graph();
        }
        if bg_resp.dragged_by(egui::PointerButton::Middle)
            || (bg_resp.dragged_by(egui::PointerButton::Primary)
                && self.wire_drag.is_none()
                && self.palette_drag.is_none())
        {
            self.pan += bg_resp.drag_delta();
        }
        if bg_resp.hovered() {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll.abs() > 0.1 {
                let factor = (1.0 + scroll * 0.0015).clamp(0.85, 1.15);
                self.zoom = (self.zoom * factor).clamp(0.45, 1.8);
            }
        }

        let pan = self.pan;
        let zoom = self.zoom;

        // Subtle dot grid
        let step_grid = (22.0 * zoom).clamp(11.0, 44.0);
        let mut gx = rect.left() + pan.x.rem_euclid(step_grid);
        while gx < rect.right() {
            let mut gy = rect.top() + pan.y.rem_euclid(step_grid);
            while gy < rect.bottom() {
                painter.circle_filled(Pos2::new(gx, gy), 0.9, pal.canvas_dot);
                gy += step_grid;
            }
            gx += step_grid;
        }

        let to_screen = move |x: f64, y: f64| -> Pos2 {
            Pos2::new(
                rect.left() + pan.x + (x as f32) * zoom,
                rect.top() + pan.y + (y as f32) * zoom,
            )
        };

        let port_pos = move |step: &Step, is_out: bool, port_idx: usize, reject: bool| -> Pos2 {
            let tl = to_screen(step.x, step.y);
            let w = NODE_W * zoom;
            let h = NODE_H * zoom;
            if is_out {
                let y = if reject { tl.y + h * 0.74 } else { tl.y + h * 0.42 };
                Pos2::new(tl.x + w, y)
            } else {
                let count = component_by_id(&step.id).map(|d| d.input_count()).unwrap_or(1);
                let y = if count == 2 {
                    if port_idx == 0 {
                        tl.y + h * 0.34
                    } else {
                        tl.y + h * 0.72
                    }
                } else {
                    tl.y + h * 0.50
                };
                Pos2::new(tl.x, y)
            }
        };

        // Detect hovered link if dragging a 1-input transformation from palette
        let pointer_pos = ui.ctx().pointer_latest_pos();
        let drag_can_splice = self
            .palette_drag
            .map(|c| c.input_count() == 1 && !c.is_output())
            .unwrap_or(false);
        let mut drop_link_hit: Option<usize> = None;
        if drag_can_splice {
            if let Some(pt) = pointer_pos {
                if rect.contains(pt) {
                    let mut best_d = 18.0_f32;
                    for (li, link) in self.project.links.iter().enumerate() {
                        let Some(fi) = self.project.steps.iter().position(|s| s.key == link.from) else { continue };
                        let Some(ti) = self.project.steps.iter().position(|s| s.key == link.to) else { continue };
                        let p0 = port_pos(&self.project.steps[fi], true, 0, link.reject);
                        let p3 = port_pos(&self.project.steps[ti], false, link.port, false);
                        let dx = ((p3.x - p0.x).abs() * 0.45).max(40.0 * zoom);
                        let d = theme::bezier_distance(
                            p0,
                            Pos2::new(p0.x + dx, p0.y),
                            Pos2::new(p3.x - dx, p3.y),
                            p3,
                            pt,
                        );
                        if d < best_d {
                            best_d = d;
                            drop_link_hit = Some(li);
                        }
                    }
                }
            }
        }

        // Complete palette drag-and-drop onto canvas or wire
        if let Some(drag_comp) = self.palette_drag {
            if ui.input(|i| i.pointer.any_released()) {
                if let Some(pt) = pointer_pos {
                    if rect.contains(pt) {
                        if let Some(li) = drop_link_hit {
                            self.add_node(Step::new(drag_comp.id, &[]), None, Some(li));
                        } else {
                            let cx = ((pt.x - rect.left() - pan.x) / zoom) as f64;
                            let cy = ((pt.y - rect.top() - pan.y) / zoom) as f64;
                            self.add_node(Step::new(drag_comp.id, &[]), Some((cx, cy)), None);
                        }
                        return;
                    }
                }
            }
        }

        // Armed click-to-place or click empty canvas to deselect
        if bg_resp.clicked() {
            if let Some(armed) = self.armed_component {
                if let Some(pos) = bg_resp.interact_pointer_pos() {
                    let cx = ((pos.x - rect.left() - pan.x) / zoom) as f64;
                    let cy = ((pos.y - rect.top() - pan.y) / zoom) as f64;
                    self.add_node(Step::new(armed.id, &[]), Some((cx, cy)), None);
                    return;
                }
            } else {
                self.selected = None;
                self.edit_undo_unit = None;
            }
        }

        // Draw links with real-time row counts, animated data packets & lineage focus
        let selected_key = self
            .selected
            .and_then(|i| self.project.steps.get(i))
            .map(|s| s.key.clone());
        let mut link_insert_idx: Option<usize> = None;
        let mut link_rename_idx: Option<usize> = None;
        let mut link_cut_idx: Option<usize> = None;
        let mut inspect_link: Option<(usize, bool)> = None;
        let links_snapshot = self.project.links.clone();
        let anim_time = ui.input(|i| i.time);
        let run_active = self.active_run.is_some();
        let pulse_intensity = if run_active {
            1.0_f32
        } else if let Some(until) = self.flow_pulse_until {
            let rem = until.saturating_duration_since(Instant::now()).as_secs_f32();
            (rem / 1.4).clamp(0.0, 1.0)
        } else {
            0.0_f32
        };

        for (li, link) in links_snapshot.iter().enumerate() {
            let Some(fi) = self.project.steps.iter().position(|s| s.key == link.from) else { continue };
            let Some(ti) = self.project.steps.iter().position(|s| s.key == link.to) else { continue };
            let src_step = &self.project.steps[fi];
            let dst_step = &self.project.steps[ti];
            let p0 = port_pos(src_step, true, 0, link.reject);
            let p3 = port_pos(dst_step, false, link.port, false);
            let dx = ((p3.x - p0.x).abs() * 0.45).max(44.0 * zoom);
            let p1 = Pos2::new(p0.x + dx, p0.y);
            let p2 = Pos2::new(p3.x - dx, p3.y);
            let is_drop_target = drop_link_hit == Some(li);
            let is_adjacent = selected_key
                .as_deref()
                .map(|k| link.from == k || link.to == k)
                .unwrap_or(true);

            let src_tel = self.step_telemetry.get(fi);
            let dst_tel = self.step_telemetry.get(ti);
            let src_running = run_active
                && src_tel.map(|t| t.phase == StepRunPhase::Running).unwrap_or(false);
            let dst_running = run_active
                && dst_tel.map(|t| t.phase == StepRunPhase::Running).unwrap_or(false);
            let dst_canceled = !run_active
                && dst_tel.map(|t| t.phase == StepRunPhase::Canceled).unwrap_or(false);
            let src_canceled = !run_active
                && src_tel.map(|t| t.phase == StepRunPhase::Canceled).unwrap_or(false);
            let link_canceled = (dst_canceled || src_canceled) && !link.reject;
            let finished_rows: Option<usize> = if link.reject {
                self.rejected.get(&src_step.key).map(|r| r.total_rows)
            } else {
                self.frames.get(fi).and_then(|f| f.as_ref()).map(|f| f.total_rows)
            };

            // Determine live transfer state (row count + live runtime) on this link
            let (live_streaming, link_rows_label, link_runtime_label, link_rate_str): (
                bool,
                Option<String>,
                Option<String>,
                String,
            ) = if dst_running && !link.reject {
                if let Some(dt) = dst_tel {
                    let rt = dt.current_elapsed_us().map(theme::format_duration_us);
                    let rate = dt.rows_per_sec.map(theme::format_rate).unwrap_or_default();
                    let rows_lbl = if let Some(tot) = dt.live_total {
                        format!(
                            "▶ {} / {} rows",
                            theme::format_count(dt.live_rows),
                            theme::format_count(tot)
                        )
                    } else if let Some(rows) = finished_rows {
                        format!(
                            "▶ {} {}",
                            theme::format_count(rows),
                            if rows == 1 { "row" } else { "rows" }
                        )
                    } else {
                        "▶ 0 rows".into()
                    };
                    (true, Some(rows_lbl), rt, rate)
                } else {
                    (false, None, None, String::new())
                }
            } else if src_running && !link.reject {
                if let Some(st) = src_tel {
                    let rt = st.current_elapsed_us().map(theme::format_duration_us);
                    let rate = st.rows_per_sec.map(theme::format_rate).unwrap_or_default();
                    let rows_lbl = format!(
                        "▶ {} {}",
                        theme::format_count(st.live_rows),
                        if st.live_rows == 1 { "row" } else { "rows" }
                    );
                    (true, Some(rows_lbl), rt, rate)
                } else {
                    (false, None, None, String::new())
                }
            } else if dst_canceled && !link.reject {
                let dt = dst_tel.unwrap();
                let rt = dt
                    .current_elapsed_us()
                    .map(|us| format!("Stopped · {}", theme::format_duration_us(us)))
                    .or_else(|| Some("Stopped".into()));
                let rows_lbl = if let Some(tot) = dt.live_total {
                    format!(
                        "■ {} / {} rows",
                        theme::format_count(dt.live_rows),
                        theme::format_count(tot)
                    )
                } else {
                    format!("■ {} rows", theme::format_count(dt.live_rows))
                };
                (false, Some(rows_lbl), rt, String::new())
            } else if src_canceled && !link.reject {
                let st = src_tel.unwrap();
                let rt = st
                    .current_elapsed_us()
                    .map(|us| format!("Stopped · {}", theme::format_duration_us(us)))
                    .or_else(|| Some("Stopped".into()));
                let rows_lbl = format!("■ {} rows", theme::format_count(st.live_rows));
                (false, Some(rows_lbl), rt, String::new())
            } else if let Some(rows) = finished_rows {
                let rt = src_tel
                    .and_then(|t| t.current_elapsed_us())
                    .map(theme::format_duration_us);
                let rate = src_tel
                    .and_then(|t| t.rows_per_sec)
                    .map(theme::format_rate)
                    .unwrap_or_default();
                let label = format!(
                    "{} {}",
                    theme::format_count(rows),
                    if rows == 1 { "row" } else { "rows" }
                );
                (false, Some(label), rt, rate)
            } else {
                (false, None, None, String::new())
            };

            let base_color = if is_drop_target {
                pal.accent
            } else if live_streaming {
                if link.reject {
                    pal.reject_ink
                } else {
                    Color32::from_rgb(0x10, 0xB9, 0x81)
                }
            } else if link_canceled {
                pal.amber_fg
            } else if link.reject {
                pal.reject_ink
            } else if link.port == 1 {
                pal.lookup_ink
            } else {
                pal.accent
            };
            let color = if is_drop_target || is_adjacent || live_streaming {
                base_color
            } else {
                Color32::from_rgba_unmultiplied(base_color.r(), base_color.g(), base_color.b(), 125)
            };
            let stroke_w = if is_drop_target {
                3.6
            } else if live_streaming {
                2.8
            } else if is_adjacent && selected_key.is_some() {
                2.4
            } else {
                1.9
            } * zoom;

            theme::paint_bezier_wire(
                &painter,
                p0,
                p1,
                p2,
                p3,
                color,
                stroke_w,
                link.reject,
                zoom,
            );

            // Animated data packets gliding from task to task
            let should_animate = live_streaming
                || (pulse_intensity > 0.01 && finished_rows.unwrap_or(0) > 0);
            if should_animate {
                let intensity = if live_streaming { 1.0 } else { pulse_intensity };
                theme::paint_bezier_flow_packets(
                    &painter,
                    p0,
                    p1,
                    p2,
                    p3,
                    base_color,
                    anim_time + (li as f64 * 0.17),
                    intensity,
                    zoom,
                );
            }

            // Midpoint caption + live row count & runtime badge
            let mid = theme::bezier_point(p0, p1, p2, p3, 0.5);
            let custom_name = link.name.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let role_tag = if link.reject {
                "Reject"
            } else if link.port == 1 {
                "Lookup"
            } else {
                "Main"
            };
            let caption: String = if is_drop_target {
                "+ Insert here".to_string()
            } else if let Some(ref count_lbl) = link_rows_label {
                if let Some(name) = custom_name {
                    format!("{} · {}", name, count_lbl)
                } else if link.reject {
                    format!("Reject · {}", count_lbl)
                } else if link.port == 1 {
                    format!("Lookup · {}", count_lbl)
                } else {
                    count_lbl.clone()
                }
            } else {
                custom_name.unwrap_or(role_tag).to_string()
            };

            let sub_line: Option<String> = if is_drop_target {
                None
            } else {
                link_runtime_label.as_ref().map(|rt| {
                    if !link_rate_str.is_empty() {
                        format!("{} · {}", rt, link_rate_str)
                    } else {
                        rt.clone()
                    }
                })
            };

            let txt_col = if is_drop_target {
                Color32::WHITE
            } else if live_streaming {
                pal.green_fg
            } else if link_canceled {
                pal.amber_fg
            } else {
                color
            };
            let sub_col = if live_streaming {
                pal.green_fg
            } else {
                pal.muted
            };
            let max_pill_w = 210.0 * zoom;
            let pill_pad_x = 9.0 * zoom;
            let max_pill_text_w = (max_pill_w - pill_pad_x * 2.0).max(20.0 * zoom);
            let cap_galley = layout_single_line_elided(
                &painter,
                &caption,
                egui::FontId::proportional(10.0 * zoom),
                txt_col,
                max_pill_text_w,
            );
            let sub_galley = sub_line.as_ref().map(|sub| {
                layout_single_line_elided(
                    &painter,
                    sub,
                    egui::FontId::monospace(8.8 * zoom),
                    sub_col,
                    max_pill_text_w,
                )
            });
            let text_w = cap_galley
                .size()
                .x
                .max(sub_galley.as_ref().map(|g| g.size().x).unwrap_or(0.0));
            let pill_w = (text_w + pill_pad_x * 2.0).clamp(58.0 * zoom, max_pill_w);
            let pill_h = if let Some(ref sg) = sub_galley {
                (cap_galley.size().y + sg.size().y + 6.0 * zoom).max(30.0 * zoom)
            } else {
                (cap_galley.size().y + 6.0 * zoom).max(20.0 * zoom)
            };
            let horiz_gap = (p3.x - p0.x).abs();
            let pill_center = if horiz_gap < pill_w + 26.0 * zoom {
                Pos2::new(mid.x, mid.y - (pill_h * 0.5 + 10.0 * zoom))
            } else {
                mid
            };
            let pill_rect = Rect::from_center_size(pill_center, Vec2::new(pill_w, pill_h));
            let pill_resp = ui.interact(pill_rect, ui.id().with(("link_pill", li)), Sense::click());
            let fill = if is_drop_target {
                pal.accent
            } else if live_streaming {
                if pal.dark {
                    Color32::from_rgb(0x0F, 0x3D, 0x2E)
                } else {
                    pal.green_bg
                }
            } else if link_canceled {
                pal.amber_bg
            } else if pill_resp.hovered() {
                pal.accent_soft
            } else {
                pal.node_bg
            };
            painter.rect_filled(pill_rect, Rounding::same(9.0 * zoom), fill);
            painter.rect_stroke(
                pill_rect,
                Rounding::same(9.0 * zoom),
                Stroke::new(if live_streaming { 1.4_f32 } else { 1.0_f32 }, color),
            );
            if let Some(sg) = sub_galley {
                let gap = 1.0 * zoom;
                let total_h = cap_galley.size().y + sg.size().y + gap;
                let top_y = pill_center.y - total_h * 0.5;
                let cap_pos = Pos2::new(pill_center.x - cap_galley.size().x * 0.5, top_y);
                let sub_pos = Pos2::new(
                    pill_center.x - sg.size().x * 0.5,
                    top_y + cap_galley.size().y + gap,
                );
                painter.galley(cap_pos, cap_galley, txt_col);
                painter.galley(sub_pos, sg, sub_col);
            } else {
                let cap_pos = pill_center - cap_galley.size() * 0.5;
                painter.galley(cap_pos, cap_galley, txt_col);
            }
            let timing_tip = sub_line
                .as_deref()
                .map(|s| format!("  ({})", s))
                .unwrap_or_default();
            pill_resp.clone().on_hover_text(format!(
                "{} → {} ({})\n{}{}\nClick to inspect rows · Right-click to insert, rename, or disconnect.",
                src_step.display_name(),
                dst_step.display_name(),
                role_tag,
                caption,
                timing_tip
            ));
            if let Some(armed) = self.armed_component {
                if pill_resp.clicked() && armed.input_count() == 1 && !armed.is_output() {
                    self.add_node(Step::new(armed.id, &[]), None, Some(li));
                    return;
                }
            } else if pill_resp.clicked() {
                inspect_link = Some((fi, link.reject));
            }
            pill_resp.context_menu(|ui| {
                if ui.button("Inspect rows on this link").clicked() {
                    inspect_link = Some((fi, link.reject));
                    ui.close_menu();
                }
                ui.separator();
                if ui.button("Insert transformation…").clicked() {
                    link_insert_idx = Some(li);
                    ui.close_menu();
                }
                if ui.button("Name connection…").clicked() {
                    link_rename_idx = Some(li);
                    ui.close_menu();
                }
                ui.separator();
                if ui.button(RichText::new("Disconnect").color(pal.red)).clicked() {
                    link_cut_idx = Some(li);
                    ui.close_menu();
                }
            });
        }

        // Active wire drag preview
        if let Some(ref wd) = self.wire_drag {
            if let Some(src) = self.project.steps.get(wd.from_idx) {
                let p0 = port_pos(src, true, 0, wd.reject);
                if let Some(pointer) = pointer_pos {
                    let dx = ((pointer.x - p0.x).abs() * 0.45).max(40.0);
                    let color = if wd.reject { pal.reject_ink } else { pal.accent };
                    theme::paint_bezier_wire(
                        &painter,
                        p0,
                        Pos2::new(p0.x + dx, p0.y),
                        Pos2::new(pointer.x - dx, pointer.y),
                        pointer,
                        color,
                        2.2,
                        wd.reject,
                        zoom,
                    );
                }
            }
        }

        // Draw node cards (sleek left-vertical family rail + vector tile + status pill)
        let mut open_map_idx: Option<usize> = None;
        let mut ctx_change_idx: Option<usize> = None;
        let mut ctx_rename_idx: Option<usize> = None;
        let mut ctx_dup_idx: Option<usize> = None;
        let mut ctx_copy_idx: Option<usize> = None;
        let mut ctx_del_idx: Option<usize> = None;
        let mut finish_wire: Option<(usize, usize)> = None;
        let step_count = self.project.steps.len();

        for i in 0..step_count {
            let step = self.project.steps[i].clone();
            let def = component_by_id(&step.id);
            let (fam_bg, fam_fg) = def
                .map(|d| pal.family_colors(d.family))
                .unwrap_or((pal.track_bg, pal.muted));
            let tl = to_screen(step.x, step.y);
            let node_rect = Rect::from_min_size(tl, Vec2::new(NODE_W * zoom, NODE_H * zoom));

            let is_selected = self.selected == Some(i);
            let is_failed = self.failed_index == i as isize && self.last_error.is_some();

            let resp = ui.interact(node_rect, ui.id().with(("node", i)), Sense::click_and_drag());
            if resp.clicked() {
                self.selected = Some(i);
                self.edit_undo_unit = None;
            }
            if resp.double_clicked() {
                if step.id == "map" {
                    open_map_idx = Some(i);
                } else {
                    ctx_rename_idx = Some(i);
                }
            }
            if resp.dragged_by(egui::PointerButton::Primary)
                && self.wire_drag.is_none()
                && self.palette_drag.is_none()
            {
                let d = resp.drag_delta() / zoom;
                self.project.steps[i].x = (self.project.steps[i].x + d.x as f64).max(0.0);
                self.project.steps[i].y = (self.project.steps[i].y + d.y as f64).max(0.0);
                self.dirty = true;
            }

            let preview = self.frames.get(i).and_then(|f| f.as_ref());
            let title = step.display_name();
            let summary = if def.map(|d| d.name) == Some(title.as_str()) {
                let s = step.summary();
                if def.map(|d| d.is_writer()).unwrap_or(false) && s.starts_with("Output\\") {
                    s["Output\\".len()..].to_string()
                } else if let Some(frame) = preview {
                    if step.id == "sample" || step.id == "map" {
                        format!(
                            "{} {}",
                            frame.headers.len(),
                            if frame.headers.len() == 1 {
                                "column"
                            } else {
                                "columns"
                            }
                        )
                    } else {
                        s
                    }
                } else {
                    s
                }
            } else {
                def.map(|d| d.name.to_string()).unwrap_or_default()
            };

            let step_tel = self.step_telemetry.get(i);
            let is_running = run_active
                && step_tel
                    .map(|t| t.phase == StepRunPhase::Running)
                    .unwrap_or(false);
            let is_canceled = !run_active
                && step_tel
                    .map(|t| t.phase == StepRunPhase::Canceled)
                    .unwrap_or(false);
            let run_progress: Option<f32> = if is_running {
                step_tel.and_then(|t| {
                    t.live_total
                        .filter(|&tot| tot > 0)
                        .map(|tot| (t.live_rows as f32 / tot as f32).clamp(0.0, 1.0))
                })
            } else {
                None
            };
            let (stats_text, stats_bg, stats_fg) = if is_failed {
                ("Check step".to_string(), pal.red_soft_bg, pal.red_fg)
            } else if is_running {
                let lbl = match step_tel {
                    Some(t) if t.live_total.unwrap_or(0) > 0 => format!(
                        "▶ {} / {}",
                        theme::format_count(t.live_rows),
                        theme::format_count(t.live_total.unwrap_or(0))
                    ),
                    Some(t) if t.live_rows > 0 => {
                        format!("▶ {}", theme::format_count(t.live_rows))
                    }
                    _ => "Running…".to_string(),
                };
                (lbl, pal.green_bg, pal.green_fg)
            } else if is_canceled {
                let lbl = match step_tel {
                    Some(t) if t.live_total.unwrap_or(0) > 0 => format!(
                        "■ {} / {}",
                        theme::format_count(t.live_rows),
                        theme::format_count(t.live_total.unwrap_or(0))
                    ),
                    Some(t) if t.live_rows > 0 => {
                        format!("■ {}", theme::format_count(t.live_rows))
                    }
                    _ => "Stopped".to_string(),
                };
                (lbl, pal.amber_bg, pal.amber_fg)
            } else if let Some(frame) = preview {
                (
                    format!(
                        "{} {}",
                        theme::format_count(frame.total_rows),
                        if frame.total_rows == 1 { "row" } else { "rows" }
                    ),
                    pal.accent_soft,
                    pal.accent,
                )
            } else {
                ("No preview".to_string(), pal.track_bg, pal.muted)
            };

            let step_runtime_text: Option<String> = step_tel
                .and_then(|t| t.current_elapsed_us())
                .map(theme::format_duration_us);
            let timing_note = step_runtime_text
                .as_ref()
                .map(|dur| {
                    let rate = step_tel
                        .and_then(|t| t.rows_per_sec)
                        .map(theme::format_rate)
                        .filter(|s| !s.is_empty())
                        .map(|s| format!(" · {}", s))
                        .unwrap_or_default();
                    format!(" ({}{})", dur, rate)
                })
                .unwrap_or_default();
            let tip = format!(
                "{} · {}\n{}\n{}{}",
                def.map(|d| d.flow_role()).unwrap_or("Step"),
                title,
                step.summary(),
                stats_text,
                timing_note
            );
            let hovered = resp.hovered();
            resp.clone().on_hover_text(tip);
            resp.context_menu(|ui| {
                if step.id == "map" && ui.button("Edit mapping…").clicked() {
                    open_map_idx = Some(i);
                    ui.close_menu();
                }
                if let Some(d) = def {
                    if ui.button(format!("{}…", change_caption(d))).clicked() {
                        ctx_change_idx = Some(i);
                        ui.close_menu();
                    }
                }
                if ui.button("Rename…").clicked() {
                    ctx_rename_idx = Some(i);
                    ui.close_menu();
                }
                if ui.button("Duplicate").clicked() {
                    ctx_dup_idx = Some(i);
                    ui.close_menu();
                }
                if ui.button("Copy").clicked() {
                    ctx_copy_idx = Some(i);
                    ui.close_menu();
                }
                ui.separator();
                if ui.button(RichText::new("Remove").color(pal.red)).clicked() {
                    ctx_del_idx = Some(i);
                    ui.close_menu();
                }
            });

            // Elevation shadow / selection glow / live-running pulse
            let running_col = Color32::from_rgb(0x10, 0xB9, 0x81);
            let shadow_col = if is_failed {
                Color32::from_rgba_unmultiplied(220, 38, 38, if pal.dark { 70 } else { 32 })
            } else if is_running {
                let pulse = (0.5 + 0.5 * (anim_time * 6.0).sin()) as f32;
                Color32::from_rgba_unmultiplied(
                    16,
                    185,
                    129,
                    (36.0 + pulse * 48.0) as u8,
                )
            } else if is_selected {
                Color32::from_rgba_unmultiplied(37, 99, 235, if pal.dark { 75 } else { 36 })
            } else {
                Color32::from_black_alpha(if pal.dark { 65 } else { 15 })
            };
            painter.rect_filled(
                node_rect.translate(Vec2::new(0.0, 2.5 * zoom)),
                Rounding::same(10.0 * zoom),
                shadow_col,
            );

            let card_fill = if is_selected {
                pal.active_card_bg
            } else {
                pal.node_bg
            };
            let border = if is_failed {
                Stroke::new(2.2_f32, pal.red)
            } else if is_running {
                Stroke::new(2.2_f32, running_col)
            } else if is_canceled {
                Stroke::new(1.8_f32, pal.amber_fg)
            } else if is_selected {
                Stroke::new(2.0_f32, pal.accent)
            } else if hovered {
                Stroke::new(1.5_f32, pal.accent_border)
            } else {
                Stroke::new(1.0_f32, pal.line_strong)
            };
            painter.rect_filled(node_rect, Rounding::same(9.0 * zoom), card_fill);
            painter.rect_stroke(node_rect, Rounding::same(9.0 * zoom), border);

            // Live progress bar along bottom edge while task is running
            if is_running {
                let bar_h = 3.0 * zoom;
                let bar_y = node_rect.bottom() - bar_h - 1.0;
                let bar_x0 = node_rect.left() + 8.0 * zoom;
                let bar_w = (node_rect.width() - 16.0 * zoom).max(12.0);
                let track = Rect::from_min_size(Pos2::new(bar_x0, bar_y), Vec2::new(bar_w, bar_h));
                painter.rect_filled(track, Rounding::same(1.5 * zoom), pal.track_bg);
                if let Some(frac) = run_progress {
                    let fill_r = Rect::from_min_size(
                        Pos2::new(bar_x0, bar_y),
                        Vec2::new((bar_w * frac).max(6.0 * zoom), bar_h),
                    );
                    painter.rect_filled(fill_r, Rounding::same(1.5 * zoom), running_col);
                } else {
                    let seg_w = bar_w * 0.32;
                    let phase = ((anim_time * 1.4) % 1.0) as f32;
                    let seg_x = bar_x0 + (bar_w - seg_w) * phase;
                    let fill_r =
                        Rect::from_min_size(Pos2::new(seg_x, bar_y), Vec2::new(seg_w, bar_h));
                    painter.rect_filled(fill_r, Rounding::same(1.5 * zoom), running_col);
                }
            }

            // Sleek left vertical family accent bar
            let rail = Rect::from_min_size(
                Pos2::new(tl.x + 1.0, tl.y + 8.0 * zoom),
                Vec2::new(3.5 * zoom, (NODE_H - 16.0) * zoom),
            );
            painter.rect_filled(rail, Rounding::same(2.0 * zoom), fam_fg);

            // Vector family icon tile
            let tile_sz = 28.0 * zoom;
            let tile_r = Rect::from_min_size(
                Pos2::new(tl.x + 13.0 * zoom, tl.y + 12.0 * zoom),
                Vec2::splat(tile_sz),
            );
            theme::paint_family_tile(
                &painter,
                tile_r,
                pal,
                def.map(|d| d.family).unwrap_or(""),
                &step.id,
            );

            // Stage micro-label
            let role_label = format!(
                "{:02} {}",
                i + 1,
                def.map(|d| d.flow_role().to_uppercase()).unwrap_or_default()
            );
            painter.text(
                Pos2::new(tl.x + 48.0 * zoom, tl.y + 13.0 * zoom),
                egui::Align2::LEFT_TOP,
                role_label,
                egui::FontId::proportional(9.5 * zoom),
                pal.muted,
            );

            // Right-aligned status pill
            let badge_pad_x = 6.0 * zoom;
            let max_badge_w = 118.0 * zoom;
            let stats_galley = layout_single_line_elided(
                &painter,
                &stats_text,
                egui::FontId::proportional(9.5 * zoom),
                stats_fg,
                (max_badge_w - badge_pad_x * 2.0).max(20.0 * zoom),
            );
            let badge_w =
                (stats_galley.size().x + badge_pad_x * 2.0).clamp(46.0 * zoom, max_badge_w);
            let badge_h = (stats_galley.size().y + 4.0 * zoom).max(16.0 * zoom);
            let badge_r = Rect::from_min_size(
                Pos2::new(
                    node_rect.right() - badge_w - 10.0 * zoom,
                    tl.y + 11.0 * zoom,
                ),
                Vec2::new(badge_w, badge_h),
            );
            painter.rect_filled(badge_r, Rounding::same(8.0 * zoom), stats_bg);
            painter.galley(
                badge_r.center() - stats_galley.size() * 0.5,
                stats_galley,
                stats_fg,
            );

            // Title (single-line pixel-accurate elision so CJK/wide glyphs never overflow)
            let title_x = tl.x + 48.0 * zoom;
            let title_max_w = (node_rect.right() - title_x - 10.0 * zoom).max(24.0 * zoom);
            let title_galley = layout_single_line_elided(
                &painter,
                &title,
                egui::FontId::proportional(13.0 * zoom),
                pal.ink,
                title_max_w,
            );
            painter.galley(Pos2::new(title_x, tl.y + 27.0 * zoom), title_galley, pal.ink);

            // Measure bottom-right runtime pill first so summary fits exact remaining width
            let (rt_pill, summary_right_reserve) = if let Some(ref rt_text) = step_runtime_text {
                let (rt_bg, rt_fg) = if is_running {
                    (pal.green_bg, pal.green_fg)
                } else {
                    (pal.track_bg, pal.muted)
                };
                let rt_pad_x = 6.0 * zoom;
                let max_rt_w = 88.0 * zoom;
                let rt_galley = layout_single_line_elided(
                    &painter,
                    rt_text,
                    egui::FontId::monospace(9.0 * zoom),
                    rt_fg,
                    (max_rt_w - rt_pad_x * 2.0).max(20.0 * zoom),
                );
                let rt_w = (rt_galley.size().x + rt_pad_x * 2.0).clamp(38.0 * zoom, max_rt_w);
                let rt_h = (rt_galley.size().y + 4.0 * zoom).max(16.0 * zoom);
                let rt_r = Rect::from_min_size(
                    Pos2::new(
                        node_rect.right() - rt_w - 10.0 * zoom,
                        tl.y + 55.5 * zoom,
                    ),
                    Vec2::new(rt_w, rt_h),
                );
                (Some((rt_galley, rt_r, rt_bg, rt_fg)), rt_w + 16.0 * zoom)
            } else {
                (None, 12.0 * zoom)
            };

            let summary_x = tl.x + 14.0 * zoom;
            let summary_max_w =
                (node_rect.right() - summary_x - summary_right_reserve).max(24.0 * zoom);
            let summary_galley = layout_single_line_elided(
                &painter,
                &summary,
                egui::FontId::proportional(10.5 * zoom),
                pal.muted,
                summary_max_w,
            );
            painter.galley(
                Pos2::new(summary_x, tl.y + 57.0 * zoom),
                summary_galley,
                pal.muted,
            );

            // Bottom-right runtime pill on every task card (ticks live while running!)
            if let Some((rt_galley, rt_r, rt_bg, rt_fg)) = rt_pill {
                painter.rect_filled(rt_r, Rounding::same(6.0 * zoom), rt_bg);
                painter.galley(rt_r.center() - rt_galley.size() * 0.5, rt_galley, rt_fg);
            }

            // Input ports
            let in_count = def.map(|d| d.input_count()).unwrap_or(0);
            for p in 0..in_count {
                let ppos = port_pos(&step, false, p, false);
                let pr = Rect::from_center_size(ppos, Vec2::splat(16.0 * zoom));
                let presp = ui.interact(pr, ui.id().with(("in_port", i, p)), Sense::hover());
                let stroke_col = if p == 1 { pal.lookup_ink } else { fam_fg };
                let fill = if presp.hovered() && self.wire_drag.is_some() {
                    pal.accent
                } else {
                    fam_bg
                };
                let r = if presp.hovered() && self.wire_drag.is_some() {
                    6.8
                } else {
                    5.4
                } * zoom;
                painter.circle_filled(ppos, r, fill);
                painter.circle_stroke(ppos, r, Stroke::new(1.5_f32, stroke_col));
                if self.wire_drag.is_some() && presp.hovered() {
                    let lbl = if p == 1 {
                        if step.id == "unionRows" {
                            "Second"
                        } else {
                            "Lookup"
                        }
                    } else {
                        "Main"
                    };
                    painter.text(
                        ppos - Vec2::new(10.0 * zoom, 0.0),
                        egui::Align2::RIGHT_CENTER,
                        lbl,
                        egui::FontId::proportional(10.0 * zoom),
                        stroke_col,
                    );
                    if ui.input(|inp| inp.pointer.any_released()) {
                        finish_wire = Some((i, p));
                    }
                }
            }

            // Output ports
            if !def.map(|d| d.is_output()).unwrap_or(false) {
                let main_pos = port_pos(&step, true, 0, false);
                let mr = Rect::from_center_size(main_pos, Vec2::splat(16.0 * zoom));
                let mresp = ui
                    .interact(mr, ui.id().with(("out_main", i)), Sense::drag())
                    .on_hover_text("Drag to connect Main output");
                let r = if mresp.hovered() { 6.6 } else { 5.4 } * zoom;
                painter.circle_filled(main_pos, r, pal.accent);
                painter.circle_stroke(main_pos, r, Stroke::new(1.5_f32, pal.node_bg));
                if mresp.drag_started() {
                    self.wire_drag = Some(WireDrag {
                        from_idx: i,
                        reject: false,
                    });
                }

                if def.map(|d| d.has_reject()).unwrap_or(false) {
                    let rej_pos = port_pos(&step, true, 0, true);
                    let rr = Rect::from_center_size(rej_pos, Vec2::splat(16.0 * zoom));
                    let rresp = ui
                        .interact(rr, ui.id().with(("out_rej", i)), Sense::drag())
                        .on_hover_text("Drag to connect Reject output");
                    let rr_sz = if rresp.hovered() { 6.6 } else { 5.4 } * zoom;
                    painter.circle_filled(rej_pos, rr_sz, pal.reject_ink);
                    painter.circle_stroke(rej_pos, rr_sz, Stroke::new(1.5_f32, pal.node_bg));
                    if rresp.drag_started() {
                        self.wire_drag = Some(WireDrag {
                            from_idx: i,
                            reject: true,
                        });
                    }
                }
            }
        }

        // Interactive Mini-Map (bottom-left when >= 2 nodes and canvas is tall enough)
        if self.project.steps.len() >= 2 && rect.height() > 210.0 && rect.width() > 420.0 {
            self.draw_minimap(ui, rect, pal);
        } else {
            painter.text(
                Pos2::new(rect.left() + 14.0, rect.bottom() - 14.0),
                egui::Align2::LEFT_BOTTOM,
                "Drag ports to wire · Drag tools onto a link to insert · Double-click canvas to fit",
                egui::FontId::proportional(11.0),
                pal.subtle,
            );
        }

        // Floating Toast Notification (top-center of canvas)
        if let Some(ref toast) = self.toast {
            let max_toast_w = (rect.width() - 32.0).clamp(160.0, 520.0);
            let pad_x = 16.0;
            let pad_y = 7.0;
            let max_text_w = (max_toast_w - pad_x * 2.0).max(80.0);
            let galley = ui.fonts(|f| {
                f.layout(
                    toast.message.clone(),
                    egui::FontId::proportional(12.0),
                    Color32::WHITE,
                    max_text_w,
                )
            });
            let toast_size = Vec2::new(
                (galley.size().x + pad_x * 2.0).clamp(160.0, max_toast_w),
                (galley.size().y + pad_y * 2.0).max(30.0),
            );
            let toast_rect = Rect::from_min_size(
                Pos2::new(rect.center().x - toast_size.x * 0.5, rect.top() + 12.0),
                toast_size,
            );
            let rounding = Rounding::same((toast_size.y * 0.5).min(15.0));
            let bg = if toast.is_error {
                pal.red
            } else {
                pal.header_bg
            };
            painter.rect_filled(
                toast_rect.translate(Vec2::new(0.0, 2.0)),
                rounding,
                Color32::from_black_alpha(38),
            );
            painter.rect_filled(toast_rect, rounding, bg);
            painter.galley(
                toast_rect.center() - galley.size() * 0.5,
                galley,
                Color32::WHITE,
            );
        }

        // Bottom-right Zoom & Fit Overlay
        let zoom_rect = Rect::from_min_size(
            Pos2::new(rect.right() - 160.0, rect.bottom() - 40.0),
            Vec2::new(146.0, 28.0),
        );
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(zoom_rect), |ui| {
            egui::Frame::none()
                .fill(Color32::from_rgba_unmultiplied(
                    pal.panel_bg.r(),
                    pal.panel_bg.g(),
                    pal.panel_bg.b(),
                    242,
                ))
                .stroke(Stroke::new(1.0_f32, pal.line_strong))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::symmetric(6.0, 2.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .small_button("Fit")
                            .on_hover_text("Fit canvas (Ctrl+0)")
                            .clicked()
                        {
                            self.fit_graph();
                        }
                        if ui
                            .small_button("−")
                            .on_hover_text("Zoom out (Ctrl+-)")
                            .clicked()
                        {
                            self.zoom = (self.zoom / 1.15).clamp(0.45, 1.8);
                        }
                        ui.label(
                            RichText::new(format!("{}%", (self.zoom * 100.0).round() as i32))
                                .size(11.0)
                                .color(pal.muted),
                        );
                        if ui
                            .small_button("+")
                            .on_hover_text("Zoom in (Ctrl++)")
                            .clicked()
                        {
                            self.zoom = (self.zoom * 1.15).clamp(0.45, 1.8);
                        }
                    });
                });
        });

        // Apply deferred link / node actions
        if let Some((to_idx, to_port)) = finish_wire {
            if let Some(wd) = self.wire_drag.take() {
                self.try_connect(wd.from_idx, to_idx, to_port, wd.reject, false);
            }
        } else if self.wire_drag.is_some() && ui.input(|i| i.pointer.any_released()) {
            self.wire_drag = None;
        }
        if let Some((src_idx, is_reject)) = inspect_link {
            self.selected = Some(src_idx);
            self.edit_undo_unit = None;
            self.result_tab = if is_reject {
                ResultTab::Rejects
            } else {
                ResultTab::Data
            };
        }
        if let Some(li) = link_insert_idx {
            self.open_insert_transformation(li);
        }
        if let Some(li) = link_rename_idx {
            self.open_rename_link(li);
        }
        if let Some(li) = link_cut_idx {
            self.cut_link(li);
        }
        if let Some(idx) = open_map_idx {
            self.open_map_editor(idx);
        }
        if let Some(idx) = ctx_change_idx {
            self.selected = Some(idx);
            self.open_change_component(idx);
        }
        if let Some(idx) = ctx_rename_idx {
            self.selected = Some(idx);
            self.open_rename_step(idx);
        }
        if let Some(idx) = ctx_dup_idx {
            if let Some(s) = self.project.steps.get(idx).cloned() {
                self.clone_step(&s);
            }
        }
        if let Some(idx) = ctx_copy_idx {
            self.selected = Some(idx);
            self.copy_selected();
        }
        if let Some(idx) = ctx_del_idx {
            self.selected = Some(idx);
            self.remove_selected();
        }
    }

    fn draw_minimap(&mut self, ui: &mut egui::Ui, canvas_rect: Rect, pal: &Palette) {
        let mm_size = Vec2::new(156.0, 86.0);
        let mm_rect = Rect::from_min_size(
            Pos2::new(canvas_rect.left() + 14.0, canvas_rect.bottom() - mm_size.y - 14.0),
            mm_size,
        );
        let resp = ui.interact(mm_rect, ui.id().with("canvas_minimap"), Sense::click_and_drag());
        let p = ui.painter_at(canvas_rect);

        p.rect_filled(
            mm_rect,
            Rounding::same(8.0),
            Color32::from_rgba_unmultiplied(pal.panel_bg.r(), pal.panel_bg.g(), pal.panel_bg.b(), 238),
        );
        p.rect_stroke(mm_rect, Rounding::same(8.0), Stroke::new(1.0_f32, pal.line_strong));

        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for s in &self.project.steps {
            min_x = min_x.min(s.x as f32);
            min_y = min_y.min(s.y as f32);
            max_x = max_x.max(s.x as f32 + NODE_W);
            max_y = max_y.max(s.y as f32 + NODE_H);
        }
        let world_pad = 80.0;
        min_x -= world_pad;
        min_y -= world_pad;
        max_x += world_pad;
        max_y += world_pad;
        let world_w = (max_x - min_x).max(400.0);
        let world_h = (max_y - min_y).max(220.0);

        let inner = mm_rect.shrink(8.0);
        let scale = (inner.width() / world_w).min(inner.height() / world_h);
        let ox = inner.left() + (inner.width() - world_w * scale) * 0.5;
        let oy = inner.top() + (inner.height() - world_h * scale) * 0.5;
        let map_pt = |wx: f32, wy: f32| Pos2::new(ox + (wx - min_x) * scale, oy + (wy - min_y) * scale);

        // Draw edges
        for link in &self.project.links {
            let Some(a) = self.project.steps.iter().find(|s| s.key == link.from) else { continue };
            let Some(b) = self.project.steps.iter().find(|s| s.key == link.to) else { continue };
            let pa = map_pt(a.x as f32 + NODE_W, a.y as f32 + NODE_H * 0.5);
            let pb = map_pt(b.x as f32, b.y as f32 + NODE_H * 0.5);
            p.line_segment([pa, pb], Stroke::new(1.0_f32, pal.subtle));
        }

        // Draw mini node rects
        for (i, s) in self.project.steps.iter().enumerate() {
            let (_, fg) = component_by_id(&s.id)
                .map(|d| pal.family_colors(d.family))
                .unwrap_or((pal.track_bg, pal.muted));
            let tl = map_pt(s.x as f32, s.y as f32);
            let sz = Vec2::new((NODE_W * scale).max(6.0), (NODE_H * scale).max(4.0));
            let nr = Rect::from_min_size(tl, sz);
            let col = if self.failed_index == i as isize && self.last_error.is_some() {
                pal.red
            } else if self.selected == Some(i) {
                pal.accent
            } else {
                fg
            };
            p.rect_filled(nr, Rounding::same(2.0), col);
        }

        // Draw viewport rectangle
        let view_min_x = -self.pan.x / self.zoom;
        let view_min_y = -self.pan.y / self.zoom;
        let view_max_x = (canvas_rect.width() - self.pan.x) / self.zoom;
        let view_max_y = (canvas_rect.height() - self.pan.y) / self.zoom;
        let vr = Rect::from_min_max(map_pt(view_min_x, view_min_y), map_pt(view_max_x, view_max_y))
            .intersect(mm_rect.shrink(2.0));
        if vr.is_positive() {
            p.rect_stroke(vr, Rounding::same(2.0), Stroke::new(1.2_f32, pal.accent));
        }

        // Click or drag in minimap to pan camera
        if resp.clicked() || resp.dragged() {
            if let Some(pos) = resp.interact_pointer_pos() {
                let wx = (pos.x - ox) / scale + min_x;
                let wy = (pos.y - oy) / scale + min_y;
                self.pan = Vec2::new(
                    canvas_rect.width() * 0.5 - wx * self.zoom,
                    canvas_rect.height() * 0.5 - wy * self.zoom,
                );
            }
        }
    }

    fn draw_inspector(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        let busy = self.active_run.is_some();

        let Some(idx) = self.selected else {
            self.draw_workspace_home(ui, ctx, pal);
            return;
        };
        if idx >= self.project.steps.len() {
            self.draw_workspace_home(ui, ctx, pal);
            return;
        }

        let step_id = self.project.steps[idx].id.clone();
        let Some(def) = component_by_id(&step_id) else { return };

        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{} settings", def.flow_role()))
                    .size(15.0)
                    .strong()
                    .color(pal.ink),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                theme::pill_badge(
                    ui,
                    &format!("{} of {}", idx + 1, self.project.steps.len()),
                    pal.track_bg,
                    pal.muted,
                );
            });
        });
        ui.separator();

        let main_cols = self.input_headers_for(idx, 0);
        let lookup_cols = self.input_headers_for(idx, 1);
        let output_cols: Vec<String> = self
            .frames
            .get(idx)
            .and_then(|f| f.as_ref())
            .map(|f| f.headers.clone())
            .unwrap_or_default();
        let mut changed = false;
        let mut push_undo_choice = false;
        let mut edit_text_field: Option<usize> = None;
        let mut edit_lost_focus = false;
        let mut open_map_now = false;
        let mut compare_schema_now = false;
        let mut open_db_for_field: Option<usize> = None;
        let mut open_change_now = false;
        let mut insert_on_link: Option<usize> = None;
        let mut rename_link: Option<usize> = None;
        let mut connect_action: Option<(usize, Option<(usize, bool)>)> = None;
        let mut switch_to_schema = false;
        let mut copied_col_ref: Option<String> = None;

        let orig_step = self.project.steps[idx].clone();
        let mut new_values = orig_step.values.clone();

        let panel_w = ui.available_width().max(140.0);
        egui::ScrollArea::vertical()
            .id_salt("inspector_scroll")
            .auto_shrink([false, false])
            .max_height((ui.available_height() - 44.0).max(160.0))
            .show(ui, |ui| {
                let content_w = panel_w.min(ui.available_width());
                ui.set_max_width(content_w);
                ui.horizontal(|ui| {
                    let (badge, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                    theme::paint_family_tile(ui.painter(), badge, pal, def.family, def.id);
                    ui.vertical(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(orig_step.display_name())
                                    .size(15.0)
                                    .strong()
                                    .color(pal.ink),
                            )
                            .truncate(),
                        );
                        if orig_step
                            .label
                            .as_deref()
                            .map(|s| !s.is_empty())
                            .unwrap_or(false)
                        {
                            ui.label(RichText::new(def.name).size(11.0).color(pal.muted));
                        }
                    });
                });

                ui.add_space(4.0);
                if ui
                    .add_enabled(!busy, pal.ghost_button(change_caption(def), pal.accent))
                    .on_hover_text("Replace this step and keep its connections")
                    .clicked()
                {
                    open_change_now = true;
                }
                ui.label(RichText::new(def.help).size(12.0).color(pal.muted));

                if step_id == "map" {
                    ui.add_space(8.0);
                    if ui
                        .add_enabled(
                            !busy,
                            pal.primary_button("Open mapping editor")
                                .truncate()
                                .min_size(Vec2::new(content_w, 30.0)),
                        )
                        .clicked()
                    {
                        open_map_now = true;
                    }
                }

                ui.add_space(10.0);

                for (fi, field) in def.fields.iter().enumerate() {
                    if step_id == "dbOutput" && fi == 5 {
                        if new_values[2] != pipecraft_core::project::UPSERT_BY_KEY {
                            new_values.truncate(fi);
                            continue;
                        }
                        new_values.resize_with(fi + 1, String::new);
                        ui.label(RichText::new(
                            "Preview locally. Export to private Git to run on a PostgreSQL worker. Use Show error and 1–8 non-null unique key column(s) (comma-separated; int2/int4/int8, uuid, text, varchar, bpchar, or date)."
                        ).size(12.0).color(pal.muted));
                    }
                    ui.label(RichText::new(field.label).size(12.0).strong().color(pal.ink));
                    let val = &mut new_values[fi];
                    match field.kind {
                        "choice" => {
                            egui::ComboBox::from_id_salt(("choice", idx, fi))
                                .selected_text(val.as_str())
                                .width(content_w)
                                .truncate()
                                .show_ui(ui, |ui| {
                                    for &opt in field.choices {
                                        if ui.selectable_value(val, opt.to_string(), opt).changed() {
                                            changed = true;
                                            push_undo_choice = true;
                                            if step_id == "dbOutput" && fi == 4 {
                                                switch_to_schema = true;
                                            }
                                        }
                                    }
                                });
                        }
                        "connection" => {
                            let conns = self.saved_connections.clone();
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.spacing_mut().button_padding = Vec2::new(6.0, 5.0);
                                        if ui
                                            .add_sized(
                                                Vec2::new(28.0, 26.0),
                                                pal.secondary_button("↻"),
                                            )
                                            .on_hover_text("Refresh saved connections")
                                            .clicked()
                                        {
                                            self.refresh_workspace_lists();
                                            changed = true;
                                        }
                                        egui::ComboBox::from_id_salt(("conn", idx, fi))
                                            .selected_text(if val.is_empty() {
                                                "Choose…"
                                            } else {
                                                val.as_str()
                                            })
                                            .width(ui.available_width().max(80.0))
                                            .truncate()
                                            .show_ui(ui, |ui| {
                                                if ui
                                                    .selectable_value(val, String::new(), "(none)")
                                                    .changed()
                                                {
                                                    changed = true;
                                                    push_undo_choice = true;
                                                }
                                                for c in &conns {
                                                    if ui
                                                        .selectable_value(val, c.clone(), c)
                                                        .changed()
                                                    {
                                                        changed = true;
                                                        push_undo_choice = true;
                                                    }
                                                }
                                            });
                                    },
                                );
                            });
                            if conns.is_empty() {
                                ui.label(
                                    RichText::new("No saved DB connections yet. Create one below.")
                                        .size(11.5)
                                        .color(pal.muted),
                                );
                            }
                            ui.add_space(4.0);
                            if ui
                                .add_enabled(
                                    !busy,
                                    pal.secondary_button("Manage DB connections")
                                        .truncate()
                                        .min_size(Vec2::new(content_w, 27.0)),
                                )
                                .clicked()
                            {
                                open_db_for_field = Some(fi);
                            }
                        }
                        "file" => {
                            let matching: Vec<String> = self
                                .input_files
                                .iter()
                                .filter(|f| {
                                    let lo = f.to_ascii_lowercase();
                                    field.choices.iter().any(|ext| lo.ends_with(ext))
                                })
                                .cloned()
                                .collect();
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.spacing_mut().button_padding = Vec2::new(6.0, 5.0);
                                        if ui
                                            .add_sized(
                                                Vec2::new(28.0, 26.0),
                                                pal.secondary_button("↻"),
                                            )
                                            .on_hover_text("Refresh Workspace\\Input files")
                                            .clicked()
                                        {
                                            self.refresh_workspace_lists();
                                            changed = true;
                                        }
                                        egui::ComboBox::from_id_salt(("file", idx, fi))
                                            .selected_text(if val.is_empty() {
                                                "Choose…"
                                            } else {
                                                val.as_str()
                                            })
                                            .width(ui.available_width().max(80.0))
                                            .truncate()
                                            .show_ui(ui, |ui| {
                                                if ui
                                                    .selectable_value(val, String::new(), "(none)")
                                                    .changed()
                                                {
                                                    changed = true;
                                                    push_undo_choice = true;
                                                }
                                                for f in &matching {
                                                    if ui
                                                        .selectable_value(val, f.clone(), f)
                                                        .changed()
                                                    {
                                                        changed = true;
                                                        push_undo_choice = true;
                                                    }
                                                }
                                            });
                                    },
                                );
                            });
                            if matching.is_empty() {
                                ui.label(
                                    RichText::new(
                                        "Copy a matching file into Workspace\\Input, then refresh.",
                                    )
                                    .size(11.5)
                                    .color(pal.muted),
                                );
                            }
                            ui.add_space(4.0);
                            if ui
                                .add(
                                    pal.ghost_button("Copy input folder path", pal.accent)
                                        .truncate()
                                        .min_size(Vec2::new(content_w, 24.0)),
                                )
                                .clicked()
                            {
                                ctx.copy_text(self.workspace.input_dir().display().to_string());
                                self.notify("Input folder path copied.", false);
                            }
                        }
                        "column" => {
                            // Streamlined single-row hybrid picker (TextEdit + ▾ dropdown menu)
                            let cols = if step_id == "joinRows" && fi == 1 {
                                &lookup_cols
                            } else {
                                &main_cols
                            };
                            if cols.is_empty() {
                                let resp = clipped_singleline(
                                    ui,
                                    val,
                                    Some("Column name or ${var}"),
                                );
                                if resp.changed() {
                                    changed = true;
                                    edit_text_field = Some(fi);
                                }
                                if resp.lost_focus() {
                                    edit_lost_focus = true;
                                }
                            } else {
                                ui.horizontal(|ui| {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            ui.spacing_mut().button_padding = Vec2::new(6.0, 5.0);
                                            ui.menu_button("▾", |ui| {
                                                if ui.button("(none)").clicked() {
                                                    val.clear();
                                                    changed = true;
                                                    push_undo_choice = true;
                                                    ui.close_menu();
                                                }
                                                ui.separator();
                                                for c in cols {
                                                    if ui.button(c).clicked() {
                                                        *val = c.clone();
                                                        changed = true;
                                                        push_undo_choice = true;
                                                        ui.close_menu();
                                                    }
                                                }
                                            });
                                            let resp = clipped_singleline(
                                                ui,
                                                val,
                                                Some("Column name or ${var}"),
                                            );
                                            if resp.changed() {
                                                changed = true;
                                                edit_text_field = Some(fi);
                                            }
                                            if resp.lost_focus() {
                                                edit_lost_focus = true;
                                            }
                                        },
                                    );
                                });
                            }
                        }
                        "table" => {
                            let rows = if matches!(step_id.as_str(), "map" | "dbInput" | "dbRow") {
                                6
                            } else {
                                9
                            };
                            let resp = ui.add(
                                egui::TextEdit::multiline(val)
                                    .code_editor()
                                    .desired_rows(rows)
                                    .desired_width(f32::INFINITY),
                            );
                            if resp.changed() {
                                changed = true;
                                edit_text_field = Some(fi);
                            }
                            if resp.lost_focus() {
                                edit_lost_focus = true;
                            }
                        }
                        _ => {
                            let resp = clipped_singleline(ui, val, None);
                            if resp.changed() {
                                changed = true;
                                edit_text_field = Some(fi);
                            }
                            if resp.lost_focus() {
                                edit_lost_focus = true;
                            }
                        }
                    }
                    ui.add_space(7.0);
                }

                if def.is_writer() {
                    if ui
                        .add(
                            pal.secondary_button("Copy output folder path")
                                .truncate()
                                .min_size(Vec2::new(content_w, 28.0)),
                        )
                        .clicked()
                    {
                        ctx.copy_text(self.workspace.output_dir().display().to_string());
                        self.notify("Output folder path copied.", false);
                    }
                    ui.add_space(6.0);
                }

                if step_id == "dbOutput" {
                    if let Some(Some(frame)) = self.frames.get(idx) {
                        if let Some(ref rep) = frame.schema {
                            let widens = rep.columns.iter().filter(|c| c.alter.is_some()).count();
                            if let Some(err) = rep.error() {
                                pal.error_callout(ui, &err);
                                ui.add_space(6.0);
                            } else if widens > 0 {
                                egui::Frame::none()
                                    .fill(pal.accent_soft)
                                    .stroke(Stroke::new(1.0_f32, pal.accent_border))
                                    .rounding(Rounding::same(7.0))
                                    .inner_margin(Margin::symmetric(10.0, 6.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} {} widen on Run. Review Schema tab.",
                                                widens,
                                                if widens == 1 {
                                                    "column will"
                                                } else {
                                                    "columns will"
                                                }
                                            ))
                                            .size(12.0)
                                            .strong()
                                            .color(pal.accent),
                                        );
                                    });
                                ui.add_space(6.0);
                            } else {
                                egui::Frame::none()
                                    .fill(pal.green_bg)
                                    .rounding(Rounding::same(7.0))
                                    .inner_margin(Margin::symmetric(10.0, 6.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(if rep.create {
                                                "Ready · table will be created on Run."
                                            } else {
                                                "Schema compatible with live target."
                                            })
                                            .size(12.0)
                                            .strong()
                                            .color(pal.green_fg),
                                        );
                                    });
                                ui.add_space(6.0);
                            }
                        }
                    }

                    if ui
                        .add_enabled(
                            !busy,
                            pal.secondary_button("Compare schema")
                                .truncate()
                                .min_size(Vec2::new(content_w, 28.0)),
                        )
                        .clicked()
                    {
                        compare_schema_now = true;
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Show error stops on a source change. Override accepts compatible changes and can widen VARCHAR or NVARCHAR on PostgreSQL and SQL Server.")
                            .size(11.5)
                            .color(pal.muted),
                    );
                    ui.add_space(6.0);
                }

                // INCOMING ROWS section
                if def.input_count() > 0 {
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);
                    pal.section_heading(ui, "INCOMING ROWS", None);
                    ui.add_space(4.0);
                    let cur_key = orig_step.key.clone();
                    for port in 0..def.input_count() {
                        let port_title = if port == 0 {
                            "Main"
                        } else if step_id == "unionRows" {
                            "Second"
                        } else {
                            "Lookup"
                        };
                        let existing =
                            self.incoming_link(&cur_key, port).map(|(li, l)| (li, l.clone()));
                        ui.horizontal(|ui| {
                            let label_text = match &existing {
                                Some((_, l)) => {
                                    if let Some(ref n) = l.name {
                                        if !n.is_empty() {
                                            format!("{}  ·  {}", port_title, n)
                                        } else {
                                            port_title.to_string()
                                        }
                                    } else {
                                        port_title.to_string()
                                    }
                                }
                                None => format!("{} (unconnected)", port_title),
                            };
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    if let Some((li, _)) = existing {
                                        ui.spacing_mut().button_padding = Vec2::new(6.0, 2.0);
                                        if ui
                                            .add_enabled(!busy, egui::Button::new("✎").small())
                                            .on_hover_text("Name this connection")
                                            .clicked()
                                        {
                                            rename_link = Some(li);
                                        }
                                        if ui
                                            .add_enabled(!busy, egui::Button::new("+").small())
                                            .on_hover_text("Insert a transformation on this link")
                                            .clicked()
                                        {
                                            insert_on_link = Some(li);
                                        }
                                    }
                                    ui.with_layout(
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(label_text).size(12.0).color(
                                                        if existing.is_some() {
                                                            pal.muted
                                                        } else {
                                                            pal.red
                                                        },
                                                    ),
                                                )
                                                .truncate(),
                                            );
                                        },
                                    );
                                },
                            );
                        });

                        let mut options: Vec<(String, Option<(usize, bool)>)> =
                            vec![("No connection".into(), None)];
                        let mut current_opt = 0usize;
                        for (n, other) in self.project.steps.iter().enumerate() {
                            if n == idx {
                                continue;
                            }
                            let Some(odef) = component_by_id(&other.id) else { continue };
                            if odef.is_output() {
                                continue;
                            }
                            let max_j = if odef.has_reject() { 1 } else { 0 };
                            for j in 0..=max_j {
                                let rej = j == 1;
                                if let Some((_, ref l)) = existing {
                                    if l.from == other.key && l.reject == rej {
                                        current_opt = options.len();
                                    }
                                }
                                let lbl = format!(
                                    "{:02}  {}{}",
                                    n + 1,
                                    other.display_name(),
                                    if rej { " · Reject" } else { "" }
                                );
                                options.push((lbl, Some((n, rej))));
                            }
                        }
                        let mut picked = current_opt;
                        egui::ComboBox::from_id_salt(("incoming", idx, port))
                            .selected_text(&options[current_opt].0)
                            .width(content_w)
                            .truncate()
                            .show_ui(ui, |ui| {
                                for (oi, (lbl, _)) in options.iter().enumerate() {
                                    ui.selectable_value(&mut picked, oi, lbl);
                                }
                            });
                        if picked != current_opt {
                            connect_action = Some((port, options[picked].1));
                        }
                        ui.add_space(4.0);
                    }
                }

                // Clickable Output Columns strip (copy [Column] reference with 1 click)
                if !output_cols.is_empty() {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(4.0);
                    pal.section_heading(ui, "OUTPUT COLUMNS", Some(output_cols.len()));
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
                        for col in output_cols.iter().take(24) {
                            let chip = egui::Button::new(
                                RichText::new(col).size(11.0).color(pal.accent),
                            )
                            .fill(pal.accent_soft)
                            .stroke(Stroke::new(1.0_f32, pal.accent_border))
                            .rounding(Rounding::same(10.0));
                            if ui
                                .add(chip)
                                .on_hover_text(format!(
                                    "Click to copy {}",
                                    extra::column_reference(col)
                                ))
                                .clicked()
                            {
                                copied_col_ref = Some(extra::column_reference(col));
                            }
                        }
                    });
                }
            });

        // Bottom step edit actions bar
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.spacing_mut().button_padding = Vec2::new(5.0, 4.0);
                if ui
                    .add_enabled(!busy, pal.secondary_button("Rename"))
                    .on_hover_text("Rename component (F2)")
                    .clicked()
                {
                    self.open_rename_step(idx);
                }
                if ui
                    .add_enabled(!busy, pal.secondary_button("Clone"))
                    .on_hover_text("Duplicate component")
                    .clicked()
                {
                    if let Some(s) = self.project.steps.get(idx).cloned() {
                        self.clone_step(&s);
                    }
                }
                if ui
                    .add_enabled(
                        !busy && self.neighbor(-1).is_some(),
                        pal.secondary_button("↑"),
                    )
                    .on_hover_text("Swap with previous component")
                    .clicked()
                {
                    self.move_selected(-1);
                }
                if ui
                    .add_enabled(
                        !busy && self.neighbor(1).is_some(),
                        pal.secondary_button("↓"),
                    )
                    .on_hover_text("Swap with next component")
                    .clicked()
                {
                    self.move_selected(1);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(!busy, pal.danger_button("Remove"))
                        .on_hover_text("Remove step (Del)")
                        .clicked()
                    {
                        self.remove_selected();
                    }
                });
            });
            ui.separator();
        });

        if let Some(col_ref) = copied_col_ref {
            ctx.copy_text(col_ref.clone());
            self.notify(format!("Copied {} to clipboard.", col_ref), false);
        }

        if changed {
            if push_undo_choice {
                self.edit_undo_unit = None;
                self.push_undo();
            } else if let Some(fi) = edit_text_field {
                if self.edit_undo_unit != Some((idx, fi)) {
                    self.push_undo();
                    self.edit_undo_unit = Some((idx, fi));
                } else {
                    self.dirty = true;
                }
            } else {
                self.dirty = true;
            }
            if let Some(step) = self.project.steps.get_mut(idx) {
                step.values = new_values;
            }
            if switch_to_schema {
                self.result_tab = ResultTab::Schema;
            }
            self.queue_preview();
        }
        if edit_lost_focus {
            self.edit_undo_unit = None;
        }

        if open_change_now {
            self.open_change_component(idx);
        }
        if open_map_now {
            self.open_map_editor(idx);
        }
        if let Some(fi) = open_db_for_field {
            let cur = self
                .project
                .steps
                .get(idx)
                .and_then(|s| s.values.get(fi))
                .cloned();
            self.db_dialog
                .open_dialog(&self.workspace, cur.as_deref(), Some((idx, fi)));
        }
        if let Some(li) = insert_on_link {
            self.open_insert_transformation(li);
        }
        if let Some(li) = rename_link {
            self.open_rename_link(li);
        }
        if let Some((port, choice)) = connect_action {
            let cur_key = self.project.steps[idx].key.clone();
            match choice {
                None => {
                    if let Some((li, _)) = self.incoming_link(&cur_key, port) {
                        self.cut_link(li);
                    }
                }
                Some((from_idx, rej)) => {
                    self.try_connect(from_idx, idx, port, rej, true);
                }
            }
        }
        if compare_schema_now {
            self.result_tab = ResultTab::Schema;
            self.start_run(ctx, false, true);
        }
    }

    fn draw_workspace_home(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        ui.label(RichText::new("Workspace").size(15.0).strong().color(pal.ink));
        ui.separator();

        let panel_w = ui.available_width().max(140.0);
        egui::ScrollArea::vertical()
            .id_salt("workspace_home_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
            let content_w = panel_w.min(ui.available_width());
            ui.set_max_width(content_w);
            let names = self.saved_projects.clone();
            pal.section_heading(ui, "SAVED PROJECTS", Some(names.len()));
            ui.add_space(4.0);
            if names.is_empty() {
                ui.label(
                    RichText::new(
                        "Your saved projects will appear here. Use Ctrl+S to save your first flow.",
                    )
                    .size(12.0)
                    .color(pal.muted),
                );
            } else {
                for name in names.iter().take(5) {
                    if ui
                        .add(
                            pal.ghost_button(name, pal.accent)
                                .truncate()
                                .min_size(Vec2::new(content_w, 26.0)),
                        )
                        .clicked()
                    {
                        self.open_named_project(name);
                    }
                }
                if names.len() > 5 && ui.add(pal.secondary_button("Open all projects")).clicked() {
                    self.open_project_selected = names.first().cloned();
                    self.show_open_project = true;
                }
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);
            pal.section_heading(ui, "QUICK KEYS", None);
            ui.add_space(6.0);
            for (label, keys) in [
                ("Component finder", "Ctrl Alt K"),
                ("Git repository", "Ctrl Shift G"),
                ("DB connections", "Ctrl Shift D"),
                ("Job context", "Ctrl Shift P"),
                ("Search palette", "Ctrl K"),
                ("Save project", "Ctrl S"),
                ("Fit canvas", "Ctrl 0"),
                ("Preview / Run", "F6 / F5"),
            ] {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(label).size(12.0).color(pal.ink));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        egui::Frame::none()
                            .fill(pal.track_bg)
                            .stroke(Stroke::new(1.0_f32, pal.line))
                            .rounding(Rounding::same(4.0))
                            .inner_margin(Margin::symmetric(6.0, 2.0))
                            .show(ui, |ui| {
                                ui.label(RichText::new(keys).size(10.5).strong().color(pal.muted));
                            });
                    });
                });
                ui.add_space(3.0);
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);
            pal.section_heading(ui, "LOCAL STORAGE", None);
            ui.add_space(4.0);
            ui.label(
                RichText::new("Keep source files in Workspace\\Input. Run a flow with a Write step to export into Workspace\\Output.")
                    .size(12.0)
                    .color(pal.muted),
            );
            ui.add_space(8.0);
            if ui
                .add(
                    pal.secondary_button("Copy input folder path")
                        .truncate()
                        .min_size(Vec2::new(content_w, 28.0)),
                )
                .clicked()
            {
                ctx.copy_text(self.workspace.input_dir().display().to_string());
                self.notify("Input folder path copied.", false);
            }
        });
    }

    fn draw_preview_dock(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        let sel_step = self.selected.and_then(|i| self.project.steps.get(i));
        let has_reject = sel_step
            .and_then(|s| component_by_id(&s.id))
            .map(|d| d.has_reject())
            .unwrap_or(false);
        if self.result_tab == ResultTab::Rejects && !has_reject {
            self.result_tab = ResultTab::Data;
        }

        let data_rows = self
            .selected
            .and_then(|i| self.frames.get(i))
            .and_then(|f| f.as_ref())
            .map(|f| f.total_rows);
        let reject_rows = sel_step
            .and_then(|s| self.rejected.get(&s.key))
            .map(|r| r.total_rows);
        let schema_state = self
            .selected
            .and_then(|i| self.frames.get(i))
            .and_then(|f| f.as_ref())
            .and_then(|f| f.schema.as_ref())
            .map(|rep| {
                if rep.error().is_some() {
                    2u8
                } else if rep.columns.iter().any(|c| c.alter.is_some()) {
                    1u8
                } else {
                    0u8
                }
            })
            .unwrap_or(0);

        ui.horizontal(|ui| {
            for (tab, base_label) in [
                (ResultTab::Data, "Data"),
                (ResultTab::Rejects, "Rejects"),
                (ResultTab::Schema, "Schema"),
                (ResultTab::Log, "Run log"),
            ] {
                if tab == ResultTab::Rejects && !has_reject {
                    continue;
                }
                let active = self.result_tab == tab;
                let label = match tab {
                    ResultTab::Data => match data_rows {
                        Some(n) => format!("Data ({})", n),
                        None => base_label.to_string(),
                    },
                    ResultTab::Rejects => match reject_rows {
                        Some(n) => format!("Rejects ({})", n),
                        None => base_label.to_string(),
                    },
                    ResultTab::Schema => match schema_state {
                        2 | 1 => "● Schema".to_string(),
                        _ => base_label.to_string(),
                    },
                    ResultTab::Log => base_label.to_string(),
                };
                let text_col = if tab == ResultTab::Schema && schema_state == 2 {
                    pal.red
                } else if tab == ResultTab::Rejects && reject_rows.unwrap_or(0) > 0 && !active {
                    pal.reject_ink
                } else if active {
                    pal.accent
                } else {
                    pal.muted
                };
                let btn = egui::Button::new(RichText::new(label).strong().size(12.5).color(text_col))
                    .fill(if active {
                        pal.accent_soft
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(Stroke::NONE)
                    .rounding(Rounding::same(6.0));
                if ui.add(btn).clicked() {
                    self.result_tab = tab;
                }
            }

            if matches!(self.result_tab, ResultTab::Data | ResultTab::Rejects) {
                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut self.preview_filter)
                        .hint_text("Filter preview rows…")
                        .desired_width(160.0),
                );
                if !self.preview_filter.is_empty() && ui.small_button("×").clicked() {
                    self.preview_filter.clear();
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add(pal.ghost_button(
                        if self.preview_expanded {
                            "Restore"
                        } else {
                            "Expand"
                        },
                        pal.ink,
                    ))
                    .clicked()
                {
                    self.preview_expanded = !self.preview_expanded;
                }
                if self.result_tab == ResultTab::Log {
                    if ui.add(pal.ghost_button("Copy log", pal.accent)).clicked() {
                        ctx.copy_text(self.run_log.clone());
                        self.notify("Run log copied to clipboard.", false);
                    }
                } else if let Some((snap, detail)) = self.current_preview_snapshot_with_detail() {
                    if ui
                        .add(pal.ghost_button("Copy CSV", pal.accent))
                        .on_hover_text("Copy visible preview rows as CSV")
                        .clicked()
                    {
                        ctx.copy_text(snapshot_to_csv(&snap));
                        self.notify("Preview copied to clipboard as CSV.", false);
                    }
                    ui.label(RichText::new(detail).size(11.5).color(pal.muted));
                }
            });
        });
        ui.separator();

        if self.result_tab == ResultTab::Log {
            egui::Frame::none()
                .fill(pal.surface_alt)
                .rounding(Rounding::same(6.0))
                .inner_margin(Margin::same(8.0))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut self.run_log.as_str())
                                .code_editor()
                                .desired_width(f32::INFINITY),
                        );
                    });
                });
            return;
        }

        let is_schema_comparison = self.result_tab == ResultTab::Schema
            && self
                .selected
                .and_then(|i| self.frames.get(i))
                .and_then(|f| f.as_ref())
                .and_then(|f| f.schema.as_ref())
                .is_some();

        let Some((snap, _)) = self.current_preview_snapshot_with_detail() else {
            if let Some(ref err) = self.last_error {
                ui.add_space(6.0);
                pal.error_callout(ui, err);
                if self.failed_index >= 0
                    && self.selected != Some(self.failed_index as usize)
                    && (self.failed_index as usize) < self.project.steps.len()
                {
                    ui.add_space(6.0);
                    if ui
                        .add(pal.secondary_button(&format!(
                            "Go to failed step {}",
                            self.failed_index + 1
                        )))
                        .clicked()
                    {
                        self.selected = Some(self.failed_index as usize);
                    }
                }
            } else {
                ui.add_space(6.0);
                ui.label(RichText::new("Preparing preview…").color(pal.muted));
            }
            return;
        };

        let show_row_numbers = matches!(self.result_tab, ResultTab::Data | ResultTab::Rejects);
        let filter_q = if show_row_numbers {
            self.preview_filter.trim().to_lowercase()
        } else {
            String::new()
        };
        let display_snap = if filter_q.is_empty() {
            snap
        } else {
            let filtered_rows: Vec<Vec<String>> = snap
                .rows
                .into_iter()
                .filter(|r| r.iter().any(|c| c.to_lowercase().contains(&filter_q)))
                .collect();
            Snapshot {
                headers: snap.headers,
                columns: snap.columns,
                schema: snap.schema,
                total_rows: filtered_rows.len(),
                rows: filtered_rows,
                shortened: snap.shortened,
            }
        };

        if display_snap.rows.is_empty() {
            ui.add_space(8.0);
            let msg = if !filter_q.is_empty() {
                "No preview rows match the filter."
            } else {
                "No rows at this step. Check the source or adjust your settings."
            };
            ui.label(RichText::new(msg).color(pal.muted));
            return;
        }

        if let Some(copied) =
            draw_snapshot_table(ui, &display_snap, is_schema_comparison, show_row_numbers, pal)
        {
            ctx.copy_text(copied);
            self.notify("Cell value copied.", false);
        }
    }

    fn current_preview_snapshot_with_detail(&self) -> Option<(Snapshot, String)> {
        let idx = self.selected?;
        let step = self.project.steps.get(idx)?;
        let base = if self.result_tab == ResultTab::Rejects {
            self.rejected.get(&step.key)?.clone()
        } else {
            self.frames.get(idx)?.as_ref()?.clone()
        };
        if self.selected.map(|i| i as isize) == Some(self.failed_index)
            && step.id == "dbOutput"
            && (self.result_tab != ResultTab::Schema || base.schema.is_none())
        {
            return None;
        }
        if self.result_tab == ResultTab::Schema {
            let detail = if let Some(ref rep) = base.schema {
                if rep.applied {
                    "Schema at run".to_string()
                } else {
                    "Source and target".to_string()
                }
            } else if base.columns.iter().any(|c| c.is_some()) {
                "Declared and sampled".to_string()
            } else {
                "Inferred from preview".to_string()
            };
            return Some((base.schema_preview(), detail));
        }
        let prefix = if base.rows.len() < base.total_rows {
            format!("First {} of ", base.rows.len())
        } else {
            String::new()
        };
        let detail = format!(
            "{}{} {}  ·  {} {}{}",
            prefix,
            base.total_rows,
            if base.total_rows == 1 { "row" } else { "rows" },
            base.headers.len(),
            if base.headers.len() == 1 {
                "column"
            } else {
                "columns"
            },
            if base.shortened {
                "  ·  shortened cells"
            } else {
                ""
            }
        );
        Some((base, detail))
    }

    fn draw_finder_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        if !self.show_finder {
            return;
        }
        let mut open = self.show_finder;
        let mut chosen: Option<&'static ComponentDef> = None;
        let mut star_local: Option<(&'static str, &'static str)> = None;
        let mut star_ref: Option<String> = None;
        let mut copy_name: Option<String> = None;

        let cat = finder::catalog();
        let screen = ctx.screen_rect();
        let max_w = (screen.width() - 48.0).max(520.0);
        let max_h = (screen.height() - 48.0).max(400.0);
        let def_w = 780.0_f32.min(max_w);
        let def_h = 515.0_f32.min(max_h);
        egui::Window::new("Component finder  ·  PipeCraft Studio")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .constrain(true)
            .default_pos(Pos2::new(
                screen.center().x - def_w * 0.5,
                screen.center().y - def_h * 0.5,
            ))
            .default_size(Vec2::new(def_w, def_h))
            .max_size(Vec2::new(max_w, max_h))
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(pal.header_bg)
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::symmetric(14.0, 12.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Component finder")
                                    .size(16.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{} in palette  ·  {} indexed in {} families",
                                        COMPONENTS.len(),
                                        cat.name_count,
                                        cat.family_count
                                    ))
                                    .size(11.5)
                                    .color(pal.header_muted),
                                );
                            });
                        });
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.finder_query)
                                    .hint_text("Search e.g. “tMap”, “tPostgresqlInput”, “excel”, “group by”…")
                                    .desired_width((ui.available_width() - 280.0).max(200.0)),
                            );
                            egui::ComboBox::from_id_salt("finder_family")
                                .selected_text(&self.finder_family)
                                .width(136.0)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.finder_family,
                                        "All families".into(),
                                        "All families",
                                    );
                                    for fam in &cat.families {
                                        ui.selectable_value(
                                            &mut self.finder_family,
                                            fam.clone(),
                                            fam,
                                        );
                                    }
                                });
                            ui.checkbox(
                                &mut self.finder_only_local,
                                RichText::new("In palette").color(pal.header_text),
                            );
                            ui.checkbox(
                                &mut self.finder_only_saved,
                                RichText::new("Saved").color(pal.header_text),
                            );
                        });
                    });

                ui.add_space(10.0);

                let fam_filter = if self.finder_family == "All families" {
                    None
                } else {
                    Some(self.finder_family.as_str())
                };
                let matches: Vec<_> = cat
                    .search(&self.finder_query, fam_filter, self.finder_only_local)
                    .into_iter()
                    .filter(|e| {
                        if !self.finder_only_saved {
                            return true;
                        }
                        if let Some(c) = e.local {
                            self.favorites.contains(c.id)
                        } else {
                            self.saved_references.contains(&e.name)
                        }
                    })
                    .collect();

                if self
                    .finder_selected_name
                    .as_deref()
                    .map(|n| !matches.iter().any(|e| e.name == n))
                    .unwrap_or(true)
                {
                    self.finder_selected_name = matches.first().map(|e| e.name.clone());
                }

                let selected_entry = self
                    .finder_selected_name
                    .as_deref()
                    .and_then(|n| matches.iter().find(|e| e.name == n))
                    .copied();

                ui.columns(2, |cols| {
                    cols[0].label(
                        RichText::new(format!("{} matches", matches.len()))
                            .size(11.5)
                            .color(pal.muted),
                    );
                    cols[0].add_space(4.0);
                    egui::Frame::none()
                        .fill(pal.surface_alt)
                        .stroke(Stroke::new(1.0_f32, pal.line))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::same(6.0))
                        .show(&mut cols[0], |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("finder_list_scroll")
                                .max_height(355.0)
                                .min_scrolled_height(355.0)
                                .show(ui, |ui| {
                                    for entry in matches.iter().take(180) {
                                        let is_sel = self.finder_selected_name.as_deref()
                                            == Some(entry.name.as_str());
                                        ui.horizontal(|ui| {
                                            if let Some(local) = entry.local {
                                                let (tr, _) = ui.allocate_exact_size(
                                                    Vec2::splat(20.0),
                                                    Sense::hover(),
                                                );
                                                theme::paint_family_tile(
                                                    ui.painter(),
                                                    tr,
                                                    pal,
                                                    local.family,
                                                    local.id,
                                                );
                                            }
                                            let resp = ui.selectable_label(
                                                is_sel,
                                                RichText::new(&entry.name).color(
                                                    if entry.local.is_some() {
                                                        pal.ink
                                                    } else {
                                                        pal.muted
                                                    },
                                                ),
                                            );
                                            if resp.clicked() {
                                                self.finder_selected_name =
                                                    Some(entry.name.clone());
                                            }
                                            if resp.double_clicked() {
                                                if let Some(local) = entry.local {
                                                    chosen = Some(local);
                                                }
                                            }
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if entry.local.is_some() {
                                                        theme::pill_badge(
                                                            ui,
                                                            "Local",
                                                            pal.accent_soft,
                                                            pal.accent,
                                                        );
                                                    } else {
                                                        ui.label(
                                                            RichText::new("Ref")
                                                                .size(10.0)
                                                                .color(pal.subtle),
                                                        );
                                                    }
                                                },
                                            );
                                        });
                                    }
                                });
                        });

                    cols[1].add_space(18.0);
                    pal.card_frame().show(&mut cols[1], |ui| {
                        ui.set_min_height(350.0);
                        if let Some(entry) = selected_entry {
                            ui.horizontal(|ui| {
                                if let Some(local) = entry.local {
                                    let (tr, _) =
                                        ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                                    theme::paint_family_tile(
                                        ui.painter(),
                                        tr,
                                        pal,
                                        local.family,
                                        local.id,
                                    );
                                }
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(&entry.name)
                                            .size(16.0)
                                            .strong()
                                            .color(pal.ink),
                                    );
                                    if !entry.reference.is_empty()
                                        && entry.reference != entry.name
                                    {
                                        ui.label(
                                            RichText::new(format!("Alias: {}", entry.reference))
                                                .size(11.5)
                                                .color(pal.muted),
                                        );
                                    }
                                });
                            });
                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                for fam in &entry.families {
                                    theme::pill_badge(ui, fam, pal.track_bg, pal.muted);
                                }
                            });
                            ui.add_space(10.0);
                            if let Some(local) = entry.local {
                                ui.label(RichText::new(local.help).size(12.5).color(pal.ink));
                                if !local.fields.is_empty() {
                                    ui.add_space(10.0);
                                    pal.section_heading(ui, "SETTINGS", None);
                                    ui.add_space(3.0);
                                    for f in local.fields {
                                        ui.label(
                                            RichText::new(format!("•  {}", f.label))
                                                .size(11.5)
                                                .color(pal.muted),
                                        );
                                    }
                                }
                            } else {
                                ui.label(
                                    RichText::new(
                                        "PipeCraft Studio lists this name for reference. It has no local implementation, settings or connections.",
                                    )
                                    .size(12.5)
                                    .color(pal.muted),
                                );
                            }

                            ui.add_space(16.0);
                            ui.separator();
                            ui.add_space(8.0);
                            let saved = if let Some(c) = entry.local {
                                self.favorites.contains(c.id)
                            } else {
                                self.saved_references.contains(&entry.name)
                            };
                            ui.horizontal(|ui| {
                                if let Some(local) = entry.local {
                                    if ui
                                        .add(pal.primary_button("+ Add to canvas"))
                                        .clicked()
                                    {
                                        chosen = Some(local);
                                    }
                                }
                                if ui
                                    .add(pal.secondary_button(if saved {
                                        "★ Saved"
                                    } else {
                                        "☆ Save"
                                    }))
                                    .clicked()
                                {
                                    if let Some(c) = entry.local {
                                        star_local = Some((c.id, c.name));
                                    } else {
                                        star_ref = Some(entry.name.clone());
                                    }
                                }
                                if ui.add(pal.secondary_button("Copy name")).clicked() {
                                    copy_name = Some(entry.name.clone());
                                }
                            });
                        } else {
                            ui.label(
                                RichText::new("No matching components. Try clearing a filter.")
                                    .color(pal.muted),
                            );
                        }
                    });
                });
            });

        self.show_finder = open;
        if let Some((id, name)) = star_local {
            self.toggle_favorite(id, name);
        }
        if let Some(name) = star_ref {
            self.toggle_saved_reference(&name);
        }
        if let Some(name) = copy_name {
            ctx.copy_text(name);
            self.notify("Component name copied.", false);
        }
        if let Some(def) = chosen {
            self.show_finder = false;
            self.add_node(Step::new(def.id, &[]), None, None);
        }
    }

    fn draw_context_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        if !self.show_context {
            return;
        }
        let mut open = self.show_context;
        let mut close_clicked = false;
        let mut save_to_repo = false;
        let screen = ctx.screen_rect();
        let max_w = (screen.width() - 48.0).max(420.0);
        let def_w = 510.0_f32.min(max_w);
        egui::Window::new("Job context  ·  PipeCraft Studio")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(def_w)
            .max_width(max_w)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Enter one name=value per line. Reference as ${name} in single-line text settings.")
                        .size(12.5)
                        .color(pal.muted),
                );
                ui.add_space(8.0);

                ui.horizontal(|ui| {
                    let saved_ctxs = self.saved_contexts.clone();
                    if !saved_ctxs.is_empty() {
                        let prev = self.context_load_pick.clone();
                        egui::ComboBox::from_id_salt("load_saved_context")
                            .selected_text(if self.context_load_pick.is_empty() {
                                "Load saved context…"
                            } else {
                                self.context_load_pick.as_str()
                            })
                            .width(220.0)
                            .show_ui(ui, |ui| {
                                for c in &saved_ctxs {
                                    ui.selectable_value(&mut self.context_load_pick, c.clone(), c);
                                }
                            });
                        if self.context_load_pick != prev && !self.context_load_pick.is_empty() {
                            match self.workspace.open_context(&self.context_load_pick) {
                                Ok(txt) => {
                                    self.context_draft = txt;
                                    self.context_error = None;
                                }
                                Err(e) => self.context_error = Some(e.to_string()),
                            }
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(pal.secondary_button("Save to Repository"))
                            .clicked()
                        {
                            match context::parse_context(Some(&self.context_draft)) {
                                Ok(_) => {
                                    self.context_error = None;
                                    save_to_repo = true;
                                }
                                Err(e) => self.context_error = Some(e.to_string()),
                            }
                        }
                    });
                });

                ui.add_space(6.0);
                ui.add(
                    egui::TextEdit::multiline(&mut self.context_draft)
                        .code_editor()
                        .desired_rows(9)
                        .desired_width(f32::INFINITY),
                );
                ui.label(
                    RichText::new("Names are case-sensitive. Lines starting with # are ignored.")
                        .size(11.5)
                        .color(pal.muted),
                );
                if let Some(ref err) = self.context_error {
                    ui.add_space(4.0);
                    pal.error_callout(ui, err);
                }
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(pal.primary_button("Apply")).clicked() {
                        match context::parse_context(Some(&self.context_draft)) {
                            Ok(_) => {
                                self.push_undo();
                                self.project.context = if self.context_draft.trim().is_empty() {
                                    None
                                } else {
                                    Some(self.context_draft.clone())
                                };
                                self.context_error = None;
                                close_clicked = true;
                                self.queue_preview();
                            }
                            Err(e) => self.context_error = Some(e.to_string()),
                        }
                    }
                    if ui.add(pal.secondary_button("Cancel")).clicked() {
                        close_clicked = true;
                    }
                });
            });
        if !open || close_clicked {
            self.show_context = false;
        }
        if save_to_repo {
            self.prompt_modal = Some(PromptModalState {
                kind: PromptKind::SaveContext,
                title: "Save context to Repository".into(),
                hint: "Choose a name for this reusable context set.".into(),
                value: "Default".into(),
                error: None,
            });
        }
    }

    fn draw_open_project_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        if !self.show_open_project {
            return;
        }
        let mut open = self.show_open_project;
        let mut close_clicked = false;
        let mut to_open: Option<String> = None;
        egui::Window::new("Open project  ·  PipeCraft Studio")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(420.0)
            .show(ctx, |ui| {
                ui.label(RichText::new("Choose a project from this workspace.").color(pal.muted));
                ui.add_space(8.0);
                egui::Frame::none()
                    .fill(pal.surface_alt)
                    .stroke(Stroke::new(1.0_f32, pal.line))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::same(6.0))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .max_height(220.0)
                            .show(ui, |ui| {
                                for name in &self.saved_projects {
                                    let sel = self.open_project_selected.as_deref()
                                        == Some(name.as_str());
                                    let resp = ui.selectable_label(sel, name);
                                    if resp.clicked() {
                                        self.open_project_selected = Some(name.clone());
                                    }
                                    if resp.double_clicked() {
                                        to_open = Some(name.clone());
                                    }
                                }
                            });
                    });
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            self.open_project_selected.is_some(),
                            pal.primary_button("Open"),
                        )
                        .clicked()
                    {
                        to_open = self.open_project_selected.clone();
                    }
                    if ui.add(pal.secondary_button("Cancel")).clicked() {
                        close_clicked = true;
                    }
                });
            });
        if !open || close_clicked {
            self.show_open_project = false;
        }
        if let Some(name) = to_open {
            self.show_open_project = false;
            self.open_named_project(&name);
        }
    }

    fn draw_save_as_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        if !self.show_save_as {
            return;
        }
        let mut open = self.show_save_as;
        let mut close_clicked = false;
        let mut submit = false;
        let title = if self.saved_name.is_none() {
            "Save project  ·  PipeCraft Studio"
        } else {
            "Save project as  ·  PipeCraft Studio"
        };
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(410.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Project name (saved in Workspace\\Projects\\<name>.flow.json):")
                        .size(12.0)
                        .color(pal.muted),
                );
                ui.add_space(4.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.save_as_name)
                        .desired_width(f32::INFINITY),
                );
                if resp.lost_focus()
                    && ui.input(|i| {
                        i.key_pressed(egui::Key::Enter)
                            && !i.events.iter().any(|e| matches!(e, egui::Event::Ime(_)))
                    })
                {
                    submit = true;
                }
                if let Some(ref err) = self.save_as_error {
                    ui.add_space(6.0);
                    pal.error_callout(ui, err);
                }
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(pal.primary_button("Save")).clicked() {
                        submit = true;
                    }
                    if ui.add(pal.secondary_button("Cancel")).clicked() {
                        close_clicked = true;
                    }
                });
            });

        if submit {
            let name = self.save_as_name.trim().to_string();
            match check_name(&name) {
                Ok(()) => {
                    if self.save_named(&name) {
                        self.show_save_as = false;
                        if let Some(leave) = self.pending_leave.take() {
                            self.execute_leave(leave);
                        }
                    } else {
                        self.save_as_error = Some(self.status_text.clone());
                    }
                }
                Err(e) => self.save_as_error = Some(e.to_string()),
            }
        } else if !open || close_clicked {
            self.show_save_as = false;
        }
    }

    fn draw_folders_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        if !self.show_folders {
            return;
        }
        let mut open = self.show_folders;
        let mut close_clicked = false;
        egui::Window::new("Workspace folders  ·  PipeCraft Studio")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(500.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Use these local paths in File Explorer. Files in Input are read only when a flow uses them.")
                        .size(12.0)
                        .color(pal.muted),
                );
                ui.add_space(10.0);
                let dirs = [
                    ("Input files", self.workspace.input_dir()),
                    ("Exports", self.workspace.output_dir()),
                    ("Projects", self.workspace.projects_dir()),
                    ("Contexts", self.workspace.contexts_dir()),
                    ("DB Connections", self.workspace.connections_dir()),
                ];
                for (label, path) in dirs {
                    let s = path.display().to_string();
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(label).strong().size(12.5).color(pal.ink));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(pal.ghost_button("Copy path", pal.accent)).clicked() {
                                ctx.copy_text(s.clone());
                                self.notify("Folder path copied.", false);
                            }
                        });
                    });
                    ui.add(
                        egui::TextEdit::singleline(&mut s.as_str()).desired_width(f32::INFINITY),
                    );
                    ui.add_space(6.0);
                }
                ui.add_space(8.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(pal.primary_button("Done")).clicked() {
                        close_clicked = true;
                    }
                });
            });
        if !open || close_clicked {
            self.show_folders = false;
        }
    }

    fn draw_map_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        let Some(idx) = self.show_map_editor else { return };
        let mut open = true;
        let mut close_clicked = false;
        let input_cols = self.input_headers_for(idx, 0);
        let mut apply = false;
        let mut changed = false;

        let screen = ctx.screen_rect();
        let max_w = (screen.width() - 48.0).max(520.0);
        let max_h = (screen.height() - 48.0).max(400.0);
        let def_w = 780.0_f32.min(max_w);
        let def_h = 530.0_f32.min(max_h);
        egui::Window::new("Map columns  ·  Expression editor")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .constrain(true)
            .default_pos(Pos2::new(
                screen.center().x - def_w * 0.5,
                screen.center().y - def_h * 0.5,
            ))
            .default_size(Vec2::new(def_w, def_h))
            .max_size(Vec2::new(max_w, max_h))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Click an input column pill to insert its [reference]")
                            .size(12.0)
                            .color(pal.muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(pal.secondary_button(if self.map_help_open {
                                "Hide help"
                            } else {
                                "Expression help"
                            }))
                            .clicked()
                        {
                            self.map_help_open = !self.map_help_open;
                        }
                    });
                });
                if self.map_help_open {
                    ui.add_space(4.0);
                    pal.card_frame().show(ui, |ui| {
                        ui.label(RichText::new(MAP_HELP).size(11.5).color(pal.ink));
                    });
                }
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for col in &input_cols {
                        let btn = egui::Button::new(RichText::new(col).size(11.5).color(pal.accent))
                            .fill(pal.accent_soft)
                            .stroke(Stroke::new(1.0_f32, pal.accent_border))
                            .rounding(Rounding::same(12.0));
                        if ui.add(btn).clicked() {
                            let tok = extra::column_reference(col);
                            if !self.map_draft.is_empty() && !self.map_draft.ends_with('\n') {
                                self.map_draft.push('\n');
                            }
                            self.map_draft.push_str(&format!("{} = {}", tok, tok));
                            changed = true;
                        }
                    }
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Quick cast:")
                            .size(11.0)
                            .strong()
                            .color(pal.muted),
                    );
                    let sample_col = input_cols
                        .first()
                        .map(|c| extra::column_reference(c))
                        .unwrap_or_else(|| "[Column]".to_string());
                    let sample_name = input_cols
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "col".to_string());
                    let casts = [
                        ("int", format!("{} = int({})", sample_name, sample_col)),
                        ("bigint", format!("{} = bigint({})", sample_name, sample_col)),
                        ("decimal", format!("{} = decimal({}, 2)", sample_name, sample_col)),
                        ("text", format!("{} = text({})", sample_name, sample_col)),
                        ("date", format!("{} = date({})", sample_name, sample_col)),
                        (
                            "formatdate",
                            format!("{} = formatdate({}, 'DD/MM/YYYY')", sample_name, sample_col),
                        ),
                        ("bool", format!("{} = bool({})", sample_name, sample_col)),
                        ("cast", format!("{} = cast({}, 'int')", sample_name, sample_col)),
                    ];
                    for (label, snippet) in casts {
                        let btn = egui::Button::new(RichText::new(label).size(11.0).color(pal.ink))
                            .fill(pal.card_bg)
                            .stroke(Stroke::new(1.0_f32, pal.line))
                            .rounding(Rounding::same(10.0));
                        if ui
                            .add(btn)
                            .on_hover_text(format!("Insert: {}", snippet))
                            .clicked()
                        {
                            if !self.map_draft.is_empty() && !self.map_draft.ends_with('\n') {
                                self.map_draft.push('\n');
                            }
                            self.map_draft.push_str(&snippet);
                            changed = true;
                        }
                    }
                });
                ui.add_space(6.0);
                if ui
                    .add(
                        egui::TextEdit::multiline(&mut self.map_draft)
                            .code_editor()
                            .desired_rows(7)
                            .desired_width(f32::INFINITY),
                    )
                    .changed()
                {
                    changed = true;
                }
                ui.add_space(6.0);
                ui.separator();
                match &self.map_preview {
                    Some(Ok(snap)) => {
                        ui.label(
                            RichText::new(format!(
                                "Output sample  ·  {} columns  ·  {} rows",
                                snap.headers.len(),
                                snap.total_rows
                            ))
                            .size(12.0)
                            .strong()
                            .color(pal.accent),
                        );
                        egui::ScrollArea::vertical()
                            .max_height(185.0)
                            .show(ui, |ui| {
                                let _ = draw_snapshot_table(ui, snap, false, true, pal);
                            });
                    }
                    Some(Err(err)) => {
                        pal.error_callout(ui, err);
                    }
                    None => {}
                }
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(pal.primary_button("Apply mapping")).clicked() {
                        apply = true;
                    }
                    if ui.add(pal.secondary_button("Cancel")).clicked() {
                        close_clicked = true;
                    }
                });
            });

        if changed {
            self.recompute_map_preview(idx);
        }
        if apply {
            if let Some(step) = self.project.steps.get(idx) {
                if step.values.first().map(String::as_str) != Some(self.map_draft.as_str()) {
                    self.push_undo();
                    if let Some(s) = self.project.steps.get_mut(idx) {
                        s.values[0] = self.map_draft.clone();
                    }
                    self.queue_preview();
                }
            }
            self.show_map_editor = None;
        } else if !open || close_clicked {
            self.show_map_editor = None;
        }
    }

    fn draw_component_picker_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        let Some(mut state) = self.component_picker.take() else {
            return;
        };
        let mut open = true;
        let mut cancel_clicked = false;
        let mut apply = false;

        egui::Window::new(format!("{}  ·  PipeCraft Studio", state.title))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(&state.hint).size(12.5).color(pal.muted));
                ui.add_space(10.0);
                let cur = state.choices[state.selected_idx];
                egui::ComboBox::from_id_salt("component_picker_combo")
                    .selected_text(cur.name)
                    .width(ui.available_width())
                    .show_ui(ui, |ui| {
                        for (i, c) in state.choices.iter().enumerate() {
                            ui.selectable_value(&mut state.selected_idx, i, c.name);
                        }
                    });
                ui.add_space(8.0);
                pal.card_frame().show(ui, |ui| {
                    ui.label(
                        RichText::new(state.choices[state.selected_idx].help)
                            .size(12.0)
                            .color(pal.muted),
                    );
                });
                ui.add_space(12.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(pal.primary_button("Apply")).clicked() {
                        apply = true;
                    }
                    if ui.add(pal.secondary_button("Cancel")).clicked() {
                        cancel_clicked = true;
                    }
                });
            });

        if apply {
            let chosen = state.choices[state.selected_idx];
            match state.mode {
                ComponentPickerMode::ChangeStep(step_idx) => {
                    if let Some(current) = self.project.steps.get(step_idx).cloned() {
                        let old_name = component_by_id(&current.id)
                            .map(|d| d.name)
                            .unwrap_or(&current.id);
                        self.push_undo();
                        let mut replacement = Step::new(chosen.id, &[]);
                        replacement.key = current.key;
                        replacement.x = current.x;
                        replacement.y = current.y;
                        replacement.label = current.label;
                        self.project.steps[step_idx] = replacement;
                        self.queue_preview();
                        self.notify(
                            format!(
                                "Changed {} to {}. Use Undo to restore previous settings.",
                                old_name, chosen.name
                            ),
                            false,
                        );
                    }
                }
                ComponentPickerMode::InsertOnLink(link_idx) => {
                    self.add_node(Step::new(chosen.id, &[]), None, Some(link_idx));
                }
            }
        } else if open && !cancel_clicked {
            self.component_picker = Some(state);
        }
    }

    fn draw_prompt_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        let Some(mut state) = self.prompt_modal.take() else {
            return;
        };
        let mut open = true;
        let mut cancel_clicked = false;
        let mut apply = false;

        egui::Window::new(format!("{}  ·  PipeCraft Studio", state.title))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(420.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(&state.hint).size(12.5).color(pal.muted));
                ui.add_space(8.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut state.value).desired_width(f32::INFINITY),
                );
                if resp.lost_focus()
                    && ui.input(|i| {
                        i.key_pressed(egui::Key::Enter)
                            && !i.events.iter().any(|e| matches!(e, egui::Event::Ime(_)))
                    })
                {
                    apply = true;
                }
                if let Some(ref err) = state.error {
                    ui.add_space(6.0);
                    pal.error_callout(ui, err);
                }
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(pal.primary_button("Apply")).clicked() {
                        apply = true;
                    }
                    if ui.add(pal.secondary_button("Cancel")).clicked() {
                        cancel_clicked = true;
                    }
                });
            });

        if apply {
            let val = state.value.trim().to_string();
            let res: Result<(), String> = match state.kind {
                PromptKind::RenameStep(idx) => {
                    let mut draft = self.project.clone();
                    if let Some(s) = draft.steps.get_mut(idx) {
                        s.label = if val.is_empty() {
                            None
                        } else {
                            Some(val.clone())
                        };
                    }
                    draft.validate().map_err(|e| e.to_string()).map(|_| {
                        self.push_undo();
                        if let Some(s) = self.project.steps.get_mut(idx) {
                            s.label = if val.is_empty() {
                                None
                            } else {
                                Some(val.clone())
                            };
                        }
                    })
                }
                PromptKind::RenameLink(li) => {
                    let mut draft = self.project.clone();
                    if let Some(l) = draft.links.get_mut(li) {
                        l.name = if val.is_empty() {
                            None
                        } else {
                            Some(val.clone())
                        };
                    }
                    draft.validate().map_err(|e| e.to_string()).map(|_| {
                        self.push_undo();
                        if let Some(l) = self.project.links.get_mut(li) {
                            l.name = if val.is_empty() {
                                None
                            } else {
                                Some(val.clone())
                            };
                        }
                    })
                }
                PromptKind::SaveContext => self
                    .workspace
                    .save_context(&val, &self.context_draft, true)
                    .map_err(|e| e.to_string())
                    .map(|_| {
                        self.refresh_workspace_lists();
                        self.notify(
                            format!("Saved context “{}” in Workspace\\Contexts.", val),
                            false,
                        );
                    }),
            };
            if let Err(err) = res {
                state.error = Some(err);
                self.prompt_modal = Some(state);
            }
        } else if open && !cancel_clicked {
            self.prompt_modal = Some(state);
        }
    }

    fn draw_leave_confirm_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        if self.pending_leave.is_none() || self.show_save_as {
            return;
        }
        let mut choice: Option<u8> = None;
        egui::Window::new("Unsaved changes  ·  PipeCraft Studio")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(420.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(format!(
                        "Save changes to “{}” before continuing?",
                        self.project.name
                    ))
                    .size(13.5)
                    .color(pal.ink),
                );
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(pal.primary_button("Save")).clicked() {
                        choice = Some(1);
                    }
                    if ui.add(pal.danger_button("Don't save")).clicked() {
                        choice = Some(2);
                    }
                    if ui.add(pal.secondary_button("Cancel")).clicked() {
                        choice = Some(0);
                    }
                });
            });

        match choice {
            Some(0) => {
                self.pending_leave = None;
            }
            Some(1) => {
                if self.save_current(false) {
                    if let Some(act) = self.pending_leave.take() {
                        self.execute_leave(act);
                    }
                }
            }
            Some(2) => {
                if let Some(act) = self.pending_leave.take() {
                    self.execute_leave(act);
                }
            }
            _ => {}
        }
    }
}

fn layout_single_line_elided(
    painter: &egui::Painter,
    text: &str,
    font_id: egui::FontId,
    color: Color32,
    max_width: f32,
) -> Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::single_section(
        text.to_string(),
        egui::TextFormat::simple(font_id, color),
    );
    job.wrap.max_width = max_width.max(1.0);
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    job.wrap.overflow_character = Some('…');
    painter.layout_job(job)
}

fn snapshot_to_csv(snap: &Snapshot) -> String {
    let escape = |s: &str| -> String {
        if s.contains([',', '"', '\r', '\n']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    let mut out = String::new();
    out.push_str(
        &snap
            .headers
            .iter()
            .map(|h| escape(h))
            .collect::<Vec<_>>()
            .join(","),
    );
    out.push('\n');
    for row in &snap.rows {
        out.push_str(
            &row.iter()
                .map(|c| escape(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

fn draw_snapshot_table(
    ui: &mut egui::Ui,
    snap: &Snapshot,
    is_schema_comparison: bool,
    show_row_numbers: bool,
    pal: &Palette,
) -> Option<String> {
    if snap.headers.is_empty() {
        return None;
    }
    let mut copied_cell: Option<String> = None;
    let cols = snap.headers.len();
    egui::ScrollArea::horizontal().show(ui, |ui| {
        let mut builder = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
        if show_row_numbers {
            builder = builder.column(Column::exact(40.0));
        }
        for c in 0..cols {
            let min_w = if is_schema_comparison && c == cols - 1 {
                195.0
            } else {
                118.0
            };
            builder = builder.column(Column::initial(min_w).at_least(64.0).clip(true));
        }
        builder
            .header(28.0, |mut header| {
                if show_row_numbers {
                    header.col(|ui| {
                        ui.painter()
                            .rect_filled(ui.max_rect(), 0.0, pal.table_header_bg);
                        ui.label(RichText::new("#").strong().size(11.0).color(pal.subtle));
                    });
                }
                for h in &snap.headers {
                    header.col(|ui| {
                        ui.painter()
                            .rect_filled(ui.max_rect(), 0.0, pal.table_header_bg);
                        let hdr_disp: std::borrow::Cow<'_, str> = if h.contains(['\r', '\n']) {
                            std::borrow::Cow::Owned(h.replace("\r\n", " ").replace(['\r', '\n'], " "))
                        } else {
                            std::borrow::Cow::Borrowed(h.as_str())
                        };
                        ui.add(
                            egui::Label::new(
                                RichText::new(hdr_disp.as_ref())
                                    .strong()
                                    .size(12.0)
                                    .color(pal.ink),
                            )
                            .truncate(),
                        )
                        .on_hover_text(h);
                    });
                }
            })
            .body(|body| {
                body.rows(26.0, snap.rows.len(), |mut row| {
                    let r = row.index();
                    if show_row_numbers {
                        row.col(|ui| {
                            ui.label(
                                RichText::new(format!("{}", r + 1))
                                    .size(11.0)
                                    .color(pal.subtle),
                            );
                        });
                    }
                    for c in 0..cols {
                        row.col(|ui| {
                            let text = snap.rows[r].get(c).map(String::as_str).unwrap_or("");
                            if is_schema_comparison && c == cols - 1 {
                                let (bg, fg) = if text.starts_with("Error") {
                                    (pal.red_soft_bg, pal.red_fg)
                                } else if matches!(
                                    text,
                                    "Widen on run" | "Widened" | "Accept change" | "Accepted"
                                ) {
                                    (pal.accent_soft, pal.accent)
                                } else if matches!(
                                    text,
                                    "Match" | "Compatible" | "Wider target" | "Created"
                                ) {
                                    (pal.green_bg, pal.green_fg)
                                } else {
                                    (pal.track_bg, pal.muted)
                                };
                                theme::pill_badge(ui, text, bg, fg);
                            } else {
                                let display_text: std::borrow::Cow<'_, str> =
                                    if text.contains(['\r', '\n']) {
                                        std::borrow::Cow::Owned(
                                            text.replace("\r\n", " ").replace(['\r', '\n'], " "),
                                        )
                                    } else {
                                        std::borrow::Cow::Borrowed(text)
                                    };
                                let resp = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(display_text.as_ref())
                                                .size(12.0)
                                                .color(pal.ink),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(text);
                                resp.context_menu(|ui| {
                                    if ui.button("Copy cell").clicked() {
                                        copied_cell = Some(text.to_string());
                                        ui.close_menu();
                                    }
                                });
                            }
                        });
                    }
                });
            });
    });
    copied_cell
}

fn parse_workspace_arg(args: &[String]) -> Option<std::path::PathBuf> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--workspace" {
            if let Some(val) = iter.next() {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(std::path::PathBuf::from(trimmed));
                }
            }
        } else if let Some(val) = arg.strip_prefix("--workspace=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(std::path::PathBuf::from(trimmed));
            }
        }
    }
    None
}

fn normalize_dir_for_prefix(path: &std::path::Path) -> String {
    let mut s = path.to_string_lossy().replace('/', "\\");
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

fn is_under_dir(path: &std::path::Path, base: &std::path::Path) -> bool {
    let b = normalize_dir_for_prefix(base);
    if b.is_empty() {
        return false;
    }
    let p = normalize_dir_for_prefix(path);
    if p == b {
        return true;
    }
    let prefix = if b.ends_with('\\') {
        b
    } else {
        format!("{b}\\")
    };
    p.starts_with(&prefix)
}

fn is_installed_location(exe_dir: &std::path::Path, program_files: &[std::path::PathBuf]) -> bool {
    exe_dir.join(".installed").is_file()
        || exe_dir.join("unins000.exe").is_file()
        || program_files.iter().any(|pf| is_under_dir(exe_dir, pf))
}

fn resolve_workspace_base(
    exe_dir: &std::path::Path,
    args: &[String],
    env_workspace: Option<std::ffi::OsString>,
    local_app_data: Option<std::ffi::OsString>,
    program_files: &[std::path::PathBuf],
) -> std::path::PathBuf {
    if let Some(dir) = parse_workspace_arg(args) {
        return dir;
    }
    if let Some(val) = env_workspace {
        if !val.to_string_lossy().trim().is_empty() {
            return std::path::PathBuf::from(val);
        }
    }
    if is_installed_location(exe_dir, program_files) {
        if let Some(lad) = local_app_data {
            if !lad.to_string_lossy().trim().is_empty() {
                return std::path::PathBuf::from(lad).join("PipeCraft Studio");
            }
        }
    }
    exe_dir.to_path_buf()
}

fn show_startup_error(message: &str) {
    eprintln!("{message}");
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(
                hwnd: *mut core::ffi::c_void,
                text: *const u16,
                caption: *const u16,
                utype: u32,
            ) -> i32;
        }

        const MB_OK_ICONERROR: u32 = 0x0000_0010;
        let text: Vec<u16> = OsStr::new(message).encode_wide().chain([0]).collect();
        let caption: Vec<u16> = OsStr::new("PipeCraft Studio")
            .encode_wide()
            .chain([0])
            .collect();
        // SAFETY: Both UTF-16 buffers are NUL-terminated and live for the duration of MessageBoxW.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                MB_OK_ICONERROR,
            );
        }
    }
}

fn main() -> eframe::Result<()> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap());

    let args: Vec<String> = std::env::args().skip(1).collect();
    let env_workspace = std::env::var_os("PIPECRAFT_WORKSPACE");
    let local_app_data = std::env::var_os("LOCALAPPDATA");
    let program_files: Vec<std::path::PathBuf> = ["ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(std::path::PathBuf::from)
        .collect();

    let workspace_base = resolve_workspace_base(
        &exe_dir,
        &args,
        env_workspace,
        local_app_data,
        &program_files,
    );

    let workspace = match Workspace::open(&workspace_base) {
        Ok(ws) => ws,
        Err(err) => {
            show_startup_error(&format!(
                "Could not open PipeCraft Studio workspace at:\n{}\n\n{err}",
                workspace_base.join("Workspace").display()
            ));
            std::process::exit(1);
        }
    };
    let dark_mode = read_theme_pref(&workspace);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PipeCraft Studio")
            .with_icon(Arc::new(theme::app_icon()))
            .with_inner_size([1440.0, 900.0])
            .with_min_inner_size([960.0, 620.0]),
        ..Default::default()
    };

    let result = eframe::run_native(
        "PipeCraft Studio",
        options,
        Box::new(move |cc| {
            theme::install_fonts(&cc.egui_ctx);
            theme::apply_studio_visuals(&cc.egui_ctx, dark_mode);
            Ok(Box::new(PipeCraftApp::new(workspace, dark_mode)))
        }),
    );
    if let Err(ref err) = result {
        show_startup_error(&format!("PipeCraft Studio could not start:\n\n{err}"));
    }
    result
}

#[cfg(test)]
mod startup_tests {
    use super::*;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "pipecraft-startup-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let dir = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cli_workspace_overrides_env_and_installed() {
        let exe_dir = Path::new(r"C:\Program Files\PipeCraft Studio");
        let pf = vec![PathBuf::from(r"C:\Program Files")];
        let env_ws = Some(OsString::from(r"D:\EnvWorkspace"));
        let lad = Some(OsString::from(r"C:\Users\alice\AppData\Local"));

        let args_space = vec!["--workspace".to_string(), r"E:\CliSpace".to_string()];
        assert_eq!(
            resolve_workspace_base(exe_dir, &args_space, env_ws.clone(), lad.clone(), &pf),
            PathBuf::from(r"E:\CliSpace")
        );

        let args_eq = vec![r"--workspace=E:\CliEq".to_string()];
        assert_eq!(
            resolve_workspace_base(exe_dir, &args_eq, env_ws, lad, &pf),
            PathBuf::from(r"E:\CliEq")
        );
    }

    #[test]
    fn env_workspace_overrides_installed_default() {
        let exe_dir = Path::new(r"C:\Program Files\PipeCraft Studio");
        let pf = vec![PathBuf::from(r"C:\Program Files")];
        let resolved = resolve_workspace_base(
            exe_dir,
            &[],
            Some(OsString::from(r"D:\Shared\Studio")),
            Some(OsString::from(r"C:\Users\alice\AppData\Local")),
            &pf,
        );
        assert_eq!(resolved, PathBuf::from(r"D:\Shared\Studio"));
    }

    #[test]
    fn installed_detection_covers_markers_and_program_files() {
        let pf = vec![PathBuf::from(r"C:\Program Files")];
        let lad = Some(OsString::from(r"C:\Users\alice\AppData\Local"));

        let pf_app = Path::new(r"C:\Program Files\PipeCraft Studio");
        assert!(is_installed_location(pf_app, &pf));
        assert_eq!(
            resolve_workspace_base(pf_app, &[], None, lad.clone(), &pf),
            PathBuf::from(r"C:\Users\alice\AppData\Local\PipeCraft Studio")
        );

        let sibling = Path::new(r"C:\Program Files2\PipeCraft Studio");
        assert!(!is_installed_location(sibling, &pf));
        assert_eq!(
            resolve_workspace_base(sibling, &[], None, lad.clone(), &pf),
            sibling.to_path_buf()
        );

        let tmp_installed = TempDir::new("marker");
        std::fs::write(tmp_installed.0.join(".installed"), "installed\n").unwrap();
        assert!(is_installed_location(&tmp_installed.0, &[]));
        assert_eq!(
            resolve_workspace_base(&tmp_installed.0, &[], None, lad.clone(), &[]),
            PathBuf::from(r"C:\Users\alice\AppData\Local\PipeCraft Studio")
        );

        let tmp_unins = TempDir::new("unins");
        std::fs::write(tmp_unins.0.join("unins000.exe"), "").unwrap();
        assert!(is_installed_location(&tmp_unins.0, &[]));
        assert_eq!(
            resolve_workspace_base(&tmp_unins.0, &[], None, lad, &[]),
            PathBuf::from(r"C:\Users\alice\AppData\Local\PipeCraft Studio")
        );
    }

    #[test]
    fn portable_mode_keeps_exe_dir_workspace() {
        let tmp = TempDir::new("portable");
        let pf = vec![PathBuf::from(r"C:\Program Files")];
        let lad = Some(OsString::from(r"C:\Users\alice\AppData\Local"));
        assert!(!is_installed_location(&tmp.0, &pf));
        assert_eq!(
            resolve_workspace_base(&tmp.0, &[], None, lad, &pf),
            tmp.0
        );
    }

    #[test]
    fn opens_nested_local_app_data_workspace_when_missing() {
        let tmp = TempDir::new("nested");
        let base = tmp.0.join("PipeCraft Studio");
        assert!(!base.exists());
        let ws = Workspace::open(&base).expect("Workspace::open should create missing parent dirs");
        assert!(ws.projects_dir().is_dir());
        assert!(ws.input_dir().is_dir());
        assert!(ws.output_dir().is_dir());
        assert!(ws.connections_dir().is_dir());
        assert!(ws.contexts_dir().is_dir());
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "pipecraft-layout-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let dir = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn new_test_app(label: &str) -> (TempDir, PipeCraftApp, egui::Context) {
        let tmp = TempDir::new(label);
        let ws = Workspace::open(&tmp.0).expect("open temp workspace");
        let mut app = PipeCraftApp::new(ws, false);
        app.did_auto_restore = true;
        app.did_auto_check_updates = true;
        app.account_dialog.enter_guest_mode();
        let ctx = egui::Context::default();
        theme::apply_studio_visuals(&ctx, false);
        (tmp, app, ctx)
    }

    fn run_frame(ctx: &egui::Context, app: &mut PipeCraftApp) {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1440.0, 900.0))),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            app.render_ui(ctx);
        });
    }

    fn panel_width(ctx: &egui::Context, id: &str) -> f32 {
        egui::containers::panel::PanelState::load(ctx, egui::Id::new(id))
            .unwrap_or_else(|| panic!("missing PanelState for {id}"))
            .rect
            .width()
    }

    fn seed_panel_width(ctx: &egui::Context, id: &str, width: f32) {
        let rect = Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 800.0));
        ctx.data_mut(|d| {
            d.insert_persisted(
                egui::Id::new(id),
                egui::containers::panel::PanelState { rect },
            );
        });
    }

    #[test]
    fn left_sidebar_palette_does_not_overflow_or_create_gap() {
        let (_tmp, mut app, ctx) = new_test_app("palette");
        let mut prev_left_w: Option<f32> = None;
        for _ in 0..8 {
            run_frame(&ctx, &mut app);
            let left_w = panel_width(&ctx, "left_sidebar");
            let right_w = panel_width(&ctx, "inspector");
            assert!(
                left_w <= 263.0,
                "left_sidebar grew unexpectedly: {left_w}"
            );
            assert!(
                left_w + right_w <= 582.0,
                "combined sidebar widths grew unexpectedly: left={left_w}, right={right_w}"
            );
            if let Some(prev) = prev_left_w {
                assert!(
                    (left_w - prev).abs() <= 0.5,
                    "left_sidebar width drifted between frames: prev={prev}, now={left_w}"
                );
            }
            prev_left_w = Some(left_w);
        }

        app.palette_query = "db".into();
        for _ in 0..4 {
            run_frame(&ctx, &mut app);
            let left_w = panel_width(&ctx, "left_sidebar");
            assert!(
                left_w <= 263.0,
                "left_sidebar overflowed with palette_query: {left_w}"
            );
        }

        app.palette_query = "very_long_search_query_without_spaces_".repeat(3);
        for _ in 0..4 {
            run_frame(&ctx, &mut app);
            let left_w = panel_width(&ctx, "left_sidebar");
            assert!(
                left_w <= 263.0,
                "left_sidebar overflowed with long palette_query: {left_w}"
            );
        }

        app.palette_query.clear();
        app.only_favorites = true;
        for _ in 0..4 {
            run_frame(&ctx, &mut app);
            let left_w = panel_width(&ctx, "left_sidebar");
            assert!(
                left_w <= 263.0,
                "left_sidebar overflowed with only_favorites: {left_w}"
            );
        }

        // Also verify canvas width has no phantom gap when a step is present
        app.only_favorites = false;
        let step = Step::new("read", &[]);
        app.project.steps.push(step);
        for _ in 0..4 {
            run_frame(&ctx, &mut app);
            let left_w = panel_width(&ctx, "left_sidebar");
            let right_w = panel_width(&ctx, "inspector");
            assert!(left_w <= 263.0, "left_sidebar overflowed with step: {left_w}");
            assert!(
                left_w + right_w <= 582.0,
                "sidebars overflowed with step: left={left_w}, right={right_w}"
            );
            let expected_canvas_w = 1440.0 - left_w - right_w;
            assert!(
                (app.last_canvas_size.x - expected_canvas_w).abs() <= 4.0,
                "canvas width gap detected: canvas_x={}, expected={expected_canvas_w}",
                app.last_canvas_size.x
            );
        }
    }

    #[test]
    fn left_sidebar_repository_truncates_long_names() {
        let (_tmp, mut app, ctx) = new_test_app("repo");
        let long_name = "a".repeat(80);
        app.left_tab = LeftTab::Repository;
        app.saved_projects = vec![long_name.clone()];
        app.input_files = vec![format!("{long_name}.csv")];
        app.saved_contexts = vec![long_name.clone()];
        app.saved_connections = vec![long_name];
        for _ in 0..6 {
            run_frame(&ctx, &mut app);
            let left_w = panel_width(&ctx, "left_sidebar");
            assert!(
                left_w <= 263.0,
                "left_sidebar overflowed on Repository tab: {left_w}"
            );
        }
    }

    #[test]
    fn side_panels_fit_at_min_width_with_inspector_controls() {
        let (_tmp, mut app, ctx) = new_test_app("min-width");
        seed_panel_width(&ctx, "left_sidebar", 216.0);
        seed_panel_width(&ctx, "inspector", 256.0);

        let long_val = "very_long_unbroken_identifier_value_".repeat(3);
        let mut s_read = Step::new("read", &[&format!("{long_val}.csv")]);
        s_read.key = "s_read".into();
        let mut s_db = Step::new("dbInput", &[&long_val, "SELECT * FROM some_very_long_table_name"]);
        s_db.key = "s_db".into();
        let mut s_join = Step::new("joinRows", &[&long_val, &long_val]);
        s_join.key = "s_join".into();

        app.input_files = vec![format!("{long_val}.csv")];
        app.saved_connections = vec![long_val.clone()];
        app.project.steps = vec![s_read, s_db, s_join];
        app.project.links = vec![
            pipecraft_core::graph::Link {
                from: "s_read".into(),
                to: "s_join".into(),
                port: 0,
                reject: false,
                name: Some(long_val.clone()),
            },
            pipecraft_core::graph::Link {
                from: "s_db".into(),
                to: "s_join".into(),
                port: 1,
                reject: false,
                name: Some(long_val),
            },
        ];
        app.only_favorites = true;

        for sel in [0, 1, 2] {
            app.selected = Some(sel);
            for _ in 0..4 {
                run_frame(&ctx, &mut app);
                let left_w = panel_width(&ctx, "left_sidebar");
                let right_w = panel_width(&ctx, "inspector");
                assert!(
                    left_w <= 217.0,
                    "left_sidebar grew past min width for sel={sel}: {left_w}"
                );
                assert!(
                    right_w <= 257.0,
                    "inspector grew past min width for sel={sel}: {right_w}"
                );
            }
        }
    }

    #[test]
    fn update_modal_and_badge_do_not_overflow_sidebars() {
        let (_tmp, mut app, ctx) = new_test_app("update-modal");
        let release = updater::ReleaseInfo {
            tag_name: "v0.2.0".into(),
            version: "0.2.0".into(),
            name: "PipeCraft Studio & Agent v0.2.0".into(),
            notes: "## Highlights\n- Automatic update notifications\n- Faster previews".into(),
            html_url: "https://github.com/hstpark/PipeCraft-Rust/releases/tag/v0.2.0".into(),
            published_at: Some("2026-12-28T00:00:00Z".into()),
            installer_asset: Some(updater::ReleaseAsset {
                name: "PipeCraft-Studio-Setup-0.2.0-x64.exe".into(),
                size: 5_242_880,
                download_url: "https://github.com/hstpark/PipeCraft-Rust/releases/download/v0.2.0/PipeCraft-Studio-Setup-0.2.0-x64.exe".into(),
                sha256: Some("a".repeat(64)),
            }),
            checksums_asset: None,
            all_assets: Vec::new(),
        };
        app.update_dialog.seed_available_update_for_test(release);
        app.update_dialog.open = true;
        assert_eq!(app.update_dialog.has_available_update(), Some("0.2.0"));
        assert!(app.update_dialog.open);
        for _ in 0..6 {
            run_frame(&ctx, &mut app);
            let left_w = panel_width(&ctx, "left_sidebar");
            let right_w = panel_width(&ctx, "inspector");
            assert!(
                left_w <= 263.0,
                "left_sidebar grew unexpectedly with update modal: {left_w}"
            );
            assert!(
                left_w + right_w <= 582.0,
                "combined sidebar widths grew unexpectedly with update modal: left={left_w}, right={right_w}"
            );
        }
    }
}

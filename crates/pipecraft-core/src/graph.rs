use crate::error::{FlowError, FlowResult};
use crate::project::{require_component, Project, Step, MAX_STEPS};
use ahash::AHashMap;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Link {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub port: usize,
    #[serde(default)]
    pub reject: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl Link {
    pub fn new(from: &str, to: &str, port: usize, reject: bool) -> Self {
        Self {
            from: from.to_string(),
            to: to.to_string(),
            port,
            reject,
            name: None,
        }
    }
}

fn valid_position(value: f64) -> bool {
    value == -1.0 || (value >= 0.0 && value <= 1_000_000.0)
}

fn valid_caption(text: Option<&str>) -> bool {
    match text {
        None => true,
        Some(t) => {
            t.chars().count() <= 512
                && !t
                    .chars()
                    .any(|ch| ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}')
        }
    }
}

pub fn check_layout(step: &Step) -> FlowResult<()> {
    if !valid_position(step.x) || !valid_position(step.y) || !valid_caption(step.label.as_deref()) {
        return Err(FlowError::invalid("Check the component position and label."));
    }
    if step.key.chars().count() > 128
        || step.key != step.key.trim()
        || !valid_caption(Some(&step.key))
    {
        return Err(FlowError::invalid(
            "Choose a single-line component key of up to 128 characters.",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct OutputRef {
    pub source_index: usize,
    pub reject: bool,
}

#[derive(Clone, Debug)]
pub struct GraphNode {
    pub index: usize,
    pub inputs: Vec<Option<OutputRef>>,
    pub main_consumers: usize,
    pub reject_consumers: usize,
    pub has_reject: bool,
}

pub struct ExecutionGraph {
    pub nodes: Vec<GraphNode>,
    pub order: Vec<usize>,
}

impl ExecutionGraph {
    pub fn build(
        project: &Project,
        candidate: Option<&Link>,
    ) -> Result<Self, (FlowError, isize)> {
        if project.steps.len() > MAX_STEPS {
            return Err((
                FlowError::invalid("Check the project's steps and connections."),
                -1,
            ));
        }

        let mut by_key: AHashMap<&str, usize> = AHashMap::with_capacity(project.steps.len());
        let mut nodes = Vec::with_capacity(project.steps.len());
        for (i, step) in project.steps.iter().enumerate() {
            if step.key.trim().is_empty() || by_key.contains_key(step.key.as_str()) {
                return Err((
                    FlowError::invalid("Every component needs a unique key."),
                    i as isize,
                ));
            }
            if let Err(e) = check_layout(step) {
                return Err((e, i as isize));
            }
            let def = match require_component(&step.id) {
                Ok(d) => d,
                Err(e) => return Err((e, i as isize)),
            };
            by_key.insert(step.key.as_str(), i);
            nodes.push(GraphNode {
                index: i,
                inputs: vec![None; def.input_count()],
                main_consumers: 0,
                reject_consumers: 0,
                has_reject: def.has_reject(),
            });
        }

        let links_iter = project.links.iter().chain(candidate.into_iter());
        for link in links_iter {
            let Some(&to_idx) = by_key.get(link.to.as_str()) else {
                let fail_idx = by_key
                    .get(link.from.as_str())
                    .map(|&idx| idx as isize)
                    .unwrap_or(-1);
                return Err((
                    FlowError::invalid("The connection destination is missing."),
                    fail_idx,
                ));
            };
            let Some(&from_idx) = by_key.get(link.from.as_str()) else {
                return Err((
                    FlowError::invalid("The connection source is missing."),
                    to_idx as isize,
                ));
            };
            if from_idx == to_idx {
                return Err((
                    FlowError::invalid("A component cannot connect to itself."),
                    to_idx as isize,
                ));
            }
            let from_def = require_component(&project.steps[from_idx].id).unwrap();
            if from_def.is_output() {
                return Err((
                    FlowError::invalid("An output cannot send rows to another component."),
                    to_idx as isize,
                ));
            }
            if link.reject && !nodes[from_idx].has_reject {
                return Err((
                    FlowError::invalid("This component has no Reject output."),
                    to_idx as isize,
                ));
            }
            if link.port >= nodes[to_idx].inputs.len() {
                return Err((
                    FlowError::invalid("Choose an available input on the destination."),
                    to_idx as isize,
                ));
            }
            if nodes[to_idx].inputs[link.port].is_some() {
                return Err((
                    FlowError::invalid("Disconnect the existing link to this input first."),
                    to_idx as isize,
                ));
            }
            if !valid_caption(link.name.as_deref()) {
                return Err((
                    FlowError::invalid(
                        "Use a single line of up to 512 characters for the connection name.",
                    ),
                    to_idx as isize,
                ));
            }
            nodes[to_idx].inputs[link.port] = Some(OutputRef {
                source_index: from_idx,
                reject: link.reject,
            });
            if link.reject {
                nodes[from_idx].reject_consumers += 1;
            } else {
                nodes[from_idx].main_consumers += 1;
            }
        }

        let n = nodes.len();
        let mut state = vec![0u8; n]; // 0 = unvisited, 1 = visiting, 2 = visited
        let mut order = Vec::with_capacity(n);

        fn visit(
            idx: usize,
            nodes: &[GraphNode],
            state: &mut [u8],
            order: &mut Vec<usize>,
        ) -> Result<(), (FlowError, isize)> {
            if state[idx] == 2 {
                return Ok(());
            }
            if state[idx] == 1 {
                return Err((
                    FlowError::invalid(
                        "This connection creates a cycle. Remove a link to break the loop.",
                    ),
                    idx as isize,
                ));
            }
            state[idx] = 1;
            for input in &nodes[idx].inputs {
                if let Some(src) = input {
                    visit(src.source_index, nodes, state, order)?;
                }
            }
            state[idx] = 2;
            order.push(idx);
            Ok(())
        }

        for i in 0..n {
            visit(i, &nodes, &mut state, &mut order)?;
        }

        Ok(Self { nodes, order })
    }
}

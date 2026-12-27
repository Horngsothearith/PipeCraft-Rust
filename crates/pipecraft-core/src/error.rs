use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum FlowError {
    InvalidData(String),
    Io(String),
    Canceled,
    Overflow,
}

impl FlowError {
    pub fn invalid<S: Into<String>>(msg: S) -> Self {
        FlowError::InvalidData(msg.into())
    }

    pub fn io<S: Into<String>>(msg: S) -> Self {
        FlowError::Io(msg.into())
    }
}

impl fmt::Display for FlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowError::InvalidData(m) => write!(f, "{}", m),
            FlowError::Io(m) => write!(f, "{}", m),
            FlowError::Canceled => write!(f, "Stopped. No output file was created."),
            FlowError::Overflow => write!(f, "A number exceeds the supported decimal range."),
        }
    }
}

impl std::error::Error for FlowError {}

impl From<std::io::Error> for FlowError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            FlowError::Io(
                "Access denied. Use a writable local workspace and close any locked files."
                    .to_string(),
            )
        } else {
            FlowError::Io(e.to_string())
        }
    }
}

pub type FlowResult<T> = Result<T, FlowError>;

#[derive(Clone, Default)]
pub struct CancelFlag(Arc<AtomicBool>);

impl CancelFlag {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    #[inline]
    pub fn is_canceled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn check(&self) -> FlowResult<()> {
        if self.is_canceled() {
            Err(FlowError::Canceled)
        } else {
            Ok(())
        }
    }
}

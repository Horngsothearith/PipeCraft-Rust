pub mod context;
pub mod database;
pub mod db_schema;
pub mod db_schema_history;
pub mod delimited;
pub mod engine;
pub mod error;
pub mod extra;
pub mod finder;
pub mod git;
pub mod graph;
pub mod odbc_ffi;
pub mod project;
pub mod records;
pub mod table;
pub mod workbook;
pub mod workspace;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

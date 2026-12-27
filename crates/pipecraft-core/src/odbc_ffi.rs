//! Thin, safe wrapper around Windows inbox `odbc32.dll` and runtime-loaded Linux unixODBC
//! (`libodbc.so.2`) using the ODBC 3.x Unicode API.
//! Supports SQL Server, PostgreSQL, MySQL, and generic ODBC/DSN drivers with zero link-time
//! dependency on `unixodbc-dev` and zero external crate dependencies on Windows.

use crate::database::{DbConn, DbError, DbParam, DbQueryResult};
use crate::db_schema::DbColumnSpec;
use crate::error::CancelFlag;

pub const SQL_SUCCESS: i16 = 0;
pub const SQL_SUCCESS_WITH_INFO: i16 = 1;
pub const SQL_NULL_DATA: isize = -1;
pub const SQL_NO_TOTAL: isize = -4;

/// Append UTF-16 code units from a single `SQLGetData(..., SQL_C_WCHAR, ...)` chunk into `acc`.
/// Returns `true` if another `SQLGetData` call is needed to fetch remaining data.
pub fn append_utf16_chunk(acc: &mut Vec<u16>, chunk: &[u16], ind: isize, rc: i16) -> bool {
    if chunk.len() <= 1 || ind == SQL_NULL_DATA {
        return false;
    }
    if ind < 0 && ind != SQL_NO_TOTAL {
        return false;
    }
    let max_units = chunk.len() - 1;
    let buf_bytes = chunk.len() * 2;
    if ind == SQL_NO_TOTAL || (ind as usize) >= buf_bytes {
        // Truncated chunk: scan up to the first NUL terminator within chunk[..max_units]
        // so early NULs written by drivers avoiding surrogate-pair splits never read stale
        // data from previous iterations.
        let slice = &chunk[..max_units];
        let units = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        acc.extend_from_slice(&slice[..units]);
        rc != SQL_SUCCESS && units > 0
    } else {
        // Entire remaining value fit in this chunk (ind <= max_units * 2).
        let units = ((ind as usize) / 2).min(max_units);
        acc.extend_from_slice(&chunk[..units]);
        false
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;

    type SqlHandle = *mut c_void;
    type SqlReturn = i16;
    type SqlSmallInt = i16;
    type SqlUSmallInt = u16;
    type SqlInteger = i32;
    type SqlLen = isize;
    type SqlULen = usize;
    type SqlWChar = u16;

    const SQL_NULL_HANDLE: SqlHandle = ptr::null_mut();
    const SQL_HANDLE_ENV: SqlSmallInt = 1;
    const SQL_HANDLE_DBC: SqlSmallInt = 2;
    const SQL_HANDLE_STMT: SqlSmallInt = 3;

    const SQL_NO_DATA: SqlReturn = 100;

    const SQL_ATTR_ODBC_VERSION: SqlInteger = 200;
    const SQL_OV_ODBC3: SqlHandle = 3usize as SqlHandle;
    const SQL_ATTR_LOGIN_TIMEOUT: SqlInteger = 103;
    const SQL_ATTR_AUTOCOMMIT: SqlInteger = 102;
    const SQL_AUTOCOMMIT_OFF: SqlHandle = 0usize as SqlHandle;
    const SQL_AUTOCOMMIT_ON: SqlHandle = 1usize as SqlHandle;
    const SQL_ATTR_QUERY_TIMEOUT: SqlInteger = 0;
    const SQL_IS_UINTEGER: SqlInteger = -5;

    const SQL_COMMIT: SqlSmallInt = 0;
    const SQL_ROLLBACK: SqlSmallInt = 1;
    const SQL_DRIVER_NOPROMPT: SqlUSmallInt = 0;
    const SQL_DBMS_VER: SqlUSmallInt = 18;

    const SQL_DESC_TYPE_NAME: SqlUSmallInt = 14;
    const SQL_DESC_CONCISE_TYPE: SqlUSmallInt = 2;
    const SQL_DESC_PRECISION: SqlUSmallInt = 1005;
    const SQL_DESC_SCALE: SqlUSmallInt = 1006;

    const SQL_NULLABLE: SqlSmallInt = 1;
    const SQL_NO_NULLS: SqlSmallInt = 0;

    const SQL_C_WCHAR: SqlSmallInt = -8;
    const SQL_WVARCHAR: SqlSmallInt = -9;
    const SQL_WLONGVARCHAR: SqlSmallInt = -10;
    const SQL_PARAM_INPUT: SqlSmallInt = 1;
    const SQL_NTS: SqlLen = -3;
    const SQL_RESET_PARAMS: SqlUSmallInt = 3;

    #[link(name = "odbc32")]
    extern "system" {
        fn SQLAllocHandle(
            handle_type: SqlSmallInt,
            input_handle: SqlHandle,
            output_handle: *mut SqlHandle,
        ) -> SqlReturn;
        fn SQLFreeHandle(handle_type: SqlSmallInt, handle: SqlHandle) -> SqlReturn;
        fn SQLSetEnvAttr(
            env: SqlHandle,
            attr: SqlInteger,
            value: SqlHandle,
            str_len: SqlInteger,
        ) -> SqlReturn;
        fn SQLSetConnectAttrW(
            dbc: SqlHandle,
            attr: SqlInteger,
            value: SqlHandle,
            str_len: SqlInteger,
        ) -> SqlReturn;
        fn SQLSetStmtAttrW(
            stmt: SqlHandle,
            attr: SqlInteger,
            value: SqlHandle,
            str_len: SqlInteger,
        ) -> SqlReturn;
        fn SQLDriverConnectW(
            dbc: SqlHandle,
            hwnd: SqlHandle,
            in_conn_str: *const SqlWChar,
            in_len: SqlSmallInt,
            out_conn_str: *mut SqlWChar,
            out_buf_len: SqlSmallInt,
            out_len: *mut SqlSmallInt,
            driver_completion: SqlUSmallInt,
        ) -> SqlReturn;
        fn SQLDisconnect(dbc: SqlHandle) -> SqlReturn;
        fn SQLEndTran(
            handle_type: SqlSmallInt,
            handle: SqlHandle,
            completion_type: SqlSmallInt,
        ) -> SqlReturn;
        fn SQLGetInfoW(
            dbc: SqlHandle,
            info_type: SqlUSmallInt,
            info_val: *mut c_void,
            buf_len: SqlSmallInt,
            str_len: *mut SqlSmallInt,
        ) -> SqlReturn;
        fn SQLPrepareW(
            stmt: SqlHandle,
            sql: *const SqlWChar,
            len: SqlInteger,
        ) -> SqlReturn;
        fn SQLExecDirectW(
            stmt: SqlHandle,
            sql: *const SqlWChar,
            len: SqlInteger,
        ) -> SqlReturn;
        fn SQLExecute(stmt: SqlHandle) -> SqlReturn;
        fn SQLFreeStmt(stmt: SqlHandle, option: SqlUSmallInt) -> SqlReturn;
        fn SQLBindParameter(
            stmt: SqlHandle,
            param_num: SqlUSmallInt,
            io_type: SqlSmallInt,
            value_type: SqlSmallInt,
            param_type: SqlSmallInt,
            col_size: SqlULen,
            decimal_digits: SqlSmallInt,
            param_val: *mut c_void,
            buf_len: SqlLen,
            str_len_or_ind: *mut SqlLen,
        ) -> SqlReturn;
        fn SQLNumResultCols(stmt: SqlHandle, col_count: *mut SqlSmallInt) -> SqlReturn;
        fn SQLDescribeColW(
            stmt: SqlHandle,
            col_num: SqlUSmallInt,
            col_name: *mut SqlWChar,
            buf_len: SqlSmallInt,
            name_len: *mut SqlSmallInt,
            data_type: *mut SqlSmallInt,
            col_size: *mut SqlULen,
            decimal_digits: *mut SqlSmallInt,
            nullable: *mut SqlSmallInt,
        ) -> SqlReturn;
        fn SQLColAttributeW(
            stmt: SqlHandle,
            col_num: SqlUSmallInt,
            field_id: SqlUSmallInt,
            char_attr: *mut c_void,
            buf_len: SqlSmallInt,
            str_len: *mut SqlSmallInt,
            num_attr: *mut SqlLen,
        ) -> SqlReturn;
        fn SQLFetch(stmt: SqlHandle) -> SqlReturn;
        fn SQLGetData(
            stmt: SqlHandle,
            col_num: SqlUSmallInt,
            target_type: SqlSmallInt,
            target_val: *mut c_void,
            buf_len: SqlLen,
            str_len_or_ind: *mut SqlLen,
        ) -> SqlReturn;
        fn SQLTablesW(
            stmt: SqlHandle,
            catalog: *const SqlWChar,
            cat_len: SqlSmallInt,
            schema: *const SqlWChar,
            schema_len: SqlSmallInt,
            table: *const SqlWChar,
            table_len: SqlSmallInt,
            table_type: *const SqlWChar,
            type_len: SqlSmallInt,
        ) -> SqlReturn;
        fn SQLGetDiagRecW(
            handle_type: SqlSmallInt,
            handle: SqlHandle,
            rec_num: SqlSmallInt,
            sql_state: *mut SqlWChar,
            native_error: *mut SqlInteger,
            msg_text: *mut SqlWChar,
            buf_len: SqlSmallInt,
            text_len: *mut SqlSmallInt,
        ) -> SqlReturn;
    }

    fn is_ok(rc: SqlReturn) -> bool {
        rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn from_wide_nul(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn read_diag(handle_type: SqlSmallInt, handle: SqlHandle) -> DbError {
        let mut states = Vec::new();
        let mut messages = Vec::new();
        let mut native_code: i32 = 0;
        let mut rec: SqlSmallInt = 1;
        loop {
            let mut state = [0u16; 6];
            let mut native: SqlInteger = 0;
            let mut msg = [0u16; 1024];
            let mut msg_len: SqlSmallInt = 0;
            let rc = unsafe {
                SQLGetDiagRecW(
                    handle_type,
                    handle,
                    rec,
                    state.as_mut_ptr(),
                    &mut native,
                    msg.as_mut_ptr(),
                    msg.len() as SqlSmallInt,
                    &mut msg_len,
                )
            };
            if !is_ok(rc) {
                break;
            }
            if rec == 1 {
                native_code = native;
            }
            let st = from_wide_nul(&state);
            if !st.is_empty() {
                states.push(st);
            }
            let m = from_wide_nul(&msg[..(msg_len.max(0) as usize).min(msg.len())]);
            let cleaned = m.replace(['\r', '\n'], " ").trim().to_string();
            if !cleaned.is_empty() {
                messages.push(cleaned);
            }
            rec += 1;
            if rec > 8 {
                break;
            }
        }
        let message = if messages.is_empty() {
            "Database error.".to_string()
        } else {
            messages.join(" ")
        };
        DbError {
            message,
            sql_states: states,
            native_code,
        }
    }

    struct StmtGuard(SqlHandle);
    impl Drop for StmtGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    SQLFreeHandle(SQL_HANDLE_STMT, self.0);
                }
            }
        }
    }

    pub struct OdbcConnection {
        env: SqlHandle,
        dbc: SqlHandle,
        provider: String,
    }

    unsafe impl Send for OdbcConnection {}

    impl Drop for OdbcConnection {
        fn drop(&mut self) {
            unsafe {
                if !self.dbc.is_null() {
                    SQLDisconnect(self.dbc);
                    SQLFreeHandle(SQL_HANDLE_DBC, self.dbc);
                }
                if !self.env.is_null() {
                    SQLFreeHandle(SQL_HANDLE_ENV, self.env);
                }
            }
        }
    }

    impl OdbcConnection {
        pub fn connect(conn_str: &str, provider: &str) -> Result<Self, DbError> {
            let mut env: SqlHandle = SQL_NULL_HANDLE;
            let rc = unsafe { SQLAllocHandle(SQL_HANDLE_ENV, SQL_NULL_HANDLE, &mut env) };
            if !is_ok(rc) || env.is_null() {
                return Err(DbError::simple("Could not initialize ODBC environment."));
            }
            let rc = unsafe { SQLSetEnvAttr(env, SQL_ATTR_ODBC_VERSION, SQL_OV_ODBC3, 0) };
            if !is_ok(rc) {
                let err = read_diag(SQL_HANDLE_ENV, env);
                unsafe { SQLFreeHandle(SQL_HANDLE_ENV, env) };
                return Err(err);
            }
            let mut dbc: SqlHandle = SQL_NULL_HANDLE;
            let rc = unsafe { SQLAllocHandle(SQL_HANDLE_DBC, env, &mut dbc) };
            if !is_ok(rc) || dbc.is_null() {
                let err = read_diag(SQL_HANDLE_ENV, env);
                unsafe { SQLFreeHandle(SQL_HANDLE_ENV, env) };
                return Err(err);
            }
            unsafe {
                SQLSetConnectAttrW(dbc, SQL_ATTR_LOGIN_TIMEOUT, 15usize as SqlHandle, SQL_IS_UINTEGER);
            }
            let wide = to_wide(conn_str);
            let mut out_buf = [0u16; 1024];
            let mut out_len: SqlSmallInt = 0;
            let rc = unsafe {
                SQLDriverConnectW(
                    dbc,
                    SQL_NULL_HANDLE,
                    wide.as_ptr(),
                    SQL_NTS as SqlSmallInt,
                    out_buf.as_mut_ptr(),
                    out_buf.len() as SqlSmallInt,
                    &mut out_len,
                    SQL_DRIVER_NOPROMPT,
                )
            };
            if !is_ok(rc) {
                let err = read_diag(SQL_HANDLE_DBC, dbc);
                unsafe {
                    SQLFreeHandle(SQL_HANDLE_DBC, dbc);
                    SQLFreeHandle(SQL_HANDLE_ENV, env);
                }
                return Err(err);
            }
            Ok(Self {
                env,
                dbc,
                provider: provider.to_string(),
            })
        }

        fn alloc_stmt(&self) -> Result<StmtGuard, DbError> {
            let mut stmt: SqlHandle = SQL_NULL_HANDLE;
            let rc = unsafe { SQLAllocHandle(SQL_HANDLE_STMT, self.dbc, &mut stmt) };
            if !is_ok(rc) || stmt.is_null() {
                return Err(read_diag(SQL_HANDLE_DBC, self.dbc));
            }
            unsafe {
                SQLSetStmtAttrW(
                    stmt,
                    SQL_ATTR_QUERY_TIMEOUT,
                    60usize as SqlHandle,
                    SQL_IS_UINTEGER,
                );
            }
            Ok(StmtGuard(stmt))
        }

        fn read_columns(&self, stmt: SqlHandle, col_count: usize) -> Result<(Vec<String>, Vec<DbColumnSpec>), DbError> {
            let mut names = Vec::with_capacity(col_count);
            let mut specs = Vec::with_capacity(col_count);
            for i in 1..=(col_count as SqlUSmallInt) {
                let mut name_buf = [0u16; 256];
                let mut name_len: SqlSmallInt = 0;
                let mut data_type: SqlSmallInt = 0;
                let mut col_size: SqlULen = 0;
                let mut dec_digits: SqlSmallInt = 0;
                let mut nullable_raw: SqlSmallInt = 2;
                let rc = unsafe {
                    SQLDescribeColW(
                        stmt,
                        i,
                        name_buf.as_mut_ptr(),
                        name_buf.len() as SqlSmallInt,
                        &mut name_len,
                        &mut data_type,
                        &mut col_size,
                        &mut dec_digits,
                        &mut nullable_raw,
                    )
                };
                if !is_ok(rc) {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt));
                }
                let name = from_wide_nul(&name_buf[..(name_len.max(0) as usize).min(name_buf.len())]);
                names.push(name);

                // Read provider type name via SQL_DESC_TYPE_NAME
                let mut type_name_buf = [0u16; 256];
                let mut type_name_bytes: SqlSmallInt = 0;
                let mut num_dummy: SqlLen = 0;
                let trc = unsafe {
                    SQLColAttributeW(
                        stmt,
                        i,
                        SQL_DESC_TYPE_NAME,
                        type_name_buf.as_mut_ptr() as *mut c_void,
                        (type_name_buf.len() * 2) as SqlSmallInt,
                        &mut type_name_bytes,
                        &mut num_dummy,
                    )
                };
                let type_name = if is_ok(trc) && type_name_bytes > 0 {
                    let units = ((type_name_bytes as usize) / 2).min(type_name_buf.len());
                    from_wide_nul(&type_name_buf[..units])
                } else {
                    sql_type_fallback(data_type).to_string()
                };

                let mut prec_attr: SqlLen = 0;
                let mut scale_attr: SqlLen = 0;
                unsafe {
                    let _ = SQLColAttributeW(stmt, i, SQL_DESC_PRECISION, ptr::null_mut(), 0, ptr::null_mut(), &mut prec_attr);
                    let _ = SQLColAttributeW(stmt, i, SQL_DESC_SCALE, ptr::null_mut(), 0, ptr::null_mut(), &mut scale_attr);
                    let mut concise: SqlLen = 0;
                    let _ = SQLColAttributeW(stmt, i, SQL_DESC_CONCISE_TYPE, ptr::null_mut(), 0, ptr::null_mut(), &mut concise);
                }

                let nullable = match nullable_raw {
                    SQL_NULLABLE => Some(true),
                    SQL_NO_NULLS => Some(false),
                    _ => None,
                };
                let raw_size = if col_size > i32::MAX as usize {
                    Some(i32::MAX)
                } else {
                    Some(col_size as i32)
                };
                let prec = if prec_attr > 0 {
                    prec_attr.min(i32::MAX as isize) as i32
                } else {
                    col_size.min(i32::MAX as usize) as i32
                };
                let scale = if scale_attr > 0 {
                    scale_attr.min(i32::MAX as isize) as i32
                } else {
                    dec_digits as i32
                };

                let spec = DbColumnSpec::from_metadata(
                    &type_name,
                    raw_size,
                    prec,
                    scale,
                    nullable,
                    &self.provider,
                );
                specs.push(spec);
            }
            Ok((names, specs))
        }

        fn fetch_cell(stmt: SqlHandle, col_num: SqlUSmallInt) -> Result<String, DbError> {
            let mut chunk = [0u16; 2048];
            let mut wide_acc: Vec<u16> = Vec::new();
            loop {
                let mut ind: SqlLen = 0;
                let rc = unsafe {
                    SQLGetData(
                        stmt,
                        col_num,
                        SQL_C_WCHAR,
                        chunk.as_mut_ptr() as *mut c_void,
                        (chunk.len() * 2) as SqlLen,
                        &mut ind,
                    )
                };
                if rc == SQL_NO_DATA {
                    break;
                }
                if !is_ok(rc) {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt));
                }
                if ind == SQL_NULL_DATA {
                    return Ok(String::new());
                }
                let more = append_utf16_chunk(&mut wide_acc, &chunk, ind, rc);
                if rc == SQL_SUCCESS || !more {
                    break;
                }
            }
            let mut out = String::from_utf16_lossy(&wide_acc);
            if out.contains('\0') {
                out = out.replace('\0', "");
            }
            Ok(out)
        }
    }

    fn sql_type_fallback(code: SqlSmallInt) -> &'static str {
        match code {
            1 => "CHAR",
            2 => "NUMERIC",
            3 => "DECIMAL",
            4 => "INTEGER",
            5 => "SMALLINT",
            -5 => "BIGINT",
            -7 => "BIT",
            -8 => "NCHAR",
            -9 => "NVARCHAR",
            -10 => "NVARCHAR",
            12 => "VARCHAR",
            -1 => "TEXT",
            91 => "DATE",
            93 => "TIMESTAMP",
            _ => "UNKNOWN",
        }
    }

    struct FlatBoundParams {
        wide_buf: Vec<u16>,
        ranges: Vec<(usize, usize, bool)>,
        inds: Vec<SqlLen>,
    }

    impl FlatBoundParams {
        fn new() -> Self {
            Self {
                wide_buf: Vec::new(),
                ranges: Vec::new(),
                inds: Vec::new(),
            }
        }

        /// Pack all parameters into contiguous reusable buffers and bind them to `stmt`.
        /// Buffers stay fixed in memory until `SQLExecute` returns.
        fn bind(
            &mut self,
            stmt: SqlHandle,
            params: &[DbParam],
            is_sql_server: bool,
        ) -> Result<(), DbError> {
            self.wide_buf.clear();
            self.ranges.clear();
            self.inds.clear();
            self.ranges.reserve(params.len());
            self.inds.reserve(params.len());

            for p in params {
                match p {
                    DbParam::Null => {
                        let start = self.wide_buf.len();
                        self.wide_buf.push(0);
                        self.ranges.push((start, 1, true));
                        self.inds.push(SQL_NULL_DATA);
                    }
                    DbParam::Text(s) => {
                        let start = self.wide_buf.len();
                        self.wide_buf.extend(s.encode_utf16());
                        let char_units = self.wide_buf.len() - start;
                        self.wide_buf.push(0);
                        let len = char_units + 1;
                        self.ranges.push((start, len, false));
                        self.inds.push((char_units * 2) as SqlLen);
                    }
                }
            }

            let base_ptr = self.wide_buf.as_mut_ptr();
            let inds_ptr = self.inds.as_mut_ptr();
            for (i, &(start, len, is_null)) in self.ranges.iter().enumerate() {
                let char_len = if is_null { 0 } else { len.saturating_sub(1) };
                let (sql_ty, col_size) = if char_len > 4000 {
                    if is_sql_server {
                        // SQL Server ODBC binds NVARCHAR(MAX) via SQL_WVARCHAR + col_size 0
                        // (SQL_SS_LENGTH_UNLIMITED) instead of legacy SQL_WLONGVARCHAR (NTEXT).
                        (SQL_WVARCHAR, 0 as SqlULen)
                    } else {
                        (SQL_WLONGVARCHAR, char_len as SqlULen)
                    }
                } else {
                    (SQL_WVARCHAR, char_len.max(1) as SqlULen)
                };
                let buf_bytes = (len * 2) as SqlLen;
                let rc = unsafe {
                    SQLBindParameter(
                        stmt,
                        (i + 1) as SqlUSmallInt,
                        SQL_PARAM_INPUT,
                        SQL_C_WCHAR,
                        sql_ty,
                        col_size,
                        0,
                        base_ptr.add(start) as *mut c_void,
                        buf_bytes,
                        inds_ptr.add(i),
                    )
                };
                if !is_ok(rc) {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt));
                }
            }
            Ok(())
        }
    }

    impl DbConn for OdbcConnection {
        fn server_version(&self) -> String {
            let mut buf = [0u16; 128];
            let mut len: SqlSmallInt = 0;
            let rc = unsafe {
                SQLGetInfoW(
                    self.dbc,
                    SQL_DBMS_VER,
                    buf.as_mut_ptr() as *mut c_void,
                    (buf.len() * 2) as SqlSmallInt,
                    &mut len,
                )
            };
            if is_ok(rc) && len > 0 {
                let units = ((len as usize) / 2).min(buf.len());
                from_wide_nul(&buf[..units])
            } else {
                String::new()
            }
        }

        fn list_tables(&mut self, cancel: &CancelFlag) -> Result<Vec<[String; 3]>, DbError> {
            let stmt = self.alloc_stmt()?;
            let rc = unsafe {
                SQLTablesW(
                    stmt.0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                )
            };
            if !is_ok(rc) {
                return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
            }
            let mut out = Vec::new();
            loop {
                if cancel.is_canceled() {
                    return Err(DbError::simple("Operation cancelled."));
                }
                let frc = unsafe { SQLFetch(stmt.0) };
                if frc == SQL_NO_DATA {
                    break;
                }
                if !is_ok(frc) {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                }
                // ODBC SQLTables columns: 1=CATALOG, 2=SCHEMA, 3=TABLE_NAME, 4=TABLE_TYPE
                let schema = Self::fetch_cell(stmt.0, 2)?;
                let name = Self::fetch_cell(stmt.0, 3)?;
                let kind = Self::fetch_cell(stmt.0, 4)?;
                if !name.is_empty() {
                    out.push([
                        schema,
                        name,
                        if kind.is_empty() { "TABLE".into() } else { kind },
                    ]);
                }
            }
            Ok(out)
        }

        fn query(
            &mut self,
            sql: &str,
            params: &[DbParam],
            row_limit: usize,
            cancel: &CancelFlag,
        ) -> Result<DbQueryResult, DbError> {
            self.query_with_progress(sql, params, row_limit, cancel, &mut |_| {})
        }

        fn query_with_progress(
            &mut self,
            sql: &str,
            params: &[DbParam],
            row_limit: usize,
            cancel: &CancelFlag,
            on_rows: &mut dyn FnMut(usize),
        ) -> Result<DbQueryResult, DbError> {
            let stmt = self.alloc_stmt()?;
            let wide = to_wide(sql);
            let mut bound = FlatBoundParams::new();
            if params.is_empty() {
                let rc = unsafe { SQLExecDirectW(stmt.0, wide.as_ptr(), SQL_NTS as SqlInteger) };
                if !is_ok(rc) && rc != SQL_NO_DATA {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                }
            } else {
                let rc = unsafe { SQLPrepareW(stmt.0, wide.as_ptr(), SQL_NTS as SqlInteger) };
                if !is_ok(rc) {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                }
                bound.bind(stmt.0, params, self.provider == "SQL Server")?;
                let erc = unsafe { SQLExecute(stmt.0) };
                if !is_ok(erc) && erc != SQL_NO_DATA {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                }
            }

            let mut col_count: SqlSmallInt = 0;
            let rc = unsafe { SQLNumResultCols(stmt.0, &mut col_count) };
            if !is_ok(rc) {
                return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
            }
            let col_count = col_count.max(0) as usize;
            if col_count == 0 {
                return Ok(DbQueryResult {
                    columns: Vec::new(),
                    specs: Vec::new(),
                    rows: Vec::new(),
                });
            }
            let (columns, specs) = self.read_columns(stmt.0, col_count)?;
            let mut rows = Vec::new();
            let mut last_emit = std::time::Instant::now();
            while rows.len() < row_limit {
                if cancel.is_canceled() {
                    return Err(DbError::simple("Operation cancelled."));
                }
                let frc = unsafe { SQLFetch(stmt.0) };
                if frc == SQL_NO_DATA {
                    break;
                }
                if !is_ok(frc) {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                }
                let mut row = Vec::with_capacity(col_count);
                for c in 1..=(col_count as SqlUSmallInt) {
                    row.push(Self::fetch_cell(stmt.0, c)?);
                }
                rows.push(row);
                if (rows.len() & 31) == 0 && last_emit.elapsed() >= std::time::Duration::from_millis(40) {
                    on_rows(rows.len());
                    last_emit = std::time::Instant::now();
                }
            }
            on_rows(rows.len());
            Ok(DbQueryResult {
                columns,
                specs,
                rows,
            })
        }

        fn execute(&mut self, sql: &str, params: &[DbParam], _cancel: &CancelFlag) -> Result<usize, DbError> {
            let stmt = self.alloc_stmt()?;
            let wide = to_wide(sql);
            if params.is_empty() {
                let rc = unsafe { SQLExecDirectW(stmt.0, wide.as_ptr(), SQL_NTS as SqlInteger) };
                if !is_ok(rc) && rc != SQL_NO_DATA {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                }
            } else {
                let rc = unsafe { SQLPrepareW(stmt.0, wide.as_ptr(), SQL_NTS as SqlInteger) };
                if !is_ok(rc) {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                }
                let mut bound = FlatBoundParams::new();
                bound.bind(stmt.0, params, self.provider == "SQL Server")?;
                let erc = unsafe { SQLExecute(stmt.0) };
                if !is_ok(erc) && erc != SQL_NO_DATA {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                }
            }
            Ok(1)
        }

        fn execute_prepared_batches(
            &mut self,
            sql: &str,
            next_batch: &mut dyn FnMut(&mut Vec<DbParam>) -> Option<usize>,
            cancel: &CancelFlag,
            on_batch_done: &mut dyn FnMut(usize),
        ) -> Result<usize, DbError> {
            let stmt = self.alloc_stmt()?;
            let wide = to_wide(sql);
            let rc = unsafe { SQLPrepareW(stmt.0, wide.as_ptr(), SQL_NTS as SqlInteger) };
            if !is_ok(rc) {
                return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
            }
            let is_sql_server = self.provider == "SQL Server";
            let mut params = Vec::new();
            let mut bound = FlatBoundParams::new();
            let mut total = 0usize;
            let mut first = true;
            while let Some(rows_in_batch) = next_batch(&mut params) {
                if cancel.is_canceled() {
                    return Err(DbError::simple("Operation cancelled."));
                }
                if !first {
                    let frc = unsafe { SQLFreeStmt(stmt.0, SQL_RESET_PARAMS) };
                    if !is_ok(frc) {
                        return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                    }
                }
                first = false;
                if !params.is_empty() {
                    bound.bind(stmt.0, &params, is_sql_server)?;
                }
                let erc = unsafe { SQLExecute(stmt.0) };
                if !is_ok(erc) && erc != SQL_NO_DATA {
                    return Err(read_diag(SQL_HANDLE_STMT, stmt.0));
                }
                total += rows_in_batch;
                on_batch_done(total);
            }
            Ok(total)
        }

        fn begin_transaction(&mut self) -> Result<(), DbError> {
            let rc = unsafe {
                SQLSetConnectAttrW(
                    self.dbc,
                    SQL_ATTR_AUTOCOMMIT,
                    SQL_AUTOCOMMIT_OFF,
                    SQL_IS_UINTEGER,
                )
            };
            if !is_ok(rc) {
                return Err(read_diag(SQL_HANDLE_DBC, self.dbc));
            }
            Ok(())
        }

        fn commit(&mut self) -> Result<(), DbError> {
            let rc = unsafe { SQLEndTran(SQL_HANDLE_DBC, self.dbc, SQL_COMMIT) };
            let _ = unsafe {
                SQLSetConnectAttrW(
                    self.dbc,
                    SQL_ATTR_AUTOCOMMIT,
                    SQL_AUTOCOMMIT_ON,
                    SQL_IS_UINTEGER,
                )
            };
            if !is_ok(rc) {
                return Err(read_diag(SQL_HANDLE_DBC, self.dbc));
            }
            Ok(())
        }

        fn rollback(&mut self) {
            unsafe {
                let _ = SQLEndTran(SQL_HANDLE_DBC, self.dbc, SQL_ROLLBACK);
                let _ = SQLSetConnectAttrW(
                    self.dbc,
                    SQL_ATTR_AUTOCOMMIT,
                    SQL_AUTOCOMMIT_ON,
                    SQL_IS_UINTEGER,
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ffi::{c_void, CStr};
    use std::ptr;
    use std::sync::OnceLock;

    type SqlHandle = *mut c_void;
    type SqlReturn = i16;
    type SqlSmallInt = i16;
    type SqlUSmallInt = u16;
    type SqlInteger = i32;
    type SqlLen = isize;
    type SqlULen = usize;
    // unixODBC on Linux defines SQLWCHAR as unsigned short (2-byte UTF-16LE on x86_64/aarch64).
    type SqlWChar = u16;

    const SQL_NULL_HANDLE: SqlHandle = ptr::null_mut();
    const SQL_HANDLE_ENV: SqlSmallInt = 1;
    const SQL_HANDLE_DBC: SqlSmallInt = 2;
    const SQL_HANDLE_STMT: SqlSmallInt = 3;

    const SQL_NO_DATA: SqlReturn = 100;

    const SQL_ATTR_ODBC_VERSION: SqlInteger = 200;
    const SQL_OV_ODBC3: SqlHandle = 3usize as SqlHandle;
    const SQL_ATTR_LOGIN_TIMEOUT: SqlInteger = 103;
    const SQL_ATTR_AUTOCOMMIT: SqlInteger = 102;
    const SQL_AUTOCOMMIT_OFF: SqlHandle = 0usize as SqlHandle;
    const SQL_AUTOCOMMIT_ON: SqlHandle = 1usize as SqlHandle;
    const SQL_ATTR_QUERY_TIMEOUT: SqlInteger = 0;
    const SQL_IS_UINTEGER: SqlInteger = -5;

    const SQL_COMMIT: SqlSmallInt = 0;
    const SQL_ROLLBACK: SqlSmallInt = 1;
    const SQL_DRIVER_NOPROMPT: SqlUSmallInt = 0;
    const SQL_DBMS_VER: SqlUSmallInt = 18;

    const SQL_DESC_TYPE_NAME: SqlUSmallInt = 14;
    const SQL_DESC_CONCISE_TYPE: SqlUSmallInt = 2;
    const SQL_DESC_PRECISION: SqlUSmallInt = 1005;
    const SQL_DESC_SCALE: SqlUSmallInt = 1006;

    const SQL_NULLABLE: SqlSmallInt = 1;
    const SQL_NO_NULLS: SqlSmallInt = 0;

    const SQL_C_WCHAR: SqlSmallInt = -8;
    const SQL_WVARCHAR: SqlSmallInt = -9;
    const SQL_WLONGVARCHAR: SqlSmallInt = -10;
    const SQL_PARAM_INPUT: SqlSmallInt = 1;
    const SQL_NTS: SqlLen = -3;
    const SQL_RESET_PARAMS: SqlUSmallInt = 3;

    type FnAllocHandle =
        unsafe extern "C" fn(SqlSmallInt, SqlHandle, *mut SqlHandle) -> SqlReturn;
    type FnFreeHandle = unsafe extern "C" fn(SqlSmallInt, SqlHandle) -> SqlReturn;
    type FnSetEnvAttr =
        unsafe extern "C" fn(SqlHandle, SqlInteger, SqlHandle, SqlInteger) -> SqlReturn;
    type FnSetConnectAttrW =
        unsafe extern "C" fn(SqlHandle, SqlInteger, SqlHandle, SqlInteger) -> SqlReturn;
    type FnSetStmtAttrW =
        unsafe extern "C" fn(SqlHandle, SqlInteger, SqlHandle, SqlInteger) -> SqlReturn;
    type FnDriverConnectW = unsafe extern "C" fn(
        SqlHandle,
        SqlHandle,
        *const SqlWChar,
        SqlSmallInt,
        *mut SqlWChar,
        SqlSmallInt,
        *mut SqlSmallInt,
        SqlUSmallInt,
    ) -> SqlReturn;
    type FnDisconnect = unsafe extern "C" fn(SqlHandle) -> SqlReturn;
    type FnEndTran = unsafe extern "C" fn(SqlSmallInt, SqlHandle, SqlSmallInt) -> SqlReturn;
    type FnGetInfoW = unsafe extern "C" fn(
        SqlHandle,
        SqlUSmallInt,
        *mut c_void,
        SqlSmallInt,
        *mut SqlSmallInt,
    ) -> SqlReturn;
    type FnPrepareW =
        unsafe extern "C" fn(SqlHandle, *const SqlWChar, SqlInteger) -> SqlReturn;
    type FnExecDirectW =
        unsafe extern "C" fn(SqlHandle, *const SqlWChar, SqlInteger) -> SqlReturn;
    type FnExecute = unsafe extern "C" fn(SqlHandle) -> SqlReturn;
    type FnRowCount = unsafe extern "C" fn(SqlHandle, *mut SqlLen) -> SqlReturn;
    type FnFreeStmt = unsafe extern "C" fn(SqlHandle, SqlUSmallInt) -> SqlReturn;
    type FnBindParameter = unsafe extern "C" fn(
        SqlHandle,
        SqlUSmallInt,
        SqlSmallInt,
        SqlSmallInt,
        SqlSmallInt,
        SqlULen,
        SqlSmallInt,
        *mut c_void,
        SqlLen,
        *mut SqlLen,
    ) -> SqlReturn;
    type FnNumResultCols = unsafe extern "C" fn(SqlHandle, *mut SqlSmallInt) -> SqlReturn;
    type FnDescribeColW = unsafe extern "C" fn(
        SqlHandle,
        SqlUSmallInt,
        *mut SqlWChar,
        SqlSmallInt,
        *mut SqlSmallInt,
        *mut SqlSmallInt,
        *mut SqlULen,
        *mut SqlSmallInt,
        *mut SqlSmallInt,
    ) -> SqlReturn;
    type FnColAttributeW = unsafe extern "C" fn(
        SqlHandle,
        SqlUSmallInt,
        SqlUSmallInt,
        *mut c_void,
        SqlSmallInt,
        *mut SqlSmallInt,
        *mut SqlLen,
    ) -> SqlReturn;
    type FnFetch = unsafe extern "C" fn(SqlHandle) -> SqlReturn;
    type FnGetData = unsafe extern "C" fn(
        SqlHandle,
        SqlUSmallInt,
        SqlSmallInt,
        *mut c_void,
        SqlLen,
        *mut SqlLen,
    ) -> SqlReturn;
    type FnTablesW = unsafe extern "C" fn(
        SqlHandle,
        *const SqlWChar,
        SqlSmallInt,
        *const SqlWChar,
        SqlSmallInt,
        *const SqlWChar,
        SqlSmallInt,
        *const SqlWChar,
        SqlSmallInt,
    ) -> SqlReturn;
    type FnGetDiagRecW = unsafe extern "C" fn(
        SqlSmallInt,
        SqlHandle,
        SqlSmallInt,
        *mut SqlWChar,
        *mut SqlInteger,
        *mut SqlWChar,
        SqlSmallInt,
        *mut SqlSmallInt,
    ) -> SqlReturn;

    struct OdbcApi {
        sql_alloc_handle: FnAllocHandle,
        sql_free_handle: FnFreeHandle,
        sql_set_env_attr: FnSetEnvAttr,
        sql_set_connect_attr_w: FnSetConnectAttrW,
        sql_set_stmt_attr_w: FnSetStmtAttrW,
        sql_driver_connect_w: FnDriverConnectW,
        sql_disconnect: FnDisconnect,
        sql_end_tran: FnEndTran,
        sql_get_info_w: FnGetInfoW,
        sql_prepare_w: FnPrepareW,
        sql_exec_direct_w: FnExecDirectW,
        sql_execute: FnExecute,
        sql_row_count: FnRowCount,
        sql_free_stmt: FnFreeStmt,
        sql_bind_parameter: FnBindParameter,
        sql_num_result_cols: FnNumResultCols,
        sql_describe_col_w: FnDescribeColW,
        sql_col_attribute_w: FnColAttributeW,
        sql_fetch: FnFetch,
        sql_get_data: FnGetData,
        sql_tables_w: FnTablesW,
        sql_get_diag_rec_w: FnGetDiagRecW,
    }

    unsafe fn last_dlerror() -> String {
        let ptr = libc::dlerror();
        if ptr.is_null() {
            String::new()
        } else {
            let msg = CStr::from_ptr(ptr).to_string_lossy();
            if msg.is_empty() {
                String::new()
            } else {
                format!(" ({msg})")
            }
        }
    }

    unsafe fn load_sym<T>(handle: *mut c_void, name: &[u8]) -> Result<T, String> {
        // Clear any stale dlerror state before dlsym per POSIX specification.
        let _ = libc::dlerror();
        let ptr = libc::dlsym(handle, name.as_ptr() as *const libc::c_char);
        if ptr.is_null() {
            let sym = String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]);
            let detail = last_dlerror();
            return Err(format!(
                "unixODBC library libodbc.so.2 is missing required symbol '{sym}'. Install or upgrade unixODBC (libodbc2).{detail}"
            ));
        }
        Ok(std::mem::transmute_copy(&ptr))
    }

    fn load_api() -> Result<&'static OdbcApi, DbError> {
        static API: OnceLock<Result<OdbcApi, String>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let _ = libc::dlerror();
            // Intentionally keep the driver manager handle open for process lifetime so
            // loaded ODBC drivers can safely hold TLS/atexit state.
            let handle = libc::dlopen(
                b"libodbc.so.2\0".as_ptr() as *const libc::c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if handle.is_null() {
                let detail = last_dlerror();
                return Err(format!(
                    "unixODBC runtime library (libodbc.so.2) is not available. Install unixODBC (libodbc2) to enable database connections on Linux.{detail}"
                ));
            }
            Ok(OdbcApi {
                sql_alloc_handle: load_sym(handle, b"SQLAllocHandle\0")?,
                sql_free_handle: load_sym(handle, b"SQLFreeHandle\0")?,
                sql_set_env_attr: load_sym(handle, b"SQLSetEnvAttr\0")?,
                sql_set_connect_attr_w: load_sym(handle, b"SQLSetConnectAttrW\0")?,
                sql_set_stmt_attr_w: load_sym(handle, b"SQLSetStmtAttrW\0")?,
                sql_driver_connect_w: load_sym(handle, b"SQLDriverConnectW\0")?,
                sql_disconnect: load_sym(handle, b"SQLDisconnect\0")?,
                sql_end_tran: load_sym(handle, b"SQLEndTran\0")?,
                sql_get_info_w: load_sym(handle, b"SQLGetInfoW\0")?,
                sql_prepare_w: load_sym(handle, b"SQLPrepareW\0")?,
                sql_exec_direct_w: load_sym(handle, b"SQLExecDirectW\0")?,
                sql_execute: load_sym(handle, b"SQLExecute\0")?,
                sql_row_count: load_sym(handle, b"SQLRowCount\0")?,
                sql_free_stmt: load_sym(handle, b"SQLFreeStmt\0")?,
                sql_bind_parameter: load_sym(handle, b"SQLBindParameter\0")?,
                sql_num_result_cols: load_sym(handle, b"SQLNumResultCols\0")?,
                sql_describe_col_w: load_sym(handle, b"SQLDescribeColW\0")?,
                sql_col_attribute_w: load_sym(handle, b"SQLColAttributeW\0")?,
                sql_fetch: load_sym(handle, b"SQLFetch\0")?,
                sql_get_data: load_sym(handle, b"SQLGetData\0")?,
                sql_tables_w: load_sym(handle, b"SQLTablesW\0")?,
                sql_get_diag_rec_w: load_sym(handle, b"SQLGetDiagRecW\0")?,
            })
        })
        .as_ref()
        .map_err(|msg| DbError::simple(msg.clone()))
    }

    fn is_ok(rc: SqlReturn) -> bool {
        rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn from_wide_nul(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn read_diag(api: &OdbcApi, handle_type: SqlSmallInt, handle: SqlHandle) -> DbError {
        let mut states = Vec::new();
        let mut messages = Vec::new();
        let mut native_code: i32 = 0;
        let mut rec: SqlSmallInt = 1;
        loop {
            let mut state = [0u16; 6];
            let mut native: SqlInteger = 0;
            let mut msg = [0u16; 1024];
            let mut msg_len: SqlSmallInt = 0;
            let rc = unsafe {
                (api.sql_get_diag_rec_w)(
                    handle_type,
                    handle,
                    rec,
                    state.as_mut_ptr(),
                    &mut native,
                    msg.as_mut_ptr(),
                    msg.len() as SqlSmallInt,
                    &mut msg_len,
                )
            };
            if !is_ok(rc) {
                break;
            }
            if rec == 1 {
                native_code = native;
            }
            let st = from_wide_nul(&state);
            if !st.is_empty() {
                states.push(st);
            }
            let m = from_wide_nul(&msg[..(msg_len.max(0) as usize).min(msg.len())]);
            let cleaned = m.replace(['\r', '\n'], " ").trim().to_string();
            if !cleaned.is_empty() {
                messages.push(cleaned);
            }
            rec += 1;
            if rec > 8 {
                break;
            }
        }
        let message = if messages.is_empty() {
            "Database error.".to_string()
        } else {
            messages.join(" ")
        };
        DbError {
            message,
            sql_states: states,
            native_code,
        }
    }

    struct StmtGuard {
        api: &'static OdbcApi,
        stmt: SqlHandle,
    }

    impl Drop for StmtGuard {
        fn drop(&mut self) {
            if !self.stmt.is_null() {
                unsafe {
                    (self.api.sql_free_handle)(SQL_HANDLE_STMT, self.stmt);
                }
            }
        }
    }

    pub struct OdbcConnection {
        api: &'static OdbcApi,
        env: SqlHandle,
        dbc: SqlHandle,
        provider: String,
    }

    unsafe impl Send for OdbcConnection {}

    impl Drop for OdbcConnection {
        fn drop(&mut self) {
            unsafe {
                if !self.dbc.is_null() {
                    (self.api.sql_disconnect)(self.dbc);
                    (self.api.sql_free_handle)(SQL_HANDLE_DBC, self.dbc);
                }
                if !self.env.is_null() {
                    (self.api.sql_free_handle)(SQL_HANDLE_ENV, self.env);
                }
            }
        }
    }

    impl OdbcConnection {
        pub fn connect(conn_str: &str, provider: &str) -> Result<Self, DbError> {
            let api = load_api()?;
            let mut env: SqlHandle = SQL_NULL_HANDLE;
            let rc = unsafe { (api.sql_alloc_handle)(SQL_HANDLE_ENV, SQL_NULL_HANDLE, &mut env) };
            if !is_ok(rc) || env.is_null() {
                return Err(DbError::simple("Could not initialize ODBC environment."));
            }
            let rc = unsafe { (api.sql_set_env_attr)(env, SQL_ATTR_ODBC_VERSION, SQL_OV_ODBC3, 0) };
            if !is_ok(rc) {
                let err = read_diag(api, SQL_HANDLE_ENV, env);
                unsafe { (api.sql_free_handle)(SQL_HANDLE_ENV, env) };
                return Err(err);
            }
            let mut dbc: SqlHandle = SQL_NULL_HANDLE;
            let rc = unsafe { (api.sql_alloc_handle)(SQL_HANDLE_DBC, env, &mut dbc) };
            if !is_ok(rc) || dbc.is_null() {
                let err = read_diag(api, SQL_HANDLE_ENV, env);
                unsafe { (api.sql_free_handle)(SQL_HANDLE_ENV, env) };
                return Err(err);
            }
            unsafe {
                (api.sql_set_connect_attr_w)(
                    dbc,
                    SQL_ATTR_LOGIN_TIMEOUT,
                    15usize as SqlHandle,
                    SQL_IS_UINTEGER,
                );
            }
            let wide = to_wide(conn_str);
            let mut out_buf = [0u16; 1024];
            let mut out_len: SqlSmallInt = 0;
            let rc = unsafe {
                (api.sql_driver_connect_w)(
                    dbc,
                    SQL_NULL_HANDLE,
                    wide.as_ptr(),
                    SQL_NTS as SqlSmallInt,
                    out_buf.as_mut_ptr(),
                    out_buf.len() as SqlSmallInt,
                    &mut out_len,
                    SQL_DRIVER_NOPROMPT,
                )
            };
            if !is_ok(rc) {
                let err = read_diag(api, SQL_HANDLE_DBC, dbc);
                unsafe {
                    (api.sql_free_handle)(SQL_HANDLE_DBC, dbc);
                    (api.sql_free_handle)(SQL_HANDLE_ENV, env);
                }
                return Err(err);
            }
            Ok(Self {
                api,
                env,
                dbc,
                provider: provider.to_string(),
            })
        }

        fn alloc_stmt(&self) -> Result<StmtGuard, DbError> {
            let mut stmt: SqlHandle = SQL_NULL_HANDLE;
            let rc = unsafe { (self.api.sql_alloc_handle)(SQL_HANDLE_STMT, self.dbc, &mut stmt) };
            if !is_ok(rc) || stmt.is_null() {
                return Err(read_diag(self.api, SQL_HANDLE_DBC, self.dbc));
            }
            unsafe {
                (self.api.sql_set_stmt_attr_w)(
                    stmt,
                    SQL_ATTR_QUERY_TIMEOUT,
                    60usize as SqlHandle,
                    SQL_IS_UINTEGER,
                );
            }
            Ok(StmtGuard {
                api: self.api,
                stmt,
            })
        }

        fn read_columns(
            &self,
            stmt: SqlHandle,
            col_count: usize,
        ) -> Result<(Vec<String>, Vec<DbColumnSpec>), DbError> {
            let mut names = Vec::with_capacity(col_count);
            let mut specs = Vec::with_capacity(col_count);
            for i in 1..=(col_count as SqlUSmallInt) {
                let mut name_buf = [0u16; 256];
                let mut name_len: SqlSmallInt = 0;
                let mut data_type: SqlSmallInt = 0;
                let mut col_size: SqlULen = 0;
                let mut dec_digits: SqlSmallInt = 0;
                let mut nullable_raw: SqlSmallInt = 2;
                let rc = unsafe {
                    (self.api.sql_describe_col_w)(
                        stmt,
                        i,
                        name_buf.as_mut_ptr(),
                        name_buf.len() as SqlSmallInt,
                        &mut name_len,
                        &mut data_type,
                        &mut col_size,
                        &mut dec_digits,
                        &mut nullable_raw,
                    )
                };
                if !is_ok(rc) {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt));
                }
                let name = from_wide_nul(&name_buf[..(name_len.max(0) as usize).min(name_buf.len())]);
                names.push(name);

                let mut type_name_buf = [0u16; 256];
                let mut type_name_bytes: SqlSmallInt = 0;
                let mut num_dummy: SqlLen = 0;
                let trc = unsafe {
                    (self.api.sql_col_attribute_w)(
                        stmt,
                        i,
                        SQL_DESC_TYPE_NAME,
                        type_name_buf.as_mut_ptr() as *mut c_void,
                        (type_name_buf.len() * 2) as SqlSmallInt,
                        &mut type_name_bytes,
                        &mut num_dummy,
                    )
                };
                let type_name = if is_ok(trc) && type_name_bytes > 0 {
                    let units = ((type_name_bytes as usize) / 2).min(type_name_buf.len());
                    from_wide_nul(&type_name_buf[..units])
                } else {
                    sql_type_fallback(data_type).to_string()
                };

                let mut prec_attr: SqlLen = 0;
                let mut scale_attr: SqlLen = 0;
                unsafe {
                    let _ = (self.api.sql_col_attribute_w)(
                        stmt,
                        i,
                        SQL_DESC_PRECISION,
                        ptr::null_mut(),
                        0,
                        ptr::null_mut(),
                        &mut prec_attr,
                    );
                    let _ = (self.api.sql_col_attribute_w)(
                        stmt,
                        i,
                        SQL_DESC_SCALE,
                        ptr::null_mut(),
                        0,
                        ptr::null_mut(),
                        &mut scale_attr,
                    );
                    let mut concise: SqlLen = 0;
                    let _ = (self.api.sql_col_attribute_w)(
                        stmt,
                        i,
                        SQL_DESC_CONCISE_TYPE,
                        ptr::null_mut(),
                        0,
                        ptr::null_mut(),
                        &mut concise,
                    );
                }

                let nullable = match nullable_raw {
                    SQL_NULLABLE => Some(true),
                    SQL_NO_NULLS => Some(false),
                    _ => None,
                };
                let raw_size = if col_size > i32::MAX as usize {
                    Some(i32::MAX)
                } else {
                    Some(col_size as i32)
                };
                let prec = if prec_attr > 0 {
                    prec_attr.min(i32::MAX as isize) as i32
                } else {
                    col_size.min(i32::MAX as usize) as i32
                };
                let scale = if scale_attr > 0 {
                    scale_attr.min(i32::MAX as isize) as i32
                } else {
                    dec_digits as i32
                };

                let spec = DbColumnSpec::from_metadata(
                    &type_name,
                    raw_size,
                    prec,
                    scale,
                    nullable,
                    &self.provider,
                );
                specs.push(spec);
            }
            Ok((names, specs))
        }

        fn fetch_cell(
            api: &OdbcApi,
            stmt: SqlHandle,
            col_num: SqlUSmallInt,
        ) -> Result<String, DbError> {
            let mut chunk = [0u16; 2048];
            let mut wide_acc: Vec<u16> = Vec::new();
            loop {
                let mut ind: SqlLen = 0;
                let rc = unsafe {
                    (api.sql_get_data)(
                        stmt,
                        col_num,
                        SQL_C_WCHAR,
                        chunk.as_mut_ptr() as *mut c_void,
                        (chunk.len() * 2) as SqlLen,
                        &mut ind,
                    )
                };
                if rc == SQL_NO_DATA {
                    break;
                }
                if !is_ok(rc) {
                    return Err(read_diag(api, SQL_HANDLE_STMT, stmt));
                }
                if ind == SQL_NULL_DATA {
                    return Ok(String::new());
                }
                let more = append_utf16_chunk(&mut wide_acc, &chunk, ind, rc);
                if rc == SQL_SUCCESS || !more {
                    break;
                }
            }
            let mut out = String::from_utf16_lossy(&wide_acc);
            if out.contains('\0') {
                out = out.replace('\0', "");
            }
            Ok(out)
        }
    }

    fn sql_type_fallback(code: SqlSmallInt) -> &'static str {
        match code {
            1 => "CHAR",
            2 => "NUMERIC",
            3 => "DECIMAL",
            4 => "INTEGER",
            5 => "SMALLINT",
            -5 => "BIGINT",
            -7 => "BIT",
            -8 => "NCHAR",
            -9 => "NVARCHAR",
            -10 => "NVARCHAR",
            12 => "VARCHAR",
            -1 => "TEXT",
            91 => "DATE",
            93 => "TIMESTAMP",
            _ => "UNKNOWN",
        }
    }

    struct FlatBoundParams {
        wide_buf: Vec<u16>,
        ranges: Vec<(usize, usize, bool)>,
        inds: Vec<SqlLen>,
    }

    impl FlatBoundParams {
        fn new() -> Self {
            Self {
                wide_buf: Vec::new(),
                ranges: Vec::new(),
                inds: Vec::new(),
            }
        }

        fn bind(
            &mut self,
            api: &OdbcApi,
            stmt: SqlHandle,
            params: &[DbParam],
            is_sql_server: bool,
        ) -> Result<(), DbError> {
            self.wide_buf.clear();
            self.ranges.clear();
            self.inds.clear();
            self.ranges.reserve(params.len());
            self.inds.reserve(params.len());

            for p in params {
                match p {
                    DbParam::Null => {
                        let start = self.wide_buf.len();
                        self.wide_buf.push(0);
                        self.ranges.push((start, 1, true));
                        self.inds.push(SQL_NULL_DATA);
                    }
                    DbParam::Text(s) => {
                        let start = self.wide_buf.len();
                        self.wide_buf.extend(s.encode_utf16());
                        let char_units = self.wide_buf.len() - start;
                        self.wide_buf.push(0);
                        let len = char_units + 1;
                        self.ranges.push((start, len, false));
                        self.inds.push((char_units * 2) as SqlLen);
                    }
                }
            }

            let base_ptr = self.wide_buf.as_mut_ptr();
            let inds_ptr = self.inds.as_mut_ptr();
            for (i, &(start, len, is_null)) in self.ranges.iter().enumerate() {
                let char_len = if is_null { 0 } else { len.saturating_sub(1) };
                let (sql_ty, col_size) = if char_len > 4000 {
                    if is_sql_server {
                        (SQL_WVARCHAR, 0 as SqlULen)
                    } else {
                        (SQL_WLONGVARCHAR, char_len as SqlULen)
                    }
                } else {
                    (SQL_WVARCHAR, char_len.max(1) as SqlULen)
                };
                let buf_bytes = (len * 2) as SqlLen;
                let rc = unsafe {
                    (api.sql_bind_parameter)(
                        stmt,
                        (i + 1) as SqlUSmallInt,
                        SQL_PARAM_INPUT,
                        SQL_C_WCHAR,
                        sql_ty,
                        col_size,
                        0,
                        base_ptr.add(start) as *mut c_void,
                        buf_bytes,
                        inds_ptr.add(i),
                    )
                };
                if !is_ok(rc) {
                    return Err(read_diag(api, SQL_HANDLE_STMT, stmt));
                }
            }
            Ok(())
        }
    }

    impl DbConn for OdbcConnection {
        fn server_version(&self) -> String {
            let mut buf = [0u16; 128];
            let mut len: SqlSmallInt = 0;
            let rc = unsafe {
                (self.api.sql_get_info_w)(
                    self.dbc,
                    SQL_DBMS_VER,
                    buf.as_mut_ptr() as *mut c_void,
                    (buf.len() * 2) as SqlSmallInt,
                    &mut len,
                )
            };
            if is_ok(rc) && len > 0 {
                let units = ((len as usize) / 2).min(buf.len());
                from_wide_nul(&buf[..units])
            } else {
                String::new()
            }
        }

        fn list_tables(&mut self, cancel: &CancelFlag) -> Result<Vec<[String; 3]>, DbError> {
            let stmt = self.alloc_stmt()?;
            let rc = unsafe {
                (self.api.sql_tables_w)(
                    stmt.stmt,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                )
            };
            if !is_ok(rc) {
                return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
            }
            let mut out = Vec::new();
            loop {
                if cancel.is_canceled() {
                    return Err(DbError::simple("Operation cancelled."));
                }
                let frc = unsafe { (self.api.sql_fetch)(stmt.stmt) };
                if frc == SQL_NO_DATA {
                    break;
                }
                if !is_ok(frc) {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                }
                let schema = Self::fetch_cell(self.api, stmt.stmt, 2)?;
                let name = Self::fetch_cell(self.api, stmt.stmt, 3)?;
                let kind = Self::fetch_cell(self.api, stmt.stmt, 4)?;
                if !name.is_empty() {
                    out.push([
                        schema,
                        name,
                        if kind.is_empty() { "TABLE".into() } else { kind },
                    ]);
                }
            }
            Ok(out)
        }

        fn query(
            &mut self,
            sql: &str,
            params: &[DbParam],
            row_limit: usize,
            cancel: &CancelFlag,
        ) -> Result<DbQueryResult, DbError> {
            self.query_with_progress(sql, params, row_limit, cancel, &mut |_| {})
        }

        fn query_with_progress(
            &mut self,
            sql: &str,
            params: &[DbParam],
            row_limit: usize,
            cancel: &CancelFlag,
            on_rows: &mut dyn FnMut(usize),
        ) -> Result<DbQueryResult, DbError> {
            if cancel.is_canceled() {
                return Err(DbError::simple("Operation cancelled."));
            }
            let stmt = self.alloc_stmt()?;
            let wide = to_wide(sql);
            let mut bound = FlatBoundParams::new();
            if params.is_empty() {
                let rc = unsafe {
                    (self.api.sql_exec_direct_w)(stmt.stmt, wide.as_ptr(), SQL_NTS as SqlInteger)
                };
                if !is_ok(rc) && rc != SQL_NO_DATA {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                }
            } else {
                let rc = unsafe {
                    (self.api.sql_prepare_w)(stmt.stmt, wide.as_ptr(), SQL_NTS as SqlInteger)
                };
                if !is_ok(rc) {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                }
                bound.bind(self.api, stmt.stmt, params, self.provider == "SQL Server")?;
                let erc = unsafe { (self.api.sql_execute)(stmt.stmt) };
                if !is_ok(erc) && erc != SQL_NO_DATA {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                }
            }

            let mut col_count: SqlSmallInt = 0;
            let rc = unsafe { (self.api.sql_num_result_cols)(stmt.stmt, &mut col_count) };
            if !is_ok(rc) {
                return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
            }
            let col_count = col_count.max(0) as usize;
            if col_count == 0 {
                return Ok(DbQueryResult {
                    columns: Vec::new(),
                    specs: Vec::new(),
                    rows: Vec::new(),
                });
            }
            let (columns, specs) = self.read_columns(stmt.stmt, col_count)?;
            let mut rows = Vec::new();
            let mut last_emit = std::time::Instant::now();
            while rows.len() < row_limit {
                if cancel.is_canceled() {
                    return Err(DbError::simple("Operation cancelled."));
                }
                let frc = unsafe { (self.api.sql_fetch)(stmt.stmt) };
                if frc == SQL_NO_DATA {
                    break;
                }
                if !is_ok(frc) {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                }
                let mut row = Vec::with_capacity(col_count);
                for c in 1..=(col_count as SqlUSmallInt) {
                    row.push(Self::fetch_cell(self.api, stmt.stmt, c)?);
                }
                rows.push(row);
                if (rows.len() & 31) == 0
                    && last_emit.elapsed() >= std::time::Duration::from_millis(40)
                {
                    on_rows(rows.len());
                    last_emit = std::time::Instant::now();
                }
            }
            on_rows(rows.len());
            Ok(DbQueryResult {
                columns,
                specs,
                rows,
            })
        }

        fn execute(
            &mut self,
            sql: &str,
            params: &[DbParam],
            cancel: &CancelFlag,
        ) -> Result<usize, DbError> {
            if cancel.is_canceled() {
                return Err(DbError::simple("Operation cancelled."));
            }
            let stmt = self.alloc_stmt()?;
            let wide = to_wide(sql);
            let exec_rc = if params.is_empty() {
                let rc = unsafe {
                    (self.api.sql_exec_direct_w)(stmt.stmt, wide.as_ptr(), SQL_NTS as SqlInteger)
                };
                if !is_ok(rc) && rc != SQL_NO_DATA {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                }
                rc
            } else {
                let rc = unsafe {
                    (self.api.sql_prepare_w)(stmt.stmt, wide.as_ptr(), SQL_NTS as SqlInteger)
                };
                if !is_ok(rc) {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                }
                let mut bound = FlatBoundParams::new();
                bound.bind(self.api, stmt.stmt, params, self.provider == "SQL Server")?;
                let erc = unsafe { (self.api.sql_execute)(stmt.stmt) };
                if !is_ok(erc) && erc != SQL_NO_DATA {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                }
                erc
            };
            if exec_rc == SQL_NO_DATA {
                return Ok(0);
            }
            let mut row_count: SqlLen = -1;
            let rrc = unsafe { (self.api.sql_row_count)(stmt.stmt, &mut row_count) };
            if is_ok(rrc) && row_count >= 0 {
                Ok(row_count as usize)
            } else {
                Ok(1)
            }
        }

        fn execute_prepared_batches(
            &mut self,
            sql: &str,
            next_batch: &mut dyn FnMut(&mut Vec<DbParam>) -> Option<usize>,
            cancel: &CancelFlag,
            on_batch_done: &mut dyn FnMut(usize),
        ) -> Result<usize, DbError> {
            if cancel.is_canceled() {
                return Err(DbError::simple("Operation cancelled."));
            }
            let stmt = self.alloc_stmt()?;
            let wide = to_wide(sql);
            let rc = unsafe {
                (self.api.sql_prepare_w)(stmt.stmt, wide.as_ptr(), SQL_NTS as SqlInteger)
            };
            if !is_ok(rc) {
                return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
            }
            let is_sql_server = self.provider == "SQL Server";
            let mut params = Vec::new();
            let mut bound = FlatBoundParams::new();
            let mut total = 0usize;
            let mut first = true;
            while let Some(rows_in_batch) = next_batch(&mut params) {
                if cancel.is_canceled() {
                    return Err(DbError::simple("Operation cancelled."));
                }
                if !first {
                    let frc = unsafe { (self.api.sql_free_stmt)(stmt.stmt, SQL_RESET_PARAMS) };
                    if !is_ok(frc) {
                        return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                    }
                }
                first = false;
                if !params.is_empty() {
                    bound.bind(self.api, stmt.stmt, &params, is_sql_server)?;
                }
                let erc = unsafe { (self.api.sql_execute)(stmt.stmt) };
                if !is_ok(erc) && erc != SQL_NO_DATA {
                    return Err(read_diag(self.api, SQL_HANDLE_STMT, stmt.stmt));
                }
                total += rows_in_batch;
                on_batch_done(total);
            }
            Ok(total)
        }

        fn begin_transaction(&mut self) -> Result<(), DbError> {
            let rc = unsafe {
                (self.api.sql_set_connect_attr_w)(
                    self.dbc,
                    SQL_ATTR_AUTOCOMMIT,
                    SQL_AUTOCOMMIT_OFF,
                    SQL_IS_UINTEGER,
                )
            };
            if !is_ok(rc) {
                return Err(read_diag(self.api, SQL_HANDLE_DBC, self.dbc));
            }
            Ok(())
        }

        fn commit(&mut self) -> Result<(), DbError> {
            let rc = unsafe { (self.api.sql_end_tran)(SQL_HANDLE_DBC, self.dbc, SQL_COMMIT) };
            let _ = unsafe {
                (self.api.sql_set_connect_attr_w)(
                    self.dbc,
                    SQL_ATTR_AUTOCOMMIT,
                    SQL_AUTOCOMMIT_ON,
                    SQL_IS_UINTEGER,
                )
            };
            if !is_ok(rc) {
                return Err(read_diag(self.api, SQL_HANDLE_DBC, self.dbc));
            }
            Ok(())
        }

        fn rollback(&mut self) {
            unsafe {
                let _ = (self.api.sql_end_tran)(SQL_HANDLE_DBC, self.dbc, SQL_ROLLBACK);
                let _ = (self.api.sql_set_connect_attr_w)(
                    self.dbc,
                    SQL_ATTR_AUTOCOMMIT,
                    SQL_AUTOCOMMIT_ON,
                    SQL_IS_UINTEGER,
                );
            }
        }
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub fn open_odbc(conn_str: &str, provider: &str) -> Result<Box<dyn DbConn>, DbError> {
    let conn = imp::OdbcConnection::connect(conn_str, provider)?;
    Ok(Box::new(conn))
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn open_odbc(_conn_str: &str, _provider: &str) -> Result<Box<dyn DbConn>, DbError> {
    Err(DbError::simple(
        "Direct ODBC connections are only supported on 64-bit Windows and Linux (unixODBC).",
    ))
}

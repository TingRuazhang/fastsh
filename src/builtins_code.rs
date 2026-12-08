use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::Ordering;

use deno_task_shell::{ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter};
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use grep_matcher::Matcher;
use grep_regex::RegexMatcherBuilder;
use serde_json::{Map, Number, Value};

use crate::shell::{arg_strings, format_path_display, check_path_within_root_access, ExecCtx, PathAccess};
use crate::workspace_cache;

const MAX_JQ_DEPTH: usize = 128;
const MAX_OUTLINE_FILE_BYTES: u64 = 2 * 1024 * 1024;

// ============================================================================
// Built-in: `jq` (pure Rust on serde_json)
// ============================================================================

pub struct JqCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for JqCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_jq_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(crate) fn run_jq_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let mut raw_out = false;
    let mut compact = false;
    let mut slurp = false;
    let mut exit_status = false;
    let mut expr: Option<String> = None;
    let mut files = Vec::new();
    let mut after_dashdash = false;

    for a in args {
        if !after_dashdash && a == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && a.starts_with('-') && a.len() > 1 {
            match a.as_str() {
                "--raw-output" => raw_out = true,
                "--compact-output" => compact = true,
                "--slurp" => slurp = true,
                "--exit-status" => exit_status = true,
                "-M" | "--monochrome-output" | "-S" | "--sort-keys" => {}
                s if !s.starts_with("--") => {
                    for ch in s[1..].chars() {
                        match ch {
                            'r' => raw_out = true,
                            'c' => compact = true,
                            's' => slurp = true,
                            'e' => exit_status = true,
                            'M' | 'S' => {}
                            other => {
                                let _ = stderr.write_line(&format!("jq: unsupported flag '-{other}'"));
                                return 2;
                            }
                        }
                    }
                }
                _ => {
                    let _ = stderr.write_line(&format!("jq: unsupported flag '{a}'"));
                    return 2;
                }
            }
        } else if expr.is_none() {
            expr = Some(a.clone());
        } else {
            files.push(a.clone());
        }
    }

    let expr_str = expr.unwrap_or_else(|| ".".to_string());
    let ast = match parse_jq_expr(&expr_str) {
        Ok(a) => a,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 3;
        }
    };

    let targets = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files
    };

    let mut inputs: Vec<Value> = Vec::new();
    for t in targets {
        let raw_bytes = if t == "-" {
            let mut b = Vec::new();
            if let Err(e) = stdin.clone().pipe_to(&mut b) {
                let _ = stderr.write_line(&format!("jq: {e}"));
                return 2;
            }
            b
        } else {
            let full = match ctx.resolve_path(cwd, &t, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    return 1;
                }
            };
            match workspace_cache::global().read_file_verified(&full) {
                Ok(b) => (*b).clone(),
                Err(e) => {
                    let _ = stderr.write_line(&format!("jq: {t}: {e}"));
                    return 2;
                }
            }
        };
        let raw_text = String::from_utf8_lossy(&raw_bytes);
        let text = raw_text.strip_prefix('\u{feff}').unwrap_or(&raw_text);
        let de = serde_json::Deserializer::from_str(text).into_iter::<Value>();
        for item in de {
            match item {
                Ok(v) => inputs.push(v),
                Err(e) => {
                    let _ = stderr.write_line(&format!("jq: JSON parse error: {e}"));
                    return 4;
                }
            }
        }
    }

    let roots = if slurp { vec![Value::Array(inputs)] } else { inputs };
    let mut results = Vec::new();
    for root in roots {
        match eval_jq(&ast, &root) {
            Ok(mut vals) => results.append(&mut vals),
            Err(e) => {
                let _ = stderr.write_line(&e);
                return 5;
            }
        }
    }

    let mut out = String::new();
    let mut last_truthy = false;
    for v in &results {
        last_truthy = !matches!(v, Value::Null | Value::Bool(false));
        if raw_out {
            if let Value::String(s) = v {
                out.push_str(s);
                out.push('\n');
                continue;
            }
        }
        let s = if compact {
            serde_json::to_string(v).unwrap_or_default()
        } else {
            serde_json::to_string_pretty(v).unwrap_or_default()
        };
        out.push_str(&s);
        out.push('\n');
    }
    if !out.is_empty() {
        let _ = stdout.write_all(out.as_bytes());
    }
    if exit_status && (!last_truthy || results.is_empty()) {
        1
    } else {
        0
    }
}

#[derive(Clone, Debug)]
enum JqExpr {
    Identity,
    Empty,
    Literal(Value),
    Pipe(Box<JqExpr>, Box<JqExpr>),
    Comma(Box<JqExpr>, Box<JqExpr>),
    Field(String, bool),
    Index(isize, bool),
    Slice(Option<isize>, Option<isize>, bool),
    Iter(bool),
    Builtin(String, Option<Box<JqExpr>>),
    BinOp(String, Box<JqExpr>, Box<JqExpr>),
    ArrayCtor(Option<Box<JqExpr>>),
    ObjCtor(Vec<(JqKey, JqExpr)>),
}

#[derive(Clone, Debug)]
enum JqKey {
    Static(String),
    Dynamic(JqExpr),
}

fn split_top_level(s: &str, sep: char) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote = false;
    let mut esc = false;
    let mut paren = 0i32;
    let mut brack = 0i32;
    let mut brace = 0i32;
    for ch in s.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if quote {
            if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                quote = false;
            }
            cur.push(ch);
            continue;
        }
        match ch {
            '"' => quote = true,
            '(' => paren += 1,
            ')' => paren -= 1,
            '[' => brack += 1,
            ']' => brack -= 1,
            '{' => brace += 1,
            '}' => brace -= 1,
            c if c == sep && paren == 0 && brack == 0 && brace == 0 => {
                parts.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(ch);
    }
    if paren != 0 || brack != 0 || brace != 0 {
        return None;
    }
    if parts.is_empty() {
        None
    } else {
        parts.push(cur);
        Some(parts)
    }
}

fn find_top_any_op_rev<'a>(s: &'a str, ops: &[&'static str]) -> Option<(&'a str, &'a str, &'a str)> {
    let bytes = s.as_bytes();
    let mut quote = false;
    let mut esc = false;
    let mut paren = 0i32;
    let mut brack = 0i32;
    let mut brace = 0i32;
    let mut last_match: Option<(usize, &'static str)> = None;

    for (i, ch) in s.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if quote {
            if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                quote = false;
            }
            continue;
        }
        match ch {
            '"' => quote = true,
            '(' => paren += 1,
            ')' => paren -= 1,
            '[' => brack += 1,
            ']' => brack -= 1,
            '{' => brace += 1,
            '}' => brace -= 1,
            _ => {}
        }
        if paren != 0 || brack != 0 || brace != 0 {
            continue;
        }
        for &op in ops {
            let ob = op.as_bytes();
            if !bytes[i..].starts_with(ob) {
                continue;
            }
            if op == "-" || op == "+" {
                let before_trimmed = s[..i].trim_end();
                if before_trimmed.is_empty() {
                    continue;
                }
                let prev_byte = bytes.get(i.saturating_sub(1)).copied().unwrap_or(0);
                if (prev_byte == b'e' || prev_byte == b'E')
                    && i >= 2
                    && (bytes[i - 2].is_ascii_digit() || bytes[i - 2] == b'.')
                {
                    continue;
                }
                let Some(last_nonws) = before_trimmed.as_bytes().last().copied() else {
                    continue;
                };
                let is_operand_end = last_nonws.is_ascii_alphanumeric()
                    || matches!(last_nonws, b'_' | b')' | b']' | b'}' | b'"' | b'?' | b'.');
                if !is_operand_end {
                    continue;
                }
            }
            last_match = Some((i, op));
            break;
        }
    }
    last_match.map(|(i, op)| (&s[..i], op, &s[i + op.len()..]))
}

fn find_top_kw_or_op<'a>(s: &'a str, op: &str, right_to_left: bool) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let ob = op.as_bytes();
    let mut quote = false;
    let mut esc = false;
    let mut paren = 0i32;
    let mut brack = 0i32;
    let mut brace = 0i32;
    let is_word = ob[0].is_ascii_alphabetic();
    let mut last_match: Option<usize> = None;

    for (i, ch) in s.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if quote {
            if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                quote = false;
            }
            continue;
        }
        match ch {
            '"' => quote = true,
            '(' => paren += 1,
            ')' => paren -= 1,
            '[' => brack += 1,
            ']' => brack -= 1,
            '{' => brace += 1,
            '}' => brace -= 1,
            _ => {}
        }
        if paren == 0 && brack == 0 && brace == 0 && bytes[i..].starts_with(ob) {
            if is_word {
                let left_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                let right_ok = i + ob.len() >= bytes.len()
                    || !(bytes[i + ob.len()].is_ascii_alphanumeric() || bytes[i + ob.len()] == b'_');
                if !(left_ok && right_ok) {
                    continue;
                }
            }
            // Do not split scientific notation exponent (`1e-5`, `1E+3`) or unary `-`/`+`.
            if op == "-" || op == "+" {
                let before_trimmed = s[..i].trim_end();
                if before_trimmed.is_empty() {
                    continue;
                }
                let prev_byte = bytes.get(i.saturating_sub(1)).copied().unwrap_or(0);
                if (prev_byte == b'e' || prev_byte == b'E')
                    && i >= 2
                    && (bytes[i - 2].is_ascii_digit() || bytes[i - 2] == b'.')
                {
                    continue;
                }
                let Some(last_nonws) = before_trimmed.as_bytes().last().copied() else {
                    continue;
                };
                let is_operand_end = last_nonws.is_ascii_alphanumeric()
                    || matches!(last_nonws, b'_' | b')' | b']' | b'}' | b'"' | b'?' | b'.');
                if !is_operand_end {
                    continue;
                }
            }
            if right_to_left {
                last_match = Some(i);
            } else {
                return Some((&s[..i], &s[i + ob.len()..]));
            }
        }
    }
    last_match.map(|i| (&s[..i], &s[i + ob.len()..]))
}

fn parse_jq_expr(raw: &str) -> Result<JqExpr, String> {
    parse_jq_expr_depth(raw, 0)
}

fn parse_jq_expr_depth(raw: &str, depth: usize) -> Result<JqExpr, String> {
    if depth > MAX_JQ_DEPTH {
        return Err("jq: filter nesting exceeds maximum depth".into());
    }
    let s = raw.trim();
    if s.is_empty() {
        return Err("jq: empty filter".into());
    }
    if let Some(parts) = split_top_level(s, '|') {
        let mut iter = parts.into_iter();
        let mut expr = parse_jq_expr_depth(&iter.next().unwrap(), depth + 1)?;
        for p in iter {
            expr = JqExpr::Pipe(
                Box::new(expr),
                Box::new(parse_jq_expr_depth(&p, depth + 1)?),
            );
        }
        return Ok(expr);
    }
    if let Some(parts) = split_top_level(s, ',') {
        let mut iter = parts.into_iter();
        let mut expr = parse_jq_expr_depth(&iter.next().unwrap(), depth + 1)?;
        for p in iter {
            expr = JqExpr::Comma(
                Box::new(expr),
                Box::new(parse_jq_expr_depth(&p, depth + 1)?),
            );
        }
        return Ok(expr);
    }
    for kw in ["or", "and"] {
        if let Some((l, r)) = find_top_kw_or_op(s, kw, true) {
            return Ok(JqExpr::BinOp(
                kw.into(),
                Box::new(parse_jq_expr_depth(l, depth + 1)?),
                Box::new(parse_jq_expr_depth(r, depth + 1)?),
            ));
        }
    }
    for op in ["==", "!=", "<=", ">=", "<", ">"] {
        if let Some((l, r)) = find_top_kw_or_op(s, op, false) {
            if !l.trim().is_empty() && !r.trim().is_empty() {
                return Ok(JqExpr::BinOp(
                    op.into(),
                    Box::new(parse_jq_expr_depth(l, depth + 1)?),
                    Box::new(parse_jq_expr_depth(r, depth + 1)?),
                ));
            }
        }
    }
    if let Some((l, op, r)) = find_top_any_op_rev(s, &["+", "-"]) {
        if !l.trim().is_empty() && !r.trim().is_empty() {
            return Ok(JqExpr::BinOp(
                op.into(),
                Box::new(parse_jq_expr_depth(l, depth + 1)?),
                Box::new(parse_jq_expr_depth(r, depth + 1)?),
            ));
        }
    }
    if let Some((l, op, r)) = find_top_any_op_rev(s, &["*", "/", "%"]) {
        if !l.trim().is_empty() && !r.trim().is_empty() {
            return Ok(JqExpr::BinOp(
                op.into(),
                Box::new(parse_jq_expr_depth(l, depth + 1)?),
                Box::new(parse_jq_expr_depth(r, depth + 1)?),
            ));
        }
    }
    if let Some(rest) = s.strip_prefix('-') {
        let rest_t = rest.trim();
        if !rest_t.is_empty() && s.parse::<f64>().is_err() {
            return Ok(JqExpr::BinOp(
                "-".into(),
                Box::new(JqExpr::Literal(Value::Number(Number::from(0)))),
                Box::new(parse_jq_expr_depth(rest_t, depth + 1)?),
            ));
        }
    }

    if s.starts_with('(') && s.ends_with(')') && find_matching_delim(s, '(', ')') == Some(s.len() - 1) {
        return parse_jq_expr_depth(&s[1..s.len() - 1], depth + 1);
    }

    if s.starts_with('[') && s.ends_with(']') && find_matching_delim(s, '[', ']') == Some(s.len() - 1) {
        let inner = s[1..s.len() - 1].trim();
        if inner.is_empty() {
            return Ok(JqExpr::ArrayCtor(None));
        }
        return Ok(JqExpr::ArrayCtor(Some(Box::new(parse_jq_expr_depth(inner, depth + 1)?))));
    }

    if s.starts_with('{') && s.ends_with('}') && find_matching_delim(s, '{', '}') == Some(s.len() - 1) {
        let inner = s[1..s.len() - 1].trim();
        let mut entries = Vec::new();
        if !inner.is_empty() {
            let parts = split_top_level(inner, ',').unwrap_or_else(|| vec![inner.to_string()]);
            for part in parts {
                let p = part.trim();
                if let Some((k_raw, v_raw)) = find_top_kw_or_op(p, ":", false) {
                    let kt = k_raw.trim();
                    let key = if kt.starts_with('(') && kt.ends_with(')') {
                        JqKey::Dynamic(parse_jq_expr_depth(&kt[1..kt.len() - 1], depth + 1)?)
                    } else {
                        JqKey::Static(kt.trim_matches('"').to_string())
                    };
                    entries.push((key, parse_jq_expr_depth(v_raw, depth + 1)?));
                } else {
                    let name = p.trim_matches('"').to_string();
                    entries.push((JqKey::Static(name.clone()), JqExpr::Field(name, false)));
                }
            }
        }
        return Ok(JqExpr::ObjCtor(entries));
    }

    // Literals
    if s == "null" {
        return Ok(JqExpr::Literal(Value::Null));
    }
    if s == "true" {
        return Ok(JqExpr::Literal(Value::Bool(true)));
    }
    if s == "false" {
        return Ok(JqExpr::Literal(Value::Bool(false)));
    }
    if s.starts_with('"') && s.ends_with('"') {
        if let Ok(v) = serde_json::from_str::<Value>(s) {
            return Ok(JqExpr::Literal(v));
        }
    }
    if let Ok(n) = s.parse::<i64>() {
        return Ok(JqExpr::Literal(Value::Number(Number::from(n))));
    }
    if let Ok(f) = s.parse::<f64>() {
        if let Some(num) = Number::from_f64(f) {
            return Ok(JqExpr::Literal(Value::Number(num)));
        }
    }

    // Function calls with (...)
    if let Some(open) = s.find('(') {
        if s.ends_with(')') {
            let fname = s[..open].trim();
            if !fname.is_empty() && fname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let inner = &s[open + 1..s.len() - 1];
                return Ok(JqExpr::Builtin(
                    fname.to_string(),
                    Some(Box::new(parse_jq_expr_depth(inner, depth + 1)?)),
                ));
            }
        }
    }

    if s == "." {
        return Ok(JqExpr::Identity);
    }
    if s == "empty" {
        return Ok(JqExpr::Empty);
    }
    if matches!(
        s,
        "length"
            | "keys"
            | "keys_unsorted"
            | "values"
            | "type"
            | "reverse"
            | "unique"
            | "add"
            | "min"
            | "max"
            | "flatten"
            | "to_entries"
            | "from_entries"
            | "tonumber"
            | "tostring"
            | "not"
            | "sort"
    ) {
        return Ok(JqExpr::Builtin(s.to_string(), None));
    }

    // Path chain starting with '.' e.g. .foo.bar[0][]?.baz
    if s.starts_with('.') {
        return parse_jq_path_chain(s);
    }

    Err(format!("jq: unsupported filter '{s}'"))
}

fn find_matching_delim(s: &str, open: char, close: char) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote = false;
    let mut esc = false;
    for (idx, ch) in s.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if quote {
            if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                quote = false;
            }
            continue;
        }
        if ch == '"' {
            quote = true;
        } else if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn parse_jq_path_chain(s: &str) -> Result<JqExpr, String> {
    let bytes = s.as_bytes();
    let mut stages: Vec<JqExpr> = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'.' {
            i += 1;
            if i >= bytes.len() {
                if stages.is_empty() {
                    stages.push(JqExpr::Identity);
                }
                break;
            }
            if bytes[i] == b'[' {
                continue;
            }
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-') {
                i += 1;
            }
            let name = s[start..i].to_string();
            let opt = if i < bytes.len() && bytes[i] == b'?' {
                i += 1;
                true
            } else {
                false
            };
            if name.is_empty() {
                return Err(format!("jq: invalid path '{s}'"));
            }
            stages.push(JqExpr::Field(name, opt));
        } else if bytes[i] == b'[' {
            let rel_end = find_matching_delim(&s[i..], '[', ']').ok_or("jq: unmatched '['")?;
            let inner = s[i + 1..i + rel_end].trim();
            i = i + rel_end + 1;
            let opt = if i < bytes.len() && bytes[i] == b'?' {
                i += 1;
                true
            } else {
                false
            };
            if inner.is_empty() {
                stages.push(JqExpr::Iter(opt));
            } else if inner.starts_with('"') && inner.ends_with('"') {
                let name = serde_json::from_str::<String>(inner).map_err(|e| format!("jq: {e}"))?;
                stages.push(JqExpr::Field(name, opt));
            } else if let Some((a, b)) = inner.split_once(':') {
                let start = if a.trim().is_empty() { None } else { Some(a.trim().parse::<isize>().map_err(|_| "jq: bad slice")?) };
                let end = if b.trim().is_empty() { None } else { Some(b.trim().parse::<isize>().map_err(|_| "jq: bad slice")?) };
                stages.push(JqExpr::Slice(start, end, opt));
            } else if let Ok(idx) = inner.parse::<isize>() {
                stages.push(JqExpr::Index(idx, opt));
            } else {
                return Err(format!("jq: unsupported index '[{inner}]'"));
            }
        } else {
            return Err(format!("jq: unexpected char in path '{s}' at '{0}'", &s[i..]));
        }
    }

    let mut iter = stages.into_iter();
    let mut cur = iter.next().unwrap_or(JqExpr::Identity);
    for next in iter {
        cur = JqExpr::Pipe(Box::new(cur), Box::new(next));
    }
    Ok(cur)
}

fn jq_truthy(v: &Value) -> bool {
    !matches!(v, Value::Null | Value::Bool(false))
}

fn jq_val_cmp(a: &Value, b: &Value) -> std::cmp::Ordering {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            x.as_f64().unwrap_or(0.0).total_cmp(&y.as_f64().unwrap_or(0.0))
        }
        (Value::String(x), Value::String(y)) => x.cmp(y),
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Null, Value::Null) => std::cmp::Ordering::Equal,
        _ => serde_json::to_string(a).unwrap_or_default().cmp(&serde_json::to_string(b).unwrap_or_default()),
    }
}

fn jq_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => {
            x.as_f64().unwrap_or(f64::NAN) == y.as_f64().unwrap_or(f64::NAN)
        }
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(ax), Value::Array(ay)) => {
            ax.len() == ay.len() && ax.iter().zip(ay.iter()).all(|(x, y)| jq_eq(x, y))
        }
        (Value::Object(ox), Value::Object(oy)) => {
            ox.len() == oy.len()
                && ox
                    .iter()
                    .all(|(k, vx)| oy.get(k).is_some_and(|vy| jq_eq(vx, vy)))
        }
        _ => false,
    }
}

fn jq_contains(hay: &Value, needle: &Value) -> bool {
    match (hay, needle) {
        (Value::String(h), Value::String(n)) => h.contains(n.as_str()),
        (Value::Array(ha), Value::Array(na)) => na
            .iter()
            .all(|n_elem| ha.iter().any(|h_elem| jq_contains(h_elem, n_elem))),
        (Value::Object(ho), Value::Object(no)) => no
            .iter()
            .all(|(k, nv)| ho.get(k).is_some_and(|hv| jq_contains(hv, nv))),
        _ => jq_eq(hay, needle),
    }
}

fn eval_jq(expr: &JqExpr, input: &Value) -> Result<Vec<Value>, String> {
    eval_jq_depth(expr, input, 0)
}

fn eval_jq_depth(expr: &JqExpr, input: &Value, depth: usize) -> Result<Vec<Value>, String> {
    if depth > MAX_JQ_DEPTH {
        return Err("jq: evaluation exceeded maximum recursion depth".into());
    }
    match expr {
        JqExpr::Identity => Ok(vec![input.clone()]),
        JqExpr::Empty => Ok(Vec::new()),
        JqExpr::Literal(v) => Ok(vec![v.clone()]),
        JqExpr::Pipe(l, r) => {
            let mid = eval_jq_depth(l, input, depth + 1)?;
            let mut out = Vec::new();
            for m in mid {
                out.append(&mut eval_jq_depth(r, &m, depth + 1)?);
            }
            Ok(out)
        }
        JqExpr::Comma(l, r) => {
            let mut out = eval_jq_depth(l, input, depth + 1)?;
            out.append(&mut eval_jq_depth(r, input, depth + 1)?);
            Ok(out)
        }
        JqExpr::Field(name, opt) => match input {
            Value::Object(m) => Ok(vec![m.get(name).cloned().unwrap_or(Value::Null)]),
            Value::Null => Ok(vec![Value::Null]),
            _ if *opt => Ok(Vec::new()),
            _ => Err(format!("jq: cannot index {} with string \"{name}\"", jq_type_name(input))),
        },
        JqExpr::Index(idx, opt) => match input {
            Value::Array(arr) => {
                let len = arr.len() as isize;
                let norm = if *idx < 0 { len + *idx } else { *idx };
                if norm >= 0 && (norm as usize) < arr.len() {
                    Ok(vec![arr[norm as usize].clone()])
                } else {
                    Ok(vec![Value::Null])
                }
            }
            Value::Null => Ok(vec![Value::Null]),
            _ if *opt => Ok(Vec::new()),
            _ => Err(format!("jq: cannot index {} with number", jq_type_name(input))),
        },
        JqExpr::Slice(s, e, opt) => match input {
            Value::Array(arr) => {
                let len = arr.len() as isize;
                let a = s.map(|x| if x < 0 { (len + x).max(0) } else { x.min(len) }).unwrap_or(0) as usize;
                let b = e.map(|x| if x < 0 { (len + x).max(0) } else { x.min(len) }).unwrap_or(len) as usize;
                Ok(vec![Value::Array(if a < b { arr[a..b].to_vec() } else { Vec::new() })])
            }
            Value::String(st) => {
                let chars: Vec<char> = st.chars().collect();
                let len = chars.len() as isize;
                let a = s.map(|x| if x < 0 { (len + x).max(0) } else { x.min(len) }).unwrap_or(0) as usize;
                let b = e.map(|x| if x < 0 { (len + x).max(0) } else { x.min(len) }).unwrap_or(len) as usize;
                let sub: String = if a < b { chars[a..b].iter().collect() } else { String::new() };
                Ok(vec![Value::String(sub)])
            }
            Value::Null => Ok(vec![Value::Null]),
            _ if *opt => Ok(Vec::new()),
            _ => Err(format!("jq: cannot slice {}", jq_type_name(input))),
        },
        JqExpr::Iter(opt) => match input {
            Value::Array(arr) => Ok(arr.clone()),
            Value::Object(m) => Ok(m.values().cloned().collect()),
            _ if *opt => Ok(Vec::new()),
            _ => Err(format!("jq: cannot iterate over {}", jq_type_name(input))),
        },
        JqExpr::ArrayCtor(inner) => {
            let Some(sub) = inner else {
                return Ok(vec![Value::Array(Vec::new())]);
            };
            Ok(vec![Value::Array(eval_jq_depth(sub, input, depth + 1)?)])
        }
        JqExpr::ObjCtor(fields) => {
            let mut m = Map::new();
            for (k, v_expr) in fields {
                let k_str = match k {
                    JqKey::Static(s) => s.clone(),
                    JqKey::Dynamic(ke) => eval_jq_depth(ke, input, depth + 1)?
                        .into_iter()
                        .next()
                        .and_then(|v| v.as_str().map(|s| s.to_string()))
                        .unwrap_or_default(),
                };
                let val = eval_jq_depth(v_expr, input, depth + 1)?
                    .into_iter()
                    .next()
                    .unwrap_or(Value::Null);
                m.insert(k_str, val);
            }
            Ok(vec![Value::Object(m)])
        }
        JqExpr::BinOp(op, l, r) => {
            if op == "and" {
                let lv = eval_jq_depth(l, input, depth + 1)?
                    .into_iter()
                    .next()
                    .unwrap_or(Value::Null);
                if !jq_truthy(&lv) {
                    return Ok(vec![Value::Bool(false)]);
                }
                let rv = eval_jq_depth(r, input, depth + 1)?
                    .into_iter()
                    .next()
                    .unwrap_or(Value::Null);
                return Ok(vec![Value::Bool(jq_truthy(&rv))]);
            }
            if op == "or" {
                let lv = eval_jq_depth(l, input, depth + 1)?
                    .into_iter()
                    .next()
                    .unwrap_or(Value::Null);
                if jq_truthy(&lv) {
                    return Ok(vec![Value::Bool(true)]);
                }
                let rv = eval_jq_depth(r, input, depth + 1)?
                    .into_iter()
                    .next()
                    .unwrap_or(Value::Null);
                return Ok(vec![Value::Bool(jq_truthy(&rv))]);
            }
            let lv = eval_jq_depth(l, input, depth + 1)?
                .into_iter()
                .next()
                .unwrap_or(Value::Null);
            let rv = eval_jq_depth(r, input, depth + 1)?
                .into_iter()
                .next()
                .unwrap_or(Value::Null);
            let res = match op.as_str() {
                "==" => Value::Bool(jq_eq(&lv, &rv)),
                "!=" => Value::Bool(!jq_eq(&lv, &rv)),
                "<" => Value::Bool(jq_val_cmp(&lv, &rv) == std::cmp::Ordering::Less),
                "<=" => Value::Bool(jq_val_cmp(&lv, &rv) != std::cmp::Ordering::Greater),
                ">" => Value::Bool(jq_val_cmp(&lv, &rv) == std::cmp::Ordering::Greater),
                ">=" => Value::Bool(jq_val_cmp(&lv, &rv) != std::cmp::Ordering::Less),
                "+" => match (&lv, &rv) {
                    (Value::Number(a), Value::Number(b)) => {
                        if let (Some(ia), Some(ib)) = (a.as_i64(), b.as_i64()) {
                            if let Some(s) = ia.checked_add(ib) {
                                Value::Number(Number::from(s))
                            } else {
                                Number::from_f64(ia as f64 + ib as f64).map(Value::Number).unwrap_or(Value::Null)
                            }
                        } else {
                            Number::from_f64(a.as_f64().unwrap_or(0.0) + b.as_f64().unwrap_or(0.0))
                                .map(Value::Number)
                                .unwrap_or(Value::Null)
                        }
                    }
                    (Value::String(a), Value::String(b)) => Value::String(format!("{a}{b}")),
                    (Value::Array(a), Value::Array(b)) => {
                        let mut c = a.clone();
                        c.extend(b.clone());
                        Value::Array(c)
                    }
                    (Value::Object(a), Value::Object(b)) => {
                        let mut c = a.clone();
                        for (k, v) in b {
                            c.insert(k.clone(), v.clone());
                        }
                        Value::Object(c)
                    }
                    (Value::Null, x) | (x, Value::Null) => x.clone(),
                    _ => Value::Null,
                },
                "-" => match (&lv, &rv) {
                    (Value::Number(a), Value::Number(b)) => {
                        if let (Some(ia), Some(ib)) = (a.as_i64(), b.as_i64()) {
                            if let Some(s) = ia.checked_sub(ib) {
                                Value::Number(Number::from(s))
                            } else {
                                Number::from_f64(ia as f64 - ib as f64).map(Value::Number).unwrap_or(Value::Null)
                            }
                        } else {
                            Number::from_f64(a.as_f64().unwrap_or(0.0) - b.as_f64().unwrap_or(0.0))
                                .map(Value::Number)
                                .unwrap_or(Value::Null)
                        }
                    }
                    _ => Value::Null,
                },
                "*" => match (&lv, &rv) {
                    (Value::Number(a), Value::Number(b)) => {
                        if let (Some(ia), Some(ib)) = (a.as_i64(), b.as_i64()) {
                            if let Some(s) = ia.checked_mul(ib) {
                                Value::Number(Number::from(s))
                            } else {
                                Number::from_f64(ia as f64 * ib as f64).map(Value::Number).unwrap_or(Value::Null)
                            }
                        } else {
                            Number::from_f64(a.as_f64().unwrap_or(0.0) * b.as_f64().unwrap_or(0.0))
                                .map(Value::Number)
                                .unwrap_or(Value::Null)
                        }
                    }
                    _ => Value::Null,
                },
                "/" => match (&lv, &rv) {
                    (Value::Number(a), Value::Number(b)) => {
                        let d = b.as_f64().unwrap_or(0.0);
                        if d == 0.0 {
                            return Err("jq: division by zero".into());
                        }
                        Number::from_f64(a.as_f64().unwrap_or(0.0) / d)
                            .map(Value::Number)
                            .unwrap_or(Value::Null)
                    }
                    _ => Value::Null,
                },
                "%" => match (&lv, &rv) {
                    (Value::Number(a), Value::Number(b)) => {
                        let ia = a.as_i64().or_else(|| a.as_f64().map(|f| f as i64)).unwrap_or(0);
                        let ib = b.as_i64().or_else(|| b.as_f64().map(|f| f as i64)).unwrap_or(0);
                        if ib == 0 {
                            return Err("jq: modulo by zero".into());
                        }
                        Value::Number(Number::from(ia.wrapping_rem(ib)))
                    }
                    _ => Value::Null,
                },
                _ => Value::Null,
            };
            Ok(vec![res])
        }
        JqExpr::Builtin(name, arg) => match name.as_str() {
            "length" => {
                let n = match input {
                    Value::String(s) => s.chars().count(),
                    Value::Array(a) => a.len(),
                    Value::Object(m) => m.len(),
                    Value::Null => 0,
                    _ => 0,
                };
                Ok(vec![Value::Number(Number::from(n))])
            }
            "keys" => match input {
                Value::Object(m) => {
                    let mut ks: Vec<String> = m.keys().cloned().collect();
                    ks.sort();
                    Ok(vec![Value::Array(ks.into_iter().map(Value::String).collect())])
                }
                Value::Array(a) => Ok(vec![Value::Array((0..a.len()).map(|i| Value::Number(Number::from(i))).collect())]),
                _ => Err("jq: keys requires array or object".into()),
            },
            "keys_unsorted" => match input {
                Value::Object(m) => Ok(vec![Value::Array(m.keys().cloned().map(Value::String).collect())]),
                Value::Array(a) => Ok(vec![Value::Array((0..a.len()).map(|i| Value::Number(Number::from(i))).collect())]),
                _ => Err("jq: keys_unsorted requires array or object".into()),
            },
            "values" => Ok(if input.is_null() { Vec::new() } else { vec![input.clone()] }),
            "type" => Ok(vec![Value::String(jq_type_name(input).into())]),
            "not" => Ok(vec![Value::Bool(!jq_truthy(input))]),
            "tostring" => Ok(vec![Value::String(match input {
                Value::String(s) => s.clone(),
                _ => serde_json::to_string(input).unwrap_or_default(),
            })]),
            "tonumber" => match input {
                Value::Number(_) => Ok(vec![input.clone()]),
                Value::String(s) => s
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .and_then(Number::from_f64)
                    .map(|n| vec![Value::Number(n)])
                    .ok_or_else(|| format!("jq: cannot convert '{s}' to number")),
                _ => Err("jq: tonumber failed".into()),
            },
            "reverse" => match input {
                Value::Array(a) => {
                    let mut r = a.clone();
                    r.reverse();
                    Ok(vec![Value::Array(r)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "sort" => match input {
                Value::Array(a) => {
                    let mut r = a.clone();
                    r.sort_by(jq_val_cmp);
                    Ok(vec![Value::Array(r)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "unique" => match input {
                Value::Array(a) => {
                    let mut r = a.clone();
                    r.sort_by(jq_val_cmp);
                    r.dedup_by(|x, y| jq_eq(x, y));
                    Ok(vec![Value::Array(r)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "flatten" => match input {
                Value::Array(a) => {
                    let mut out = Vec::new();
                    for item in a {
                        if let Value::Array(sub) = item {
                            out.extend(sub.clone());
                        } else {
                            out.push(item.clone());
                        }
                    }
                    Ok(vec![Value::Array(out)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "add" => match input {
                Value::Array(a) => {
                    if a.is_empty() {
                        return Ok(vec![Value::Null]);
                    }
                    if a.iter().all(|v| v.is_number()) {
                        let sum: f64 = a.iter().filter_map(|v| v.as_f64()).sum();
                        Ok(vec![Number::from_f64(sum).map(Value::Number).unwrap_or(Value::Null)])
                    } else if a.iter().all(|v| v.is_string()) {
                        let s: String = a.iter().filter_map(|v| v.as_str()).collect();
                        Ok(vec![Value::String(s)])
                    } else {
                        Ok(vec![Value::Null])
                    }
                }
                _ => Ok(vec![Value::Null]),
            },
            "min" => match input {
                Value::Array(a) => Ok(vec![a.iter().min_by(|x, y| jq_val_cmp(x, y)).cloned().unwrap_or(Value::Null)]),
                _ => Ok(vec![Value::Null]),
            },
            "max" => match input {
                Value::Array(a) => Ok(vec![a.iter().max_by(|x, y| jq_val_cmp(x, y)).cloned().unwrap_or(Value::Null)]),
                _ => Ok(vec![Value::Null]),
            },
            "to_entries" => match input {
                Value::Object(m) => {
                    let items = m
                        .iter()
                        .map(|(k, v)| {
                            let mut obj = Map::new();
                            obj.insert("key".into(), Value::String(k.clone()));
                            obj.insert("value".into(), v.clone());
                            Value::Object(obj)
                        })
                        .collect();
                    Ok(vec![Value::Array(items)])
                }
                _ => Err("jq: to_entries requires object".into()),
            },
            "from_entries" => match input {
                Value::Array(a) => {
                    let mut m = Map::new();
                    for item in a {
                        if let Value::Object(obj) = item {
                            let k = obj.get("key").or_else(|| obj.get("name")).and_then(|v| v.as_str()).unwrap_or("");
                            let v = obj.get("value").cloned().unwrap_or(Value::Null);
                            m.insert(k.to_string(), v);
                        }
                    }
                    Ok(vec![Value::Object(m)])
                }
                _ => Err("jq: from_entries requires array".into()),
            },
            "select" => {
                let Some(cond) = arg else { return Ok(vec![input.clone()]); };
                let ok = eval_jq_depth(cond, input, depth + 1)?.into_iter().any(|v| jq_truthy(&v));
                Ok(if ok { vec![input.clone()] } else { Vec::new() })
            }
            "map" => {
                let Some(sub) = arg else { return Ok(vec![input.clone()]); };
                let Value::Array(arr) = input else { return Err("jq: map requires array".into()); };
                let mut out = Vec::new();
                for item in arr {
                    out.append(&mut eval_jq_depth(sub, item, depth + 1)?);
                }
                Ok(vec![Value::Array(out)])
            }
            "sort_by" => {
                let Some(sub) = arg else { return Ok(vec![input.clone()]); };
                let Value::Array(arr) = input else { return Err("jq: sort_by requires array".into()); };
                let mut keyed: Vec<(Value, Value)> = Vec::with_capacity(arr.len());
                for item in arr {
                    let k = eval_jq_depth(sub, item, depth + 1)?.into_iter().next().unwrap_or(Value::Null);
                    keyed.push((k, item.clone()));
                }
                keyed.sort_by(|a, b| jq_val_cmp(&a.0, &b.0));
                Ok(vec![Value::Array(keyed.into_iter().map(|p| p.1).collect())])
            }
            "group_by" => {
                let Some(sub) = arg else { return Ok(vec![input.clone()]); };
                let Value::Array(arr) = input else { return Err("jq: group_by requires array".into()); };
                let mut groups: BTreeMap<String, Vec<Value>> = BTreeMap::new();
                for item in arr {
                    let k = eval_jq_depth(sub, item, depth + 1)?.into_iter().next().unwrap_or(Value::Null);
                    let key_s = serde_json::to_string(&k).unwrap_or_default();
                    groups.entry(key_s).or_default().push(item.clone());
                }
                Ok(vec![Value::Array(groups.into_values().map(Value::Array).collect())])
            }
            "has" => {
                let Some(sub) = arg else { return Ok(vec![Value::Bool(false)]); };
                let k = eval_jq_depth(sub, input, depth + 1)?.into_iter().next().unwrap_or(Value::Null);
                let res = match (input, &k) {
                    (Value::Object(m), Value::String(s)) => m.contains_key(s),
                    (Value::Array(a), Value::Number(n)) => n.as_u64().map(|u| (u as usize) < a.len()).unwrap_or(false),
                    _ => false,
                };
                Ok(vec![Value::Bool(res)])
            }
            "contains" | "startswith" | "endswith" | "test" => {
                let Some(sub) = arg else { return Ok(vec![Value::Bool(false)]); };
                let needle = eval_jq_depth(sub, input, depth + 1)?.into_iter().next().unwrap_or(Value::Null);
                if name == "contains" {
                    return Ok(vec![Value::Bool(jq_contains(input, &needle))]);
                }
                let hay = input.as_str().unwrap_or("");
                let nd = needle.as_str().unwrap_or("");
                let ok = match name.as_str() {
                    "startswith" => hay.starts_with(nd),
                    "endswith" => hay.ends_with(nd),
                    "test" => RegexMatcherBuilder::new()
                        .build(nd)
                        .ok()
                        .and_then(|rm| rm.is_match(hay.as_bytes()).ok())
                        .unwrap_or(false),
                    _ => false,
                };
                Ok(vec![Value::Bool(ok)])
            }
            _ => Err(format!("jq: unsupported function '{name}'")),
        },
    }
}

fn jq_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

// ============================================================================
// Built-in: `outline` (multi-language structural code skeleton)
// ============================================================================

pub struct OutlineCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for OutlineCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                let (c, out, err) = run_outline_sync(&args, &cwd, &ctx);
                if !out.is_empty() {
                    let _ = stdout.write_all(out.as_bytes());
                }
                if !err.is_empty() {
                    let _ = stderr.write_all(err.as_bytes());
                }
                c
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn strip_rust_visibility(s: &str) -> &str {
    if let Some(after) = s.strip_prefix("pub(") {
        if let Some(close) = after.find(')') {
            return after[close + 1..].trim_start();
        }
    }
    if let Some(after) = s.strip_prefix("pub") {
        if after.starts_with(char::is_whitespace) {
            return after.trim_start();
        }
    }
    s
}

/// 判断扩展名是否属于 Markdown 文档类型。
fn is_markdown_ext(ext: &str) -> bool {
    matches!(ext, "md" | "mdx" | "markdown")
}

/// 判断单行是否为有效的 Markdown ATX 标题（1~6 个 `#` 后接空白且含非空标题文字）。
fn is_markdown_heading(line: &str) -> bool {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if indent > 3 {
        return false;
    }
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return false;
    }
    let rest = &trimmed[hashes..];
    // CommonMark 要求 `#` 后必须紧跟空白（避免把 `#tag` 或注释误判为标题）且标题内容非空
    matches!(rest.as_bytes().first(), Some(b' ' | b'\t')) && !rest.trim().trim_end_matches('#').trim().is_empty()
}

/// 解析 Markdown 围栏代码块的起止标记（反引号 ```` ``` ```` 或波浪线 `~~~`）。
///
/// 返回 `(围栏字符, 围栏长度, 信息串)`，用于跳过代码块内部的 `#` 注释行。
fn parse_markdown_fence(line: &str) -> Option<(u8, usize, &str)> {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if indent > 3 {
        return None;
    }
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed.bytes().take_while(|&b| b == first).count();
    if count < 3 {
        return None;
    }
    let info = trimmed[count..].trim();
    Some((first, count, info))
}

/// 判断单行是否为 TOML 表头或数组表头（如 `[package]`、`[[bin]]`）。
fn is_toml_section_line(trimmed: &str) -> bool {
    let no_comment = trimmed.split('#').next().unwrap_or("").trim();
    if no_comment.starts_with("[[") && no_comment.ends_with("]]") && no_comment.len() > 4 {
        return !no_comment[2..no_comment.len() - 2].trim().is_empty();
    }
    if no_comment.starts_with('[') && no_comment.ends_with(']') && no_comment.len() > 2 {
        let inner = no_comment[1..no_comment.len() - 1].trim();
        // 排除内联数组或键值对（表头不应包含 `=`）
        return !inner.is_empty() && !inner.contains('=') && !inner.starts_with('[');
    }
    false
}

/// 判断扩展名是否属于 C/C++ 源文件或头文件。
fn is_c_like_ext(ext: &str) -> bool {
    matches!(ext, "c" | "cpp" | "cc" | "cxx" | "h" | "hpp" | "hh")
}

/// 判断单行是否为值得提取的 C/C++ `#define` 常量或函数宏定义。
///
/// 跳过无展开体的头文件保护宏（例如 `#define MODBUS_H`），避免头文件大纲被护栏宏刷屏。
fn is_c_define_outline(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("#define") else {
        return false;
    };
    if !matches!(rest.as_bytes().first(), Some(b' ' | b'\t')) {
        return false;
    }
    let body = rest.trim_start();
    if body.is_empty() {
        return false;
    }
    // 函数式宏（如 `#define CLAMP(x, lo, hi) ...`）直接保留
    let name_end = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(body.len());
    if name_end == 0 {
        return false;
    }
    let after_name = &body[name_end..];
    if after_name.starts_with('(') {
        return true;
    }
    // 对象式宏必须带非空展开值（排除裸 `#define HEADER_GUARD_H`）
    let value = after_name.split("//").next().unwrap_or("").trim();
    !value.is_empty()
}

/// 判断 C/C++ 顶格行是否为类型、结构体、联合体、宏或函数声明/定义首行。
fn is_c_outline_line(indent: usize, trimmed: &str) -> bool {
    if indent != 0 {
        return false;
    }
    if trimmed.starts_with('#') {
        return is_c_define_outline(trimmed);
    }
    if trimmed.starts_with("class ")
        || trimmed.starts_with("struct ")
        || trimmed.starts_with("enum ")
        || trimmed.starts_with("union ")
        || trimmed.starts_with("namespace ")
        || trimmed.starts_with("typedef struct")
        || trimmed.starts_with("typedef enum")
        || trimmed.starts_with("typedef union")
    {
        return true;
    }
    // 排除控制流语句及赋值语句，保留单行/多行函数定义与头文件原型首行
    let code = trimmed.split("//").next().unwrap_or(trimmed).trim_end();
    if !code.contains('(') || code.contains('=') {
        return false;
    }
    let first_tok = code
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    if matches!(
        first_tok,
        "if" | "for" | "while" | "switch" | "return" | "sizeof" | "else" | "case"
    ) {
        return false;
    }
    code.ends_with('{') || code.ends_with(')') || code.ends_with(',') || code.ends_with('(') || code.ends_with(';')
}

/// 剥离 C# 声明行前导的访问修饰符与方法修饰符，便于统一识别类型与方法签名。
fn strip_csharp_modifiers(mut s: &str) -> (&str, bool) {
    let mut had_mod = false;
    loop {
        let mut matched = false;
        for kw in [
            "public ",
            "private ",
            "protected ",
            "internal ",
            "static ",
            "virtual ",
            "override ",
            "abstract ",
            "sealed ",
            "readonly ",
            "async ",
            "partial ",
            "extern ",
            "unsafe ",
            "new ",
        ] {
            if let Some(rest) = s.strip_prefix(kw) {
                s = rest.trim_start();
                had_mod = true;
                matched = true;
                break;
            }
        }
        if !matched {
            break;
        }
    }
    (s, had_mod)
}

/// 判断单行是否为 C# 命名空间、类型定义或成员方法签名。
fn is_csharp_outline_line(indent: usize, trimmed: &str) -> bool {
    if indent > 8 || trimmed.starts_with('[') {
        return false;
    }
    let (after_mod, had_mod) = strip_csharp_modifiers(trimmed);
    if after_mod.starts_with("namespace ")
        || after_mod.starts_with("class ")
        || after_mod.starts_with("struct ")
        || after_mod.starts_with("interface ")
        || after_mod.starts_with("enum ")
        || after_mod.starts_with("record ")
        || after_mod.starts_with("delegate ")
    {
        return true;
    }
    // 方法签名：需包含 `(`、排除赋值与控制流；以 `;` 结尾的原型需带修饰符或不含 `.` 调用链
    let code = after_mod.split("//").next().unwrap_or(after_mod).trim_end();
    if !code.contains('(') || code.contains('=') {
        return false;
    }
    let first_tok = code
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    if matches!(
        first_tok,
        "if" | "for" | "foreach" | "while" | "switch" | "catch" | "using" | "lock" | "return" | "new" | "throw" | "await"
    ) {
        return false;
    }
    if code.ends_with(';') {
        // 避免误把方法体内的 `Console.WriteLine("x");` 识别为方法声明
        let before_paren = code.split('(').next().unwrap_or("").trim();
        let has_ret_and_name = before_paren.split_whitespace().count() >= 2;
        return has_ret_and_name && !before_paren.contains('.') && (had_mod || indent <= 8);
    }
    had_mod && (code.ends_with('{') || code.ends_with(')') || code.ends_with(',') || code.ends_with('('))
}

/// 判断单行是否为 PowerShell 函数、过滤器、类或枚举定义（大小写不敏感）。
fn is_powershell_outline_line(indent: usize, trimmed: &str) -> bool {
    if indent > 4 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("function ")
        || lower.starts_with("filter ")
        || lower.starts_with("class ")
        || lower.starts_with("enum ")
        || lower.starts_with("workflow ")
}

/// 判断单行是否为 YAML 顶层映射键（`indent == 0` 且形如 `key:`）。
fn is_yaml_top_level_key(indent: usize, trimmed: &str) -> bool {
    if indent != 0
        || trimmed.starts_with('#')
        || trimmed.starts_with('-')
        || trimmed == "---"
        || trimmed == "..."
    {
        return false;
    }
    let Some(colon_idx) = trimmed.find(':') else {
        return false;
    };
    let key = trimmed[..colon_idx].trim();
    let after = &trimmed[colon_idx + 1..];
    !key.is_empty()
        && !key.contains('#')
        && !key.contains('{')
        && !key.contains('[')
        && (after.is_empty() || matches!(after.as_bytes().first(), Some(b' ' | b'\t')))
}

pub(crate) fn is_outline_line(ext: &str, line: &str) -> bool {
    if is_markdown_ext(ext) {
        return is_markdown_heading(line);
    }
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let indent = line.len() - trimmed.len();
    if is_c_like_ext(ext) {
        return is_c_outline_line(indent, trimmed);
    }
    if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("--") {
        return false;
    }
    match ext {
        "toml" => indent == 0 && is_toml_section_line(trimmed),
        "yaml" | "yml" => is_yaml_top_level_key(indent, trimmed),
        "cs" => is_csharp_outline_line(indent, trimmed),
        "ps1" | "psm1" | "psd1" => is_powershell_outline_line(indent, trimmed),
        "rs" => {
            if indent > 4 {
                return false;
            }
            let after_vis = strip_rust_visibility(trimmed);
            !after_vis.starts_with("use ")
                && (after_vis.starts_with("fn ")
                    || after_vis.starts_with("async fn ")
                    || after_vis.starts_with("unsafe fn ")
                    || after_vis.starts_with("const fn ")
                    || after_vis.starts_with("async unsafe fn ")
                    || after_vis.starts_with("const unsafe fn ")
                    || after_vis.starts_with("extern ")
                    || after_vis.starts_with("struct ")
                    || after_vis.starts_with("enum ")
                    || after_vis.starts_with("trait ")
                    || after_vis.starts_with("unsafe trait ")
                    || after_vis.starts_with("impl ")
                    || after_vis.starts_with("impl<")
                    || after_vis.starts_with("unsafe impl ")
                    || after_vis.starts_with("unsafe impl<")
                    || after_vis.starts_with("mod ")
                    || after_vis.starts_with("const ")
                    || after_vis.starts_with("static ")
                    || after_vis.starts_with("type ")
                    || after_vis.starts_with("macro_rules! "))
        }
        "py" | "pyi" => {
            indent <= 4
                && (trimmed.starts_with("def ")
                    || trimmed.starts_with("async def ")
                    || trimmed.starts_with("class "))
        }
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
            indent <= 4
                && (trimmed.starts_with("export ")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("async function ")
                    || trimmed.starts_with("class ")
                    || trimmed.starts_with("interface ")
                    || trimmed.starts_with("type ")
                    || trimmed.starts_with("enum ")
                    || trimmed.starts_with("const ") && trimmed.contains("=>"))
        }
        "luau" | "lua" => {
            indent <= 4
                && (trimmed.starts_with("local function ")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("export type ")
                    || trimmed.starts_with("type "))
        }
        "go" => {
            indent == 0 && (trimmed.starts_with("func ") || trimmed.starts_with("type "))
        }
        _ => {
            indent == 0
                && (trimmed.starts_with("fn ")
                    || trimmed.starts_with("def ")
                    || trimmed.starts_with("class ")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("struct "))
        }
    }
}

pub(crate) fn looks_like_code_symbol(line: &str) -> bool {
    is_outline_line("rs", line)
        || is_outline_line("py", line)
        || is_outline_line("ts", line)
        || is_outline_line("go", line)
        || is_outline_line("luau", line)
}

pub(crate) fn run_outline_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> (i32, String, String) {
    let mut max_lines: usize = 200;
    let mut targets = Vec::new();
    let mut after_dashdash = false;
    let mut i = 0;
    while i < args.len() {
        if !after_dashdash && args[i] == "--" {
            after_dashdash = true;
        } else if !after_dashdash && (args[i] == "--max-lines" || args[i] == "-n") {
            i += 1;
            if let Some(v) = args.get(i) {
                max_lines = v.parse().unwrap_or(200);
            }
        } else if !after_dashdash && args[i].starts_with("--max-lines=") {
            max_lines = args[i][12..].parse().unwrap_or(200);
        } else if after_dashdash || !args[i].starts_with('-') {
            targets.push(args[i].clone());
        } else {
            return (1, String::new(), format!("outline: unsupported flag '{}'\n", args[i]));
        }
        i += 1;
    }
    if targets.is_empty() {
        targets.push(".".to_string());
    }

    let mut files = Vec::new();
    for t in &targets {
        let full = match ctx.resolve_path(cwd, t, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => return (1, String::new(), format!("{msg}\n")),
        };
        if full.is_file() {
            files.push((full, false));
        } else if full.is_dir() {
            let cache = workspace_cache::global();
            if let Some(tree) = cache.get_tree(&full, false, false, None) {
                for e in tree.entries.iter().filter(|e| e.is_file && ctx.root.as_ref().is_none_or(|r| check_path_within_root_access(r, &e.abs_path, PathAccess::Read).is_ok())) {
                    files.push((e.abs_path.clone(), true));
                }
            } else {
                let ticket = if ctx.root.is_none() {
                    cache.begin_watched_walk(&full)
                } else {
                    None
                };
                let mut tree_entries = Vec::new();
                let mut walk_failed = false;
                let roots = [full.clone()];
                let apply_default_noise = !crate::shell::root_has_gitignore(&roots);
                for entry in crate::shell::build_walk(&roots, true, false, false, None, apply_default_noise, 4).build() {
                    let Ok(e) = entry else {
                        walk_failed = true;
                        continue;
                    };
                    let (ft, depth) = (e.file_type(), e.depth());
                    let (is_f, is_d, is_l) = (ft.is_some_and(|t| t.is_file()), ft.is_some_and(|t| t.is_dir()), ft.is_some_and(|t| t.is_symlink()));
                    let p = e.into_path();
                    if ctx.root.as_ref().is_none_or(|r| check_path_within_root_access(r, &p, PathAccess::Read).is_ok()) {
                        if is_f { files.push((p.clone(), ticket.is_some())); }
                        if ticket.is_some() && (is_f || (is_d && depth > 0)) {
                            tree_entries.push(workspace_cache::CachedFileEntry { abs_path: p.clone(), rel_path: format_path_display(&full, &p), file_name: p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string(),
                                ext_lower: if is_f { p.extension().and_then(|x| x.to_str()).map(|x| x.to_ascii_lowercase()).unwrap_or_default() } else { String::new() }, is_dir: is_d, is_file: is_f, is_symlink: is_l });
                        }
                    }
                }
                if !walk_failed && ticket.is_some() { cache.put_tree(&full, false, false, None, tree_entries, 0, ticket); }
            }
        } else {
            return (1, String::new(), format!("outline: {t}: not found\n"));
        }
    }
    files.sort();

    let mut out = String::new();
    let mut emitted = 0usize;
    let mut truncated = false;
    let cache = workspace_cache::global();
    'files: for (file, watched) in files {
        if max_lines > 0 && emitted >= max_lines {
            truncated = true;
            break;
        }
        let bytes = if let Some(b) = watched.then(|| cache.get_cached_bytes(&file)).flatten() {
            if b.len() as u64 > MAX_OUTLINE_FILE_BYTES {
                continue;
            }
            b
        } else {
            if std::fs::metadata(&file).is_ok_and(|m| m.len() > MAX_OUTLINE_FILE_BYTES) {
                continue;
            }
            let Ok(b) = (if watched {
                cache.read_file_for_watched_walk(&file)
            } else {
                cache.read_file_verified(&file)
            }) else {
                continue;
            };
            b
        };
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if memchr::memchr(0, &bytes[..bytes.len().min(8192)]).is_some() {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let disp = format_path_display(cwd, &file);
        let is_md = is_markdown_ext(&ext);
        // 处理 Markdown 时跟踪围栏代码块状态，防止代码块内的 `#` 注释被误提取为章节标题
        let mut active_fence: Option<(u8, usize)> = None;
        for (idx, line) in text.lines().enumerate() {
            if is_md {
                if let Some((ch, len, info)) = parse_markdown_fence(line) {
                    match active_fence {
                        None => {
                            // 反引号围栏的信息串中按 CommonMark 规范不能再含反引号
                            if ch == b'~' || !info.contains('`') {
                                active_fence = Some((ch, len));
                            }
                            continue;
                        }
                        Some((open_ch, open_len)) => {
                            if ch == open_ch && len >= open_len && info.is_empty() {
                                active_fence = None;
                            }
                            continue;
                        }
                    }
                }
                if active_fence.is_some() {
                    continue;
                }
            }
            if is_outline_line(&ext, line) {
                let sig = line.trim_end().trim_end_matches('{').trim_end();
                let _ = writeln!(out, "{disp}:{}: {sig}", idx + 1);
                emitted += 1;
                if max_lines > 0 && emitted >= max_lines {
                    truncated = true;
                    break 'files;
                }
            }
        }
    }
    if truncated {
        let _ = writeln!(out, "... [truncated at {max_lines} outline lines — pass --max-lines 0 for all]");
    }
    (0, out, String::new())
}

// ============================================================================
// Built-in: `slice` (multi-file ranged line viewer in 1 call)
// ============================================================================

pub struct SliceCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for SliceCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                let (c, out, err) = run_slice_sync(&args, &cwd, &ctx);
                if !out.is_empty() {
                    let _ = stdout.write_all(out.as_bytes());
                }
                if !err.is_empty() {
                    let _ = stderr.write_all(err.as_bytes());
                }
                c
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn parse_slice_spec(spec: &str, default_ctx: usize) -> Option<(&str, usize, usize)> {
    // Handles Windows paths like `C:/foo/bar.rs:10-20` by scanning from the right!
    let colon = spec.rfind(':')?;
    let path_part = &spec[..colon];
    let range_part = &spec[colon + 1..];
    if range_part.is_empty() || path_part.is_empty() {
        return None;
    }
    if let Some((a, b)) = range_part.split_once('-') {
        let s = a.trim().parse::<usize>().ok()?.max(1);
        let e = if b.trim().is_empty() {
            s.saturating_add(50)
        } else {
            b.trim().parse::<usize>().ok()?.max(s)
        };
        Some((path_part, s, e))
    } else {
        let center = range_part.trim().parse::<usize>().ok()?.max(1);
        Some((
            path_part,
            center.saturating_sub(default_ctx).max(1),
            center.saturating_add(default_ctx),
        ))
    }
}

pub(crate) fn run_slice_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> (i32, String, String) {
    let mut context = 10usize;
    let mut show_nums = true;
    let mut specs = Vec::new();
    let mut after_dashdash = false;
    let mut i = 0;

    while i < args.len() {
        if !after_dashdash && args[i] == "--" {
            after_dashdash = true;
        } else if !after_dashdash && (args[i] == "--context" || args[i] == "-C") {
            i += 1;
            if let Some(v) = args.get(i) {
                context = v.parse().unwrap_or(10);
            }
        } else if !after_dashdash && (args[i] == "-N" || args[i] == "--no-line-number") {
            show_nums = false;
        } else if !after_dashdash && args[i].starts_with('-') && args[i].len() > 1 {
            return (1, String::new(), format!("slice: unsupported flag '{}'\n", args[i]));
        } else {
            specs.push(args[i].clone());
        }
        i += 1;
    }

    if specs.is_empty() {
        return (
            1,
            String::new(),
            "slice: usage: slice <file:start-end | file:line> [...]\n".to_string(),
        );
    }

    let mut out = String::new();
    let mut err = String::new();
    let mut code = 0;
    for (idx, raw) in specs.iter().enumerate() {
        let Some((file_str, start_l, end_l)) = parse_slice_spec(raw, context) else {
            err.push_str(&format!(
                "slice: invalid spec '{raw}' (expected file:start-end or file:line)\n"
            ));
            code = 1;
            continue;
        };
        let full = match ctx.resolve_path(cwd, file_str, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        match workspace_cache::global().read_file_verified(&full) {
            Ok(bytes) => {
                if idx > 0 {
                    out.push('\n');
                }
                let text = String::from_utf8_lossy(&bytes);
                let lines: Vec<&str> = text.lines().collect();
                if lines.is_empty() || start_l > lines.len() {
                    out.push_str(&format!(
                        "==> {file_str}:{start_l}-{end_l} (of {}, past EOF) <==\n",
                        lines.len()
                    ));
                    continue;
                }
                let s = start_l;
                let e = end_l.min(lines.len());
                out.push_str(&format!("==> {file_str}:{s}-{e} (of {}) <==\n", lines.len()));
                for lnum in s..=e {
                    let line = lines[lnum - 1].trim_end_matches('\r');
                    if show_nums {
                        out.push_str(&format!("{lnum}: {line}\n"));
                    } else {
                        out.push_str(&format!("{line}\n"));
                    }
                }
            }
            Err(e) => {
                err.push_str(&format!("slice: {file_str}: {e}\n"));
                code = 1;
            }
        }
    }
    (code, out, err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn jq_precedence_unary_recursion_and_values() {
        let doc = serde_json::json!({"a": 5, "arr": [1, null, "x"]});

        let mul_mod = parse_jq_expr("10 * 2 % 6").unwrap();
        assert_eq!(eval_jq(&mul_mod, &doc).unwrap(), vec![serde_json::json!(2)]);

        let sub_add = parse_jq_expr("10 - 3 + 2").unwrap();
        assert_eq!(eval_jq(&sub_add, &doc).unwrap(), vec![serde_json::json!(9)]);

        let neg_field = parse_jq_expr("-.a").unwrap();
        assert_eq!(eval_jq(&neg_field, &doc).unwrap(), vec![serde_json::json!(-5)]);

        let sci = parse_jq_expr("1e-5").unwrap();
        let sci_res = eval_jq(&sci, &doc).unwrap();
        assert!((sci_res[0].as_f64().unwrap() - 1e-5).abs() < 1e-12);

        let vals = parse_jq_expr(".arr[] | values").unwrap();
        assert_eq!(
            eval_jq(&vals, &doc).unwrap(),
            vec![serde_json::json!(1), serde_json::json!("x")]
        );

        let deep = format!("{}.{}", "(".repeat(200), ")".repeat(200));
        assert!(parse_jq_expr(&deep).is_err());

        // UTF-8 BOM + jq filter
        let bom_raw = "\u{FEFF}{\"k\":\"ok\"}";
        let clean_raw = bom_raw.strip_prefix('\u{FEFF}').unwrap_or(bom_raw);
        let parsed_doc: Value = serde_json::from_str(clean_raw).unwrap();
        let k_expr = parse_jq_expr(".k").unwrap();
        assert_eq!(
            eval_jq(&k_expr, &parsed_doc).unwrap(),
            vec![serde_json::json!("ok")]
        );
    }

    #[test]
    fn outline_max_lines_zero_and_slice_past_eof() {
        let base = std::env::temp_dir().join(format!("fastsh_code_tests_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let rs = base.join("m.rs");
        fs::write(
            &rs,
            "pub fn f1() {}\npub fn f2() {}\npub fn f3() {}\npub fn f4() {}\n",
        )
        .unwrap();

        let ctx = ExecCtx {
            stats: Arc::new(crate::shell::ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let (c, out, err) = run_outline_sync(
            &["--max-lines".into(), "0".into(), "m.rs".into()],
            &base,
            &ctx,
        );
        assert_eq!(c, 0, "err: {err}");
        assert!(out.contains("f1"));
        assert!(out.contains("f4"));
        assert!(!out.contains("truncated at"));

        let (sc, sout, serr) = run_slice_sync(&["m.rs:10-20".into()], &base, &ctx);
        assert_eq!(sc, 0, "err: {serr}");
        assert!(sout.contains("past EOF"));

        // jq i64::MIN % -1 must not panic
        let mod_expr = parse_jq_expr("-9223372036854775808 % -1").unwrap();
        assert_eq!(eval_jq(&mod_expr, &serde_json::Value::Null).unwrap(), vec![serde_json::json!(0)]);

        // outline includes Rust pub(crate), pub(super), unsafe fn, const fn, but still excludes pub use
        assert!(is_outline_line("rs", "pub(crate) fn helper() {}"));
        assert!(is_outline_line("rs", "pub(super) struct Inner;"));
        assert!(is_outline_line("rs", "unsafe fn danger() {}"));
        assert!(is_outline_line("rs", "const fn cval() -> usize { 1 }"));
        assert!(!is_outline_line("rs", "pub(crate) use foo::bar;"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn outline_extracts_markdown_headings_skipping_fences_and_toml_sections() {
        let base = std::env::temp_dir().join(format!(
            "fastsh-outline-md-toml-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        fs::write(
            base.join("README.md"),
            "# 项目总览\n\n介绍文本。\n\n```python\n# 这条代码块注释不应作为标题\ndef foo(): pass\n```\n\n## 二、架构设计\n~~~bash\n## 波浪线代码块内的注释同样忽略\n~~~\n### 2.1 协议细节\n#tag_without_space\n",
        )
        .unwrap();
        fs::write(
            base.join("Cargo.toml"),
            "# 注释行\n[package]\nname = \"demo\"\n\n[workspace.dependencies]\nserde = \"1\"\n\n[[bin]]\nname = \"demo\"\n",
        )
        .unwrap();

        let ctx = ExecCtx {
            stats: Arc::new(crate::shell::ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };

        let (mc, mout, merr) = run_outline_sync(&["README.md".into()], &base, &ctx);
        assert_eq!(mc, 0, "err: {merr}");
        assert!(mout.contains("README.md:1: # 项目总览"), "mout: {mout}");
        assert!(mout.contains("README.md:10: ## 二、架构设计"), "mout: {mout}");
        assert!(mout.contains("README.md:14: ### 2.1 协议细节"), "mout: {mout}");
        assert!(!mout.contains("这条代码块注释不应作为标题"), "mout: {mout}");
        assert!(!mout.contains("波浪线代码块内的注释同样忽略"), "mout: {mout}");
        assert!(!mout.contains("#tag_without_space"), "mout: {mout}");

        let (tc, tout, terr) = run_outline_sync(&["Cargo.toml".into()], &base, &ctx);
        assert_eq!(tc, 0, "err: {terr}");
        assert!(tout.contains("Cargo.toml:2: [package]"), "tout: {tout}");
        assert!(tout.contains("Cargo.toml:5: [workspace.dependencies]"), "tout: {tout}");
        assert!(tout.contains("Cargo.toml:8: [[bin]]"), "tout: {tout}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn outline_supports_csharp_powershell_yaml_and_embedded_c() {
        // C#：命名空间、类、接口方法原型、带修饰符方法应命中，方法体内普通调用应排除
        assert!(is_outline_line("cs", "namespace Bwcm.Monitor"));
        assert!(is_outline_line("cs", "    public sealed class SensorClient : IDisposable"));
        assert!(is_outline_line("cs", "        public async Task<bool> ReadFrameAsync(CancellationToken ct)"));
        assert!(is_outline_line("cs", "        void Disconnect();"));
        assert!(!is_outline_line("cs", "        Console.WriteLine(\"hello\");"));
        assert!(!is_outline_line("cs", "        if (ready) {"));

        // PowerShell：大小写不敏感提取函数与类
        assert!(is_outline_line("ps1", "Function Start-BwcmServer {"));
        assert!(is_outline_line("psm1", "  class SensorFrame {"));
        assert!(!is_outline_line("ps1", "# function ignored_comment"));

        // YAML：仅提取顶层键，排除注释、列表项和缩进子键
        assert!(is_outline_line("yml", "services:"));
        assert!(is_outline_line("yaml", "version: '3.9'"));
        assert!(!is_outline_line("yml", "  nested_key: value"));
        assert!(!is_outline_line("yml", "- list_item: 1"));

        // 嵌入式 C/H：结构体 typedef、多行函数签名首行、带值/函数式 #define 命中，裸护栏宏忽略
        assert!(is_outline_line("h", "#define BWCM_FRAME_HEAD 0xAA55"));
        assert!(is_outline_line("h", "#define CLAMP(x, lo, hi) ((x) < (lo) ? (lo) : (x))"));
        assert!(!is_outline_line("h", "#define __MODBUS_H__"));
        assert!(!is_outline_line("h", "#include <stdint.h>"));
        assert!(is_outline_line("h", "typedef struct {"));
        assert!(is_outline_line("c", "static uint16_t bwcm_calc_crc16("));
        assert!(is_outline_line("c", "void TIM4_IRQHandler(void) {"));
        assert!(!is_outline_line("c", "if (crc == expected) {"));
    }
}

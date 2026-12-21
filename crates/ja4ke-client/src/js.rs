//! `run_js`: QuickJS for pages whose JavaScript only computes something (a
//! token, a signature, data in a script tag). The language only: no DOM, no
//! network, no timers. Pages that inspect the browser need `Session.browse`.

use std::time::{Duration, Instant};

use rquickjs::{CatchResultExt, Context, Runtime, Value};

/// Runs `script`, then `expression` if given, and returns the last value as
/// JSON (`None` for undefined). A returned promise is awaited.
pub fn run(
    script: &str,
    expression: Option<&str>,
    timeout: Duration,
    memory_limit: usize,
) -> Result<Option<String>, String> {
    let rt = Runtime::new().map_err(|e| e.to_string())?;
    rt.set_memory_limit(memory_limit);
    rt.set_max_stack_size(1 << 20);
    let deadline = Instant::now() + timeout;
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() > deadline)));
    let ctx = Context::full(&rt).map_err(|e| e.to_string())?;
    let result = ctx.with(|ctx| -> Result<Option<String>, String> {
        let fail = |e: rquickjs::CaughtError| e.to_string();
        let mut value: Value = ctx.eval(script).catch(&ctx).map_err(fail)?;
        if let Some(expr) = expression {
            value = ctx.eval(expr).catch(&ctx).map_err(fail)?;
        }
        if let Some(promise) = value.as_promise() {
            value = promise.finish::<Value>().catch(&ctx).map_err(fail)?;
        }
        if value.is_undefined() {
            return Ok(None);
        }
        let json = ctx.json_stringify(value).catch(&ctx).map_err(fail)?;
        match json {
            Some(s) => Ok(Some(s.to_string().map_err(|e| e.to_string())?)),
            None => Ok(None), // functions, symbols: no JSON form
        }
    });
    if Instant::now() > deadline {
        return Err(format!("JavaScript ran longer than {timeout:?}"));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Duration = Duration::from_secs(2);

    #[test]
    fn values_promises_errors_and_limits() {
        let run = |s, e| run(s, e, T, 32 << 20);
        assert_eq!(run("1 + 1", None).unwrap().as_deref(), Some("2"));
        assert_eq!(
            run("function token(s) { return s.split('').reverse().join('') + s.length }", Some("token('abc')"))
                .unwrap()
                .as_deref(),
            Some("\"cba3\"")
        );
        assert_eq!(run("({a: [1, 'x', null]})", None).unwrap().as_deref(), Some("{\"a\":[1,\"x\",null]}"));
        assert_eq!(run("Promise.resolve(41).then(x => x + 1)", None).unwrap().as_deref(), Some("42"));
        assert_eq!(run("undefined", None).unwrap(), None);
        assert!(run("throw new Error('boom')", None).unwrap_err().contains("boom"));
        assert!(run("document.cookie", None).unwrap_err().contains("document"));
        assert!(run("while (true) {}", None).unwrap_err().contains("longer than"));
        assert!(run("let a = []; while (true) a.push(new Array(1e6).fill(1))", None).is_err());
    }
}

//! Minimal `/bin/sh` stand-in (v0.12.0, PC-98 guest).
//!
//! YadoOS deliberately ships no shell, but Xvfb (the PC-98
//! DOSBox-X display server) compiles its keyboard map by
//! popen()-ing xkbcomp, and musl popen() execs `/bin/sh -c`.
//! Without /bin/sh the X server dies at startup
//! ("XKB: Failed to compile keymap" -> "Failed to activate
//! virtual core keyboard"), DOSBox-X then fails SDL init
//! ("x11 not available") and the PC-98 VM exits immediately.
//!
//! So /bin/sh is a symlink to the init binary, and when the
//! binary is invoked as `sh` it runs this module instead:
//! `sh -c '<one simple command>'` is tokenized (single/double
//! quotes and backslash escapes) and exec'd directly. There
//! are no shell features at all: no pipes, redirection,
//! substitution, globbing, or control flow -- a command line
//! containing shell metacharacters outside quotes is refused.
//! That is exactly enough for popen() callers like Xvfb and
//! keeps the no-shell posture (nothing interactive, nothing
//! scriptable beyond one exec of an already-installed binary).

/// Split a simple command line into argv. Returns None when
/// the line uses shell syntax we do not implement.
pub fn tokenize(cmd: &str) -> Option<Vec<String>> {
    let mut args: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_arg = false;
    let mut chars = cmd.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_arg {
                    args.push(std::mem::take(&mut cur));
                    in_arg = false;
                }
            }
            '\'' => {
                in_arg = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(ch) => cur.push(ch),
                        None => return None,
                    }
                }
            }
            '"' => {
                in_arg = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(ch @ ('"' | '\\' | '$' | '`')) => cur.push(ch),
                            Some(ch) => {
                                cur.push('\\');
                                cur.push(ch);
                            }
                            None => return None,
                        },
                        Some(ch) => cur.push(ch),
                        None => return None,
                    }
                }
            }
            '\\' => {
                in_arg = true;
                match chars.next() {
                    Some(ch) => cur.push(ch),
                    None => return None,
                }
            }
            // Shell metacharacters: not a simple command.
            ';' | '|' | '&' | '<' | '>' | '`' | '$' | '(' | ')' | '{' | '}' | '\n' | '*' | '?'
            | '~' | '#' => return None,
            _ => {
                in_arg = true;
                cur.push(c);
            }
        }
    }
    if in_arg {
        args.push(cur);
    }
    Some(args)
}

/// Entry point when invoked as `sh`. Only `sh -c <cmd>` is
/// supported; anything else exits 2. Never returns on success
/// (exec replaces the process).
pub fn run(args: &[String]) -> ! {
    if args.len() >= 2 && args[0] == "-c" {
        match tokenize(&args[1]) {
            Some(argv) if !argv.is_empty() => {
                use std::os::unix::process::CommandExt;
                let err = std::process::Command::new(&argv[0])
                    .args(&argv[1..])
                    .exec();
                eprintln!("sh: exec {}: {err}", argv[0]);
                std::process::exit(127);
            }
            Some(_) => std::process::exit(0),
            None => {
                eprintln!("sh: unsupported shell syntax (YadoOS has no shell)");
                std::process::exit(2);
            }
        }
    }
    eprintln!("sh: only -c is supported (YadoOS has no shell)");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::tokenize;

    #[test]
    fn xkbcomp_popen_line() {
        // The exact shape Xvfb popen()s for its keymap compile.
        let argv = tokenize(
            "\"/usr/bin/xkbcomp\" -w 1 \"-R/usr/share/X11/xkb\" -xkm \"-\" -em1 \"The XKEYBOARD keymap compiler (xkbcomp) reports:\" -emp \"> \" -eml \"Errors from xkbcomp are not fatal to the X server\" \"/var/lib/xkb/server-303.xkm\"",
        )
        .unwrap();
        assert_eq!(argv[0], "/usr/bin/xkbcomp");
        assert_eq!(argv[1], "-w");
        assert_eq!(argv[7], "The XKEYBOARD keymap compiler (xkbcomp) reports:");
        assert_eq!(argv.last().unwrap(), "/var/lib/xkb/server-303.xkm");
    }

    #[test]
    fn quotes_and_escapes() {
        assert_eq!(
            tokenize("echo 'a b' \"c d\" e\\ f").unwrap(),
            vec!["echo", "a b", "c d", "e f"]
        );
        assert_eq!(tokenize("").unwrap(), Vec::<String>::new());
        assert_eq!(tokenize("  true  ").unwrap(), vec!["true"]);
    }

    #[test]
    fn shell_syntax_refused() {
        for cmd in [
            "echo hi; rm x",
            "echo hi | cat",
            "echo $(id)",
            "echo hi > /tmp/x",
            "echo *",
            "echo 'unterminated",
        ] {
            assert!(tokenize(cmd).is_none(), "{cmd}");
        }
    }
}

use super::{Request, USAGE};
use factoryd::IdeEdit;

pub(super) fn parse(args: &[&str]) -> Result<Request, String> {
    // IDEA's Prompt macro and VS Code's promptString each supply one argument.
    // The action is fixed in the template. Never split a command line or run a shell.
    if let [action, "--fields", rest @ ..] = args {
        let [input] = rest else {
            return Err(USAGE.into());
        };
        let mut fields = vec![String::new()];
        let mut chars = input.chars();
        while let Some(ch) = chars.next() {
            let literal = match ch {
                '|' => {
                    fields.push(String::new());
                    continue;
                }
                '\\' => match chars.next() {
                    Some('n') => '\n',
                    Some('t') => '\t',
                    Some('r') => '\r',
                    Some('q') => '"',
                    Some(c @ ('|' | '\\')) => c,
                    _ => return Err(USAGE.into()),
                },
                c => c,
            };
            fields.last_mut().unwrap().push(literal);
        }
        let mut args = vec![*action];
        args.extend(fields.iter().map(String::as_str));
        return positional(&args);
    }
    positional(args)
}

fn positional(args: &[&str]) -> Result<Request, String> {
    Ok(match args {
        ["status", org, change, selection @ ..] if selection.len() <= 1 => Request::IdeStatus {
            diff_id: selection.first().map(|id| (*id).to_owned()),
            organization: (*org).into(),
            change_id: (*change).into(),
        },
        ["dispatch", org, context] => Request::BuildContextDispatch {
            organization: (*org).into(),
            context_id: (*context).into(),
            source: factory_core::build::ContextSource::Ide,
        },
        [operation @ ("revise" | "submit"), org, change, ctx, version, previous, rest @ ..] => {
            let edit = match (*operation, rest) {
                ("revise", [commit, digest, patch]) => IdeEdit::Revise {
                    proposed_commit: (*commit).into(),
                    commit_digest: (*digest).into(),
                    patch: (*patch).into(),
                },
                ("submit", [diff, summary, files @ ..]) if !files.is_empty() => {
                    let mut files: Vec<_> = files.iter().map(|f| (*f).to_owned()).collect();
                    files.sort();
                    files.dedup();
                    IdeEdit::Submit {
                        diff_id: (*diff).into(),
                        summary: (*summary).into(),
                        files,
                    }
                }
                _ => return Err(USAGE.into()),
            };
            Request::IdeWrite {
                organization: (*org).into(),
                change_id: (*change).into(),
                context_version: ctx.parse().map_err(|_| USAGE)?,
                change_version: version.parse().map_err(|_| USAGE)?,
                previous_diff: (*previous != "@").then(|| (*previous).into()),
                edit,
            }
        }
        [decision @ ("accept" | "reject"), org, change, ctx, diff, confirmation, reason] => {
            Request::BuildConfirmationSubmit {
                organization: (*org).into(),
                change_id: (*change).into(),
                context_version: ctx.parse().map_err(|_| USAGE)?,
                diff_id: (*diff).into(),
                confirmation_id: (*confirmation).into(),
                accept: *decision == "accept",
                reason: (*reason).into(),
            }
        }
        _ => return Err(USAGE.into()),
    })
}

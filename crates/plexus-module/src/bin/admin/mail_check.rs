use super::*;
use plexus_mail::google::check::Report;
use plexus_module::manifest::ADMIN_MAIL_CHECK_OP;

pub(super) fn run(flags: &Flags) -> Result<(), Failure> {
    let connection_file =
        resolve_connection_file(flags).map_err(|_| Failure::transport("temporary"))?;
    let module_id = flags.value("--module").unwrap_or(DEFAULT_MODULE_ID);
    let reply = call_management(&connection_file, module_id, ADMIN_MAIL_CHECK_OP, json!({}))
        .map_err(|_| Failure::transport("temporary"))?;
    for line in lines(reply)? {
        outln!("{line}");
    }
    Ok(())
}

fn lines(mut reply: Value) -> Result<Vec<String>, Failure> {
    if let Some(error) = reply.get("error") {
        // Never print the reply's prose, or even a code this operation doesn't
        // declare. A mismatched or older daemon can return a different shape.
        let code = error
            .get("code")
            .and_then(Value::as_str)
            .filter(|code| {
                matches!(
                    *code,
                    "invalid_arguments"
                        | "operator_authority_required"
                        | "route_not_bound"
                        | "operator_confirmation_declined"
                        | "operator_confirmation_unavailable"
                        | "no_bound_sign_in"
                        | "limit_reached"
                        | "permission_missing"
                        | "sign_in_needed"
                        | "account_mismatch"
                        | "not_found"
                        | "unreadable"
                )
            })
            .unwrap_or("temporary");
        return Err(Failure::refused(code));
    }
    let result = reply.get_mut("result").map(Value::take).unwrap_or_default();
    let unreadable = |_| Failure::transport("unreadable");
    let report: Report = serde_json::from_value(result).map_err(unreadable)?;
    let Value::Object(mut counts) = serde_json::to_value(report).map_err(unreadable)? else {
        return Err(Failure::transport("unreadable"));
    };
    let members = counts
        .remove("unclear_members")
        .and_then(|value| match value {
            Value::Object(members) => Some(members),
            _ => None,
        })
        .unwrap_or_default();
    Ok(counts
        .into_iter()
        .map(|(key, count)| format!("{key}: {count}"))
        .chain(
            members
                .into_iter()
                .map(|(member, count)| format!("unclear {member}: {count}")),
        )
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_check_prints_fixed_codes_or_numbered_members_only() {
        let error = lines(json!({"error":{"code":"account_mismatch","message":"private invoice"}}))
            .unwrap_err();
        assert_eq!(error.message, "account_mismatch");
        let error = lines(json!({"error":{"code":"private_invoice"}})).unwrap_err();
        assert_eq!(error.message, "temporary");
        let mut report = serde_json::to_value(Report::default()).unwrap();
        report["unclear_members"] = json!({"internalDate":1});
        let actual = lines(json!({"result":report})).unwrap();
        assert!(actual.contains(&"unclear internalDate: 1".to_string()));
        report["unclear_members"] = json!({"private invoice":1});
        assert_eq!(
            lines(json!({"result":report})).unwrap_err().message,
            "unreadable"
        );
    }
}

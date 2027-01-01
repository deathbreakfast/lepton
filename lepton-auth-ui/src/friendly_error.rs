//! Plain sentences for the errors Lepton's server functions return.
//!
//! Server functions answer with text such as
//! `error deserializing server function arguments: Invalid credentials` or
//! `error running server function: STEP_UP:step_up_invalid: …`. That text is for logs.
//! [`friendly_error()`] turns it into one sentence a person can act on, and every Lepton
//! dialog shows that sentence instead.
//!
//! ```rust
//! use lepton_auth_ui::friendly_error_text;
//!
//! assert_eq!(
//!     friendly_error_text("error deserializing server function arguments: Invalid credentials"),
//!     "That email and password don't match. Check them, or reset your password.",
//! );
//! ```

use leptos::prelude::ServerFnError;

const RUNNING_PREFIX: &str = "error running server function: ";
const ARGS_PREFIX: &str = "error deserializing server function arguments: ";
const REACH_PREFIX: &str = "error reaching server to call server function: ";
/// Every other prefix `ServerFnError` puts in front of its text.
const OTHER_PREFIXES: [&str; 6] = [
    "error while trying to register the server function: ",
    "error trying to build `HTTP` method request: ",
    "error running middleware: ",
    "error deserializing server function results: ",
    "error serializing server function arguments: ",
    "error generating HTTP response: ",
];

/// Shown for any error this module doesn't know.
pub const GENERIC_ERROR: &str = "Something went wrong on our side. Try again in a moment.";

/// A plain sentence for `err`, safe to show in a dialog.
///
/// Known Lepton errors (a wrong password, a wrong or used code, a lockout, a used reset link,
/// a refused step-up code) map to a fixed sentence. A plain validation message from the
/// server, such as "Passwords do not match", is shown without its prefix. Anything else
/// becomes [`GENERIC_ERROR`], so internal reason classes never reach the screen.
#[must_use]
pub fn friendly_error(err: &ServerFnError) -> String {
    friendly_error_text(&err.to_string())
}

/// [`friendly_error()`] for error text that is already a string.
///
/// Text with no server function prefix and no reason class is passed through unchanged, so a
/// host that already wrote its own sentence keeps it.
#[must_use]
pub fn friendly_error_text(raw: &str) -> String {
    let raw = raw.trim();
    if let Some(sentence) = known_sentence(raw) {
        return sentence;
    }
    if raw.starts_with(REACH_PREFIX) {
        return "We couldn't reach the server. Check your connection and try again.".into();
    }
    if let Some(inner) = raw.strip_prefix(ARGS_PREFIX) {
        let inner = inner.trim();
        if is_plain(inner) {
            return inner.to_string();
        }
        return GENERIC_ERROR.into();
    }
    if raw.starts_with(RUNNING_PREFIX)
        || OTHER_PREFIXES.iter().any(|p| raw.starts_with(p))
        || raw.starts_with("missing argument ")
        || !is_plain(raw)
    {
        return GENERIC_ERROR.into();
    }
    raw.to_string()
}

/// No reason class, step-up class or empty text.
fn is_plain(text: &str) -> bool {
    !text.is_empty() && !text.contains("reason_class=") && !text.contains("STEP_UP:")
}

fn known_sentence(raw: &str) -> Option<String> {
    let sentence = if let Some(class) = step_up_class(raw) {
        match class {
            "step_up_invalid" | "step_up_reused" => {
                "That code didn't work. Use the one your app shows now; each code works once."
            }
            "step_up_rate_limited" => "Too many wrong codes. Wait a few minutes, then try again.",
            "step_up_expired" | "step_up_required" => {
                "That check timed out. Enter a new code to continue."
            }
            "totp_enrollment_required" => {
                "Set up an authenticator app in Account settings first, then try again."
            }
            _ => return None,
        }
    } else if raw.contains("Too many attempts") {
        return Some(lockout_sentence(retry_after_secs(raw)));
    } else if raw.contains("Invalid credentials") {
        "That email and password don't match. Check them, or reset your password."
    } else if raw.contains("Invalid authentication code") {
        "That code didn't work. Codes change every 30 seconds, so use the one your app shows now, or a recovery code."
    } else if raw.contains("Invalid or expired reset token") {
        "This reset link has expired or was already used. Send yourself a new one."
    } else if raw.contains("Current password is incorrect") {
        "That isn't your current password. Check it and try again."
    } else if raw.contains("Invalid token")
        || raw.contains("Token has already been used")
        || raw.contains("Token has expired")
    {
        "That code didn't work or was already used. Check the latest email we sent you, or send a new code."
    } else {
        match reason_class(raw)? {
            "code_rejected" => {
                "That text message code didn't work. Check the latest text we sent you, or send a new code."
            }
            "feature" => {
                "This site can't send email yet. Skip this step for now, or ask the site's admin."
            }
            "unsupported" => {
                "This site can't send text messages yet. Skip this step for now, or ask the site's admin."
            }
            "invalid_phone" => "Enter a valid phone number, like (555) 123-4567.",
            "delivery" => "We couldn't send the code. Check the number or address, then try again.",
            "mismatch" => {
                "That code didn't work. Codes change every 30 seconds, so use the one your app shows now, or a recovery code."
            }
            "rate_limited" => return Some(lockout_sentence(retry_after_secs(raw))),
            "resend_throttled" => "We just sent you a code. Wait a minute before asking for another.",
            _ => return None,
        }
    };
    Some(sentence.to_string())
}

/// The class in `STEP_UP:<class>:`.
fn step_up_class(raw: &str) -> Option<&str> {
    raw.split("STEP_UP:")
        .nth(1)
        .and_then(|rest| rest.split([':', ' ']).next())
}

/// The class in `reason_class=<class>:`.
fn reason_class(raw: &str) -> Option<&str> {
    raw.split("reason_class=")
        .nth(1)
        .and_then(|rest| rest.split([':', ' ', ')']).next())
}

/// The number in `retry_after_secs=<n>`.
fn retry_after_secs(raw: &str) -> Option<i64> {
    let rest = raw.split("retry_after_secs=").nth(1)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn lockout_sentence(secs: Option<i64>) -> String {
    let wait = match secs {
        Some(secs) if secs > 0 => {
            let minutes = (secs + 59) / 60;
            if minutes == 1 {
                "1 minute".to_string()
            } else {
                format!("{minutes} minutes")
            }
        }
        _ => "a few minutes".to_string(),
    };
    format!("Too many wrong codes. Wait {wait}, then send yourself a new code.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(err: &ServerFnError) -> String {
        err.to_string()
    }

    fn args(msg: &str) -> String {
        text(&ServerFnError::Args(msg.into()))
    }

    fn running(msg: &str) -> String {
        ServerFnError::new(msg).to_string()
    }

    fn assert_plain(out: &str) {
        assert!(!out.contains("server function"), "prefix leaked: {out}");
        assert!(!out.contains("reason_class"), "reason class leaked: {out}");
        assert!(!out.contains("STEP_UP"), "step-up class leaked: {out}");
    }

    #[test]
    fn wrong_password_g1() {
        let out = friendly_error(&ServerFnError::Args("Invalid credentials".into()));
        assert_eq!(
            out,
            "That email and password don't match. Check them, or reset your password."
        );
    }

    #[test]
    fn wrong_authenticator_code_g3() {
        assert_eq!(
            friendly_error_text(&args("Invalid authentication code")),
            "That code didn't work. Codes change every 30 seconds, so use the one your app shows now, or a recovery code."
        );
    }

    #[test]
    fn rejected_sms_code_g4() {
        let out = friendly_error_text(&running(
            "reason_class=code_rejected: verification code was not accepted",
        ));
        assert_eq!(
            out,
            "That text message code didn't work. Check the latest text we sent you, or send a new code."
        );
    }

    #[test]
    fn wrong_or_used_email_code_g5() {
        let want = "That code didn't work or was already used. Check the latest email we sent you, or send a new code.";
        for msg in [
            "Invalid token",
            "Token has already been used",
            "Token has expired",
        ] {
            assert_eq!(friendly_error_text(&running(msg)), want, "{msg}");
        }
    }

    #[test]
    fn wrong_current_password_g6() {
        assert_eq!(
            friendly_error_text(&args("Current password is incorrect")),
            "That isn't your current password. Check it and try again."
        );
    }

    #[test]
    fn used_reset_link_g7() {
        assert_eq!(
            friendly_error_text(&args("Invalid or expired reset token")),
            "This reset link has expired or was already used. Send yourself a new one."
        );
    }

    #[test]
    fn wrong_step_up_code_g9() {
        let want = "That code didn't work. Use the one your app shows now; each code works once.";
        assert_eq!(
            friendly_error_text(&running(
                "STEP_UP:step_up_invalid: reason_class=step_up_invalid: invalid or reused totp code"
            )),
            want
        );
        assert_eq!(
            friendly_error_text(&running("STEP_UP:step_up_reused: code already used")),
            want
        );
    }

    #[test]
    fn other_step_up_classes() {
        assert_eq!(
            friendly_error_text(&running("STEP_UP:step_up_rate_limited: too many")),
            "Too many wrong codes. Wait a few minutes, then try again."
        );
        assert_eq!(
            friendly_error_text(&running("STEP_UP:step_up_expired: window closed")),
            "That check timed out. Enter a new code to continue."
        );
    }

    #[test]
    fn lockout_says_how_long_g43() {
        assert_eq!(
            friendly_error_text(&running(
                "Too many attempts; try again later (retry_after_secs=240)"
            )),
            "Too many wrong codes. Wait 4 minutes, then send yourself a new code."
        );
        assert_eq!(
            friendly_error_text(&running(
                "Too many attempts; try again later (retry_after_secs=59)"
            )),
            "Too many wrong codes. Wait 1 minute, then send yourself a new code."
        );
        assert_eq!(
            friendly_error_text(&running(
                "Too many attempts; try again later (retry_after_secs=61)"
            )),
            "Too many wrong codes. Wait 2 minutes, then send yourself a new code."
        );
        assert_eq!(
            friendly_error_text(&running("Too many attempts; try again later")),
            "Too many wrong codes. Wait a few minutes, then send yourself a new code."
        );
    }

    #[test]
    fn invalid_phone_and_factor_classes() {
        assert_eq!(
            friendly_error_text(&running(
                "reason_class=invalid_phone: enter a valid phone number"
            )),
            "Enter a valid phone number, like (555) 123-4567."
        );
        assert_eq!(
            friendly_error_text(&running(
                "reason_class=rate_limited: too many attempts; try again later"
            )),
            "Too many wrong codes. Wait a few minutes, then send yourself a new code."
        );
        assert_eq!(
            friendly_error_text(&running("reason_class=mismatch: invalid totp code")),
            "That code didn't work. Codes change every 30 seconds, so use the one your app shows now, or a recovery code."
        );
    }

    #[test]
    fn email_not_set_up() {
        assert_eq!(
            friendly_error_text(&running("reason_class=feature: email delivery not enabled")),
            "This site can't send email yet. Skip this step for now, or ask the site's admin."
        );
    }

    #[test]
    fn unknown_class_is_generic_without_prefix() {
        for raw in [
            running("reason_class=store: user load failed"),
            running("STEP_UP:something_new: detail"),
            running("Failed to load user: connection reset"),
            args("reason_class=mystery: nope"),
            "reason_class=mystery: no prefix at all".to_string(),
            text(&ServerFnError::Deserialization("bad json".into())),
        ] {
            let out = friendly_error_text(&raw);
            assert_eq!(out, GENERIC_ERROR, "{raw}");
            assert_plain(&out);
        }
    }

    #[test]
    fn plain_validation_message_drops_prefix() {
        assert_eq!(
            friendly_error_text(&args("Passwords do not match")),
            "Passwords do not match"
        );
    }

    #[test]
    fn host_sentence_passes_through() {
        assert_eq!(
            friendly_error_text("Authenticator code is incorrect"),
            "Authenticator code is incorrect"
        );
    }

    #[test]
    fn unreachable_server() {
        let out = friendly_error_text(&text(&ServerFnError::Request("timed out".into())));
        assert_eq!(
            out,
            "We couldn't reach the server. Check your connection and try again."
        );
    }
}

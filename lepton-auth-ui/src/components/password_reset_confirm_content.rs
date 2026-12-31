//! [`PasswordResetConfirmContent`] — the "set new password" form for a reset token.

use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use leptos_router::NavigateOptions;
use orbital_base_components::Handler;
use orbital_core_components::{
    Body1, Button, ButtonAppearance, ButtonType, Field, Flex, FlexGap, Input, InputAppearance,
    InputBind, InputEvents, InputType, Link, MessageBar, MessageBarIntent,
};

use lepton_auth::actions::password_reset::check_password_reset_token;

use super::password_requirements::PasswordRequirementList;

/// Form that takes a reset token and new password and submits
/// [`lepton_auth::actions::password_reset::ResetPassword`].
///
/// When the page opens with a token in the URL, it checks the token first
/// ([`check_password_reset_token`]). An expired or used link shows "This reset link has
/// expired or was already used" with a Send a new link button, and no password fields.
#[allow(clippy::too_many_lines)]
#[component]
pub fn PasswordResetConfirmContent(
    #[prop(into)] token_from_query: Signal<String>,
) -> impl IntoView {
    let action = ServerAction::<lepton_auth::actions::password_reset::ResetPassword>::new();
    let token_input = RwSignal::new(String::new());
    Effect::new(move |_| {
        let from_url = token_from_query.get();
        if !from_url.is_empty() {
            token_input.set(from_url);
        }
    });
    let password_preview = RwSignal::new(String::new());
    let password_blurred = RwSignal::new(false);
    // Keyed on the URL's token only, so typing in the form never refetches it.
    let link_check = Resource::new(
        move || token_from_query.get(),
        |token| async move {
            // A failed check falls through to the form; submitting still validates the token.
            check_password_reset_token(token).await.unwrap_or(true)
        },
    );

    let form = move || {
        view! {
            <Flex vertical=true gap=FlexGap::Medium>
                {move || match action.value().get() {
                    Some(Ok(())) => view! {
                        <MessageBar intent=MessageBarIntent::Success>
                            "Password reset complete. You can sign in now."
                        </MessageBar>
                    }.into_any(),
                    Some(Err(_)) => view! {
                        <div data-testid="password-reset-confirm-error">
                            <MessageBar intent=MessageBarIntent::Error>
                                {move || {
                                    action
                                        .value()
                                        .get()
                                        .and_then(Result::err)
                                        .map_or_else(String::new, |e| crate::friendly_error(&e))
                                }}
                            </MessageBar>
                        </div>
                    }.into_any(),
                    None => view! {
                        <span
                            data-testid="password-reset-confirm-idle"
                            style="display:none"
                            aria-hidden="true"
                        />
                    }.into_any(),
                }}
                <ActionForm action=action>
                    <Flex vertical=true gap=FlexGap::Medium>
                        <Field label="Reset token" required=true>
                            <Input
                                bind={
                                    let mut bind = InputBind::new(token_input);
                                    bind.name = "token".into();
                                    bind
                                }
                            />
                        </Field>
                        <Field label="New password" required=true>
                            <Input
                                bind={
                                    let mut bind = InputBind::new(password_preview);
                                    bind.name = "new_password".into();
                                    bind
                                }
                                appearance=InputAppearance {
                                    input_type: Signal::from(InputType::Password),
                                    ..Default::default()
                                }
                                events=InputEvents {
                                    on_blur: Some(Handler::on(move |_: leptos::ev::FocusEvent| password_blurred.set(true))),
                                    ..InputEvents::default()
                                }
                            />
                        </Field>
                        <PasswordRequirementList
                            password=password_preview.into()
                            show_unmet=password_blurred.into()
                            list_test_id="reset-password-requirements"
                        />
                        <Field label="Confirm new password" required=true>
                            <Input bind=InputBind { name: "confirm_password".into(), ..InputBind::default() } appearance=InputAppearance { input_type: Signal::from(InputType::Password), ..Default::default() } />
                        </Field>
                        <Button button_type=ButtonType::Submit>"Reset password"</Button>
                    </Flex>
                </ActionForm>
                <Link href=lepton_auth::paths::SIGNIN inline=true>"Back to sign in"</Link>
            </Flex>
        }
    };

    view! {
        <Suspense fallback=|| view! { <Body1>"Checking your link…"</Body1> }>
            {move || {
                link_check.get().map(|usable| {
                    if usable {
                        form().into_any()
                    } else {
                        view! { <ResetLinkUsed/> }.into_any()
                    }
                })
            }}
        </Suspense>
    }
}

/// Shown instead of the form when the reset link is expired or already used.
#[component]
fn ResetLinkUsed() -> impl IntoView {
    let navigate = use_navigate();
    let send_new_link = Callback::new(move |_| {
        navigate(
            lepton_auth::paths::RESET_PASSWORD_REQUEST,
            NavigateOptions::default(),
        );
    });
    view! {
        <div data-testid="password-reset-link-invalid">
            <Flex vertical=true gap=FlexGap::Medium>
                <MessageBar intent=MessageBarIntent::Error>
                    "This reset link has expired or was already used. Send yourself a new one."
                </MessageBar>
                <div data-testid="password-reset-send-new-link">
                    <Button
                        appearance=ButtonAppearance::Primary
                        on_click=send_new_link
                    >
                        "Send a new link"
                    </Button>
                </div>
                <Link href=lepton_auth::paths::SIGNIN inline=true>"Back to sign in"</Link>
            </Flex>
        </div>
    }
}

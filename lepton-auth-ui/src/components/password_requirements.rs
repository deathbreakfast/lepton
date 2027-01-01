//! [`PasswordRequirementList`]: the password rules, always visible under a password field.

use leptos::prelude::*;
use orbital_core_components::{MessageBar, MessageBarIntent, Text};

use lepton_auth::security::password_requirement_results;

/// The password rules as a visible list. Each rule turns green once `password` meets it.
///
/// While `show_unmet` is true, rules that aren't met turn red and the bar becomes an error.
/// Used by sign-up and by the reset page so both read the same way.
#[component]
pub(crate) fn PasswordRequirementList(
    /// The password typed so far.
    password: Signal<String>,
    /// Whether to mark unmet rules as errors (usually once the field has lost focus).
    show_unmet: Signal<bool>,
    /// `data-testid` on the `<ul>`.
    list_test_id: &'static str,
) -> impl IntoView {
    let requirements = Memo::new(move |_| password_requirement_results(&password.get()));
    let has_unmet = Memo::new(move |_| requirements.get().iter().any(|item| !item.satisfied));

    let (style_sheet, class_names) = turf::inline_style_sheet_values! {
        .RequirementList {
            margin: 0;
            padding-left: 18px;
            display: grid;
            gap: 4px;
        }

        .RequirementPending {
            color: var(--colorNeutralForeground2, #605e5c);
        }

        .RequirementMet {
            color: var(--colorPaletteGreenForeground1, #107c10);
            font-weight: 600;
        }

        .RequirementUnmet {
            color: var(--colorPaletteRedForeground1, #d13438);
        }
    };

    view! {
        <style>{style_sheet}</style>
        <MessageBar intent=Signal::derive(move || {
            if show_unmet.get() && has_unmet.get() {
                MessageBarIntent::Error
            } else {
                MessageBarIntent::Info
            }
        })>
            <div>
                <Text>"Password requirements"</Text>
                <ul class=class_names.requirement_list data-testid=list_test_id>
                    {move || {
                        let show_unmet = show_unmet.get();
                        requirements
                            .get()
                            .into_iter()
                            .map(|item| {
                                let class_name = if item.satisfied {
                                    class_names.requirement_met
                                } else if show_unmet {
                                    class_names.requirement_unmet
                                } else {
                                    class_names.requirement_pending
                                };
                                view! { <li class=class_name>{item.label}</li> }
                            })
                            .collect_view()
                    }}
                </ul>
            </div>
        </MessageBar>
    }
}

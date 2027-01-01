use valence::prelude::*;
use valence::privacy_policies::owner::OWNER_BY_USER_FIELD;

use crate::invites::INVITE_EMAIL_HOLDER;

valence_schema! {
    PendingInvite {
        repository: "https://github.com/unified-field-dev/lepton",
        table: "pending_invite",
        version: "0.1.0",
        database: crate::embedded_surreal::IDENTITY_DEFAULT_STORAGE,
        description: "A product grant waiting for whoever verifies the invited email; keyed by a hash of the address, never the address",

        privacy: {
            gdpr_compliant: true,
        },

        // The inviter (`user`) records and withdraws their own invites. The invitee reads and
        // removes them once their verified primary email hashes to `email_hash`. Nobody edits
        // an invite; a new one replaces it.
        policies: {
            read: {
                always_allow: [],
                allow: [OWNER_BY_USER_FIELD, INVITE_EMAIL_HOLDER],
                block: [],
                always_block: [],
            },
            create: {
                always_allow: [],
                allow: [OWNER_BY_USER_FIELD],
                block: [],
                always_block: [],
            },
            update: {
                always_allow: [],
                allow: [],
                block: [],
                always_block: [],
            },
            delete: {
                always_allow: [],
                allow: [OWNER_BY_USER_FIELD, INVITE_EMAIL_HOLDER],
                block: [],
                always_block: [],
            },
        },

        fields: [
            id: {
                r#type: FieldType::String,
                primary_key: true,
                required: true,
            },
            // Who sent the invite.
            user: {
                r#type: FieldType::Record("user"),
                required: true,
            },
            email_hash: {
                r#type: FieldType::String,
                required: true,
            },
            grant_kind: {
                r#type: FieldType::String,
                required: true,
            },
            // Product-defined JSON text handed back to the product's grant hook.
            payload: {
                r#type: FieldType::String,
                required: true,
            },
            created_at: {
                r#type: FieldType::DateTime,
                required: true,
            },
            expires_at: {
                r#type: FieldType::DateTime,
                required: true,
            }
        ],

        connections: [
            user: {
                table: "user",
                cardinality: HasOne,
                on_delete: Cascade,
                model: "crate::generated::User",
            },
        ],
    }
}

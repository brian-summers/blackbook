//! Who must set up two-factor authentication before doing anything else.
//!
//! A client that must, and has no verified authenticator, can only ask who it
//! is and set one up ([`SETUP_ROUTES`]). Every other request is refused where
//! every request authenticates (`auth::AuthenticatedClient`'s extractor), so
//! no endpoint can forget to check.
//!
//! Two things decide who must:
//!   - the server's `BLACKBOOK_REQUIRE_MFA` ([`RequireMfa`]), by default
//!     `privileged`: global admins, and whoever administers a domain other
//!     than their own private one;
//!   - rules that global admins set with `bbk mfa require` and `bbk mfa
//!     exempt`. A rule can require it of any client or group, or exempt one
//!     named client (a service account, say). No rule exempts a global admin:
//!     otherwise one admin credential could let the others off. Only the
//!     server's configuration can.

use actix_web::http::StatusCode;
use actix_web::{web, HttpResponse, Result};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::auth::{self, AuditStatus, AuthenticatedClient};
use crate::blackbook_core::Id;
use crate::server::{self, AppState};

pub const SETTING: &str = "BLACKBOOK_REQUIRE_MFA";

pub const ENROLL_ROUTE: &str = "/api/v1/mfa/enroll";
pub const VERIFY_ROUTE: &str = "/api/v1/mfa/verify";

/// What a client that still has to set up MFA may call.
pub const SETUP_ROUTES: [&str; 3] = [auth::WHOAMI_ROUTE, ENROLL_ROUTE, VERIFY_ROUTE];

/// Whether `route` (a matched route pattern) is one of [`SETUP_ROUTES`].
pub fn is_setup_route(route: Option<&str>) -> bool {
    route.is_some_and(|r| SETUP_ROUTES.contains(&r))
}

/// The server's baseline: who has to have MFA, rules aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequireMfa {
    /// Nobody, unless a rule requires it.
    None,
    /// Global admins.
    Admins,
    /// Global admins, and admins of any domain but their own private one.
    Privileged,
    Everyone,
}

impl RequireMfa {
    pub fn parse(value: &str) -> std::result::Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "privileged" => Ok(Self::Privileged),
            "admins" => Ok(Self::Admins),
            "everyone" => Ok(Self::Everyone),
            "none" => Ok(Self::None),
            other => Err(format!(
                "{SETTING} is {other:?}; it must be privileged (the default), admins, everyone \
                 or none"
            )),
        }
    }

    /// From the environment. Unset means the default; anything unreadable is
    /// an error, never "off".
    pub fn from_env() -> std::result::Result<Self, String> {
        match std::env::var(SETTING) {
            Ok(v) => Self::parse(&v),
            Err(std::env::VarError::NotPresent) => Ok(Self::Privileged),
            Err(e) => Err(format!("{SETTING}: {e}")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Admins => "admins",
            Self::Privileged => "privileged",
            Self::Everyone => "everyone",
        }
    }
}

/// What the decision depends on, about one client.
#[derive(Debug, Clone, Copy, Default)]
struct Standing {
    /// Has a verified authenticator.
    enrolled: bool,
    global_admin: bool,
    /// Administers a domain other than its own private one.
    domain_admin: bool,
    /// A rule naming this client: required, or exempt.
    own_rule: Option<bool>,
    /// A rule requires it of a group this client is in.
    group_requires: bool,
}

/// Whether the client must set up MFA before doing anything else.
fn must_set_up(baseline: RequireMfa, s: Standing) -> bool {
    if s.enrolled {
        return false;
    }
    let by_baseline = match baseline {
        RequireMfa::None => false,
        RequireMfa::Admins => s.global_admin,
        RequireMfa::Privileged => s.global_admin || s.domain_admin,
        RequireMfa::Everyone => true,
    };
    if s.global_admin {
        // Rules can add a global admin, never let one off.
        return by_baseline || s.own_rule == Some(true) || s.group_requires;
    }
    s.own_rule.unwrap_or(s.group_requires || by_baseline)
}

/// [`must_set_up`] for `client`, from the database.
pub async fn setup_pending(state: &AppState, client: &AuthenticatedClient) -> sqlx::Result<bool> {
    let own_domain =
        server::domain_name_id_hex(&state.name_index_key, &auth::user_domain_name(&client.name));
    let (enrolled, domain_admin, own_rule, group_requires): (bool, bool, Option<bool>, bool) =
        sqlx::query_as(
            "SELECT c.totp_enrolled AND c.totp_secret_enc IS NOT NULL,
                    EXISTS (SELECT 1 FROM blackbook_domain_members m
                            JOIN blackbook_domains d ON d.id = m.domain_id
                            WHERE m.client_id = c.id AND m.role = 'admin'
                              AND d.archived_at IS NULL AND d.name_id <> $2),
                    (SELECT r.required FROM blackbook_mfa_rules r WHERE r.client_id = c.id),
                    EXISTS (SELECT 1 FROM blackbook_mfa_rules r
                            JOIN blackbook_domain_members m ON m.domain_id = r.group_domain_id
                            WHERE m.client_id = c.id AND r.required)
             FROM blackbook_clients c WHERE c.id = $1",
        )
        .bind(&client.id)
        .bind(&own_domain)
        .fetch_one(&state.db)
        .await?;
    Ok(must_set_up(
        state.require_mfa,
        Standing {
            enrolled,
            global_admin: client.is_admin(),
            domain_admin,
            own_rule,
            group_requires,
        },
    ))
}

/// The refusal for a client that still has to set up MFA, audited.
pub async fn refuse(state: &AppState, client: &AuthenticatedClient) -> HttpResponse {
    auth::audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&client.id),
        "mfa.setup",
        None,
        AuditStatus::Denied,
        Some("request refused until MFA is set up"),
    )
    .await;
    server::err(
        StatusCode::FORBIDDEN,
        "mfa_setup_required",
        "this account must set up two-factor authentication before it can do anything else: \
         run `bbk mfa enroll`, add the secret to your authenticator app, then run \
         `bbk mfa verify CODE`",
    )
}

/// Migration 6.
pub const MIGRATION: &str = "CREATE TABLE IF NOT EXISTS blackbook_mfa_rules (
    id              TEXT PRIMARY KEY,
    client_id       TEXT UNIQUE REFERENCES blackbook_clients(id) ON DELETE CASCADE,
    group_domain_id TEXT UNIQUE REFERENCES blackbook_domains(id) ON DELETE CASCADE,
    required        BOOLEAN NOT NULL,
    set_by          TEXT REFERENCES blackbook_clients(id),
    set_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((client_id IS NULL) <> (group_domain_id IS NULL)),
    CHECK (required OR client_id IS NOT NULL)
)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rule {
    Require,
    Exempt,
    Clear,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SetRule {
    /// A client's name, or `@domain` for everyone in it (as in `acl grant`).
    pub subject: String,
    pub rule: Rule,
}

/// Who a rule is about.
enum Subject {
    Client { id: String, global_admin: bool },
    Group(String),
}

async fn find_subject(state: &AppState, subject: &str) -> sqlx::Result<Option<Subject>> {
    if let Some(group) = subject.strip_prefix('@') {
        let id: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM blackbook_domains WHERE name_id = $1 AND archived_at IS NULL",
        )
        .bind(server::domain_name_id_hex(&state.name_index_key, group))
        .fetch_optional(&state.db)
        .await?;
        return Ok(id.map(|(id,)| Subject::Group(id)));
    }
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT id, role FROM blackbook_clients WHERE name_id = $1 AND revoked_at IS NULL",
    )
    .bind(server::client_name_id_hex(&state.name_index_key, subject))
    .fetch_optional(&state.db)
    .await?;
    Ok(row.map(|(id, role)| Subject::Client {
        id,
        global_admin: role == "admin",
    }))
}

async fn store_rule(db: &PgPool, subject: &Subject, rule: Rule, set_by: &str) -> sqlx::Result<()> {
    let (column, id) = match subject {
        Subject::Client { id, .. } => ("client_id", id),
        Subject::Group(id) => ("group_domain_id", id),
    };
    // `column` is one of the two literals above, never input.
    if rule == Rule::Clear {
        sqlx::query(&format!(
            "DELETE FROM blackbook_mfa_rules WHERE {column} = $1"
        ))
        .bind(id)
        .execute(db)
        .await?;
        return Ok(());
    }
    sqlx::query(&format!(
        "INSERT INTO blackbook_mfa_rules (id, {column}, required, set_by)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT ({column}) DO UPDATE
         SET required = EXCLUDED.required, set_by = EXCLUDED.set_by, set_at = CURRENT_TIMESTAMP"
    ))
    .bind(Id::new(12).encode())
    .bind(id)
    .bind(rule == Rule::Require)
    .bind(set_by)
    .execute(db)
    .await?;
    Ok(())
}

/// Require MFA of a client or group, exempt a client, or clear either. Global
/// admins only, with a code from their authenticator if they have one.
pub async fn set_rule(
    state: web::Data<AppState>,
    req: web::Json<SetRule>,
    http_req: actix_web::HttpRequest,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = server::require_admin(&caller) {
        return Ok(resp);
    }
    if let Some(resp) =
        server::admin_step_up(&state, &caller, &http_req, "mfa.rule", Some(&req.subject)).await?
    {
        return Ok(resp);
    }
    let Some(subject) = find_subject(&state, &req.subject)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
    else {
        return Ok(server::err(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("no client or group '{}'", req.subject),
        ));
    };
    if req.rule == Rule::Exempt {
        let why = match subject {
            Subject::Group(_) => Some(
                "only a named client can be exempted: a group's own admins decide who is in it",
            ),
            Subject::Client {
                global_admin: true, ..
            } => Some(
                "a global admin can't be exempted by a rule; that takes the server's \
                 BLACKBOOK_REQUIRE_MFA setting",
            ),
            Subject::Client { .. } => None,
        };
        if let Some(why) = why {
            return Ok(server::err(StatusCode::BAD_REQUEST, "not_exemptible", why));
        }
    }
    store_rule(&state.db, &subject, req.rule, &caller.id)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    auth::audit(
        &state.db,
        &state.audit_hmac_key,
        &state.metadata_enc_key,
        Some(&caller.id),
        "mfa.rule",
        Some(&req.subject),
        AuditStatus::Ok,
        Some(match req.rule {
            Rule::Require => "MFA required",
            Rule::Exempt => "exempt from MFA",
            Rule::Clear => "rule cleared",
        }),
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({"subject": req.subject, "rule": req.rule})))
}

/// The server's baseline and every rule. Global admins only.
pub async fn list_rules(
    state: web::Data<AppState>,
    caller: AuthenticatedClient,
) -> Result<HttpResponse> {
    if let Err(resp) = server::require_admin(&caller) {
        return Ok(resp);
    }
    let rows: Vec<(Option<Vec<u8>>, Option<Vec<u8>>, bool)> = sqlx::query_as(
        "SELECT c.name_enc, d.name_enc, r.required
         FROM blackbook_mfa_rules r
         LEFT JOIN blackbook_clients c ON c.id = r.client_id AND c.revoked_at IS NULL
         LEFT JOIN blackbook_domains d ON d.id = r.group_domain_id AND d.archived_at IS NULL
         ORDER BY r.set_at",
    )
    .fetch_all(&state.db)
    .await
    .map_err(actix_web::error::ErrorInternalServerError)?;
    let name = |b: &[u8]| server::dec_str(&state.metadata_enc_key, b).ok();
    let rules: Vec<SetRule> = rows
        .iter()
        .filter_map(|(client, group, required)| {
            let subject = match (client, group) {
                (Some(c), _) => name(c)?,
                (_, Some(g)) => format!("@{}", name(g)?),
                // The client was revoked or the domain archived.
                _ => return None,
            };
            let rule = if *required {
                Rule::Require
            } else {
                Rule::Exempt
            };
            Some(SetRule { subject, rule })
        })
        .collect();
    Ok(HttpResponse::Ok()
        .json(serde_json::json!({"baseline": state.require_mfa.name(), "rules": rules})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use RequireMfa::*;

    fn user() -> Standing {
        Standing::default()
    }
    fn admin() -> Standing {
        Standing {
            global_admin: true,
            ..user()
        }
    }
    fn domain_admin() -> Standing {
        Standing {
            domain_admin: true,
            ..user()
        }
    }

    #[test]
    fn the_baseline_decides_without_rules() {
        for (baseline, want) in [
            // (user, domain admin, global admin)
            (None, (false, false, false)),
            (Admins, (false, false, true)),
            (Privileged, (false, true, true)),
            (Everyone, (true, true, true)),
        ] {
            let got = (
                must_set_up(baseline, user()),
                must_set_up(baseline, domain_admin()),
                must_set_up(baseline, admin()),
            );
            assert_eq!(got, want, "{baseline:?}");
        }
    }

    #[test]
    fn a_verified_authenticator_settles_it() {
        for s in [user(), domain_admin(), admin()] {
            let enrolled = Standing {
                enrolled: true,
                own_rule: Some(true),
                group_requires: true,
                ..s
            };
            assert!(!must_set_up(Everyone, enrolled));
        }
    }

    #[test]
    fn rules_add_anyone_and_exempt_only_non_admins() {
        let rule = |s: Standing, r: bool| Standing {
            own_rule: Some(r),
            ..s
        };
        let grouped = |s: Standing| Standing {
            group_requires: true,
            ..s
        };
        // Requiring works on anyone, even with no baseline.
        for s in [user(), domain_admin(), admin()] {
            assert!(must_set_up(None, rule(s, true)));
            assert!(must_set_up(None, grouped(s)));
        }
        // An exemption lets a service account off the baseline and its groups.
        assert!(!must_set_up(Everyone, rule(user(), false)));
        assert!(!must_set_up(Privileged, rule(domain_admin(), false)));
        assert!(!must_set_up(Everyone, rule(grouped(user()), false)));
        // But never a global admin, even if such a rule got into the database.
        for baseline in [Admins, Privileged, Everyone] {
            assert!(must_set_up(baseline, rule(admin(), false)));
        }
        assert!(must_set_up(None, rule(grouped(admin()), false)));
    }

    #[test]
    fn the_setting_defaults_on_and_refuses_what_it_does_not_know() {
        assert_eq!(RequireMfa::parse(""), Ok(Privileged));
        for p in [None, Admins, Privileged, Everyone] {
            assert_eq!(RequireMfa::parse(p.name()), Ok(p));
        }
        assert_eq!(RequireMfa::parse(" Everyone "), Ok(Everyone));
        // A typo must not quietly mean "off".
        for bad in ["off", "false", "0", "admin", "no"] {
            assert!(RequireMfa::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_setting_up_mfa_is_open_before_it() {
        assert!(is_setup_route(Some("/api/v1/whoami")));
        assert!(is_setup_route(Some("/api/v1/mfa/enroll")));
        assert!(is_setup_route(Some("/api/v1/mfa/verify")));
        for closed in [
            Some("/api/v1/mfa/rules"),
            Some("/api/v1/clients"),
            Some("/api/v1/retrieve"),
            Some("/api/v1/tunnels/{id}/ws"),
            Option::None,
        ] {
            assert!(!is_setup_route(closed), "{closed:?}");
        }
    }
}

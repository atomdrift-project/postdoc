//! `POST /v1/appeal` — a customer's false-positive appeal, relayed to hopper.
//!
//! Beamline holds no hopper credential, so it forwards appeals here and this
//! server files them with hopper's primary. Cheap: no slot, no admission.
//!
//! A hopper that cannot take the appeal is answered 200 `unavailable`, never a
//! 404 or a 5xx. Beamline reads a worker's 404 as "this worker lacks the route"
//! and a 5xx as a broken worker, and taking a healthy analyzer out of the fleet
//! for a hopper outage would turn one failure into two.

use axum::extract::{Extension, State};
use axum::response::{IntoResponse, Json, Response};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use super::AppState;
use super::access::{RequestId, Subject, with_subject};
use super::corpus::{Appealed, Appellant, Corpus};
use super::error::ApiError;
use super::metrics::Appeals;

/// Longest organization id accepted.
const MAX_OID_LEN: usize = 64;

/// Longest hopper refusal message relayed; anything longer is cut.
const MAX_RELAYED_MESSAGE: usize = 256;

/// POST /v1/appeal?sha256=<64 hex>&oid=<org id>[&token=<16 hex>|&ip=<address>].
/// No body. `token` is the customer token's fingerprint and `ip` a visitor to
/// our own site's address, both as beamline says; hopper keeps them so the
/// operators answering the appeal know who made it.
pub(super) async fn v1_appeal(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(id)): Extension<RequestId>,
    raw: axum::extract::RawQuery,
) -> Response {
    appeal(
        state.corpus.as_deref(),
        &state.appeals,
        id,
        raw.0.as_deref(),
    )
    .await
}

/// Validate the appeal, relay it to `corpus`'s primary, answer, and count the
/// outcome in `counts`.
async fn appeal(corpus: Option<&Corpus>, counts: &Appeals, id: u64, raw: Option<&str>) -> Response {
    let started = Instant::now();
    let (mut sha, mut oid, mut token, mut ip) = (None, None, None, None);
    // The first of a repeated key wins; beamline sends each once.
    for (key, value) in form_urlencoded::parse(raw.unwrap_or("").as_bytes()) {
        match key.as_ref() {
            "sha256" if sha.is_none() => sha = Some(value),
            "oid" if oid.is_none() => oid = Some(value),
            "token" if token.is_none() => token = Some(value),
            "ip" if ip.is_none() => ip = Some(value),
            _ => {}
        }
    }
    let refuse = |code: &'static str, message: &'static str| {
        tracing::warn!(id, outcome = code, "appeal refused");
        counts.record("invalid");
        ApiError::bad_request(code, message).v1()
    };
    let sha = match sha.as_deref() {
        None | Some("") => return refuse("missing_sha256", "Name the artifact with ?sha256=."),
        Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
            s.to_ascii_lowercase()
        }
        Some(_) => {
            return refuse(
                "invalid_sha256",
                "sha256 must be 64 hexadecimal characters.",
            );
        }
    };
    let oid = match oid.as_deref() {
        Some(o)
            if (1..=MAX_OID_LEN).contains(&o.len())
                && o.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)) =>
        {
            o.to_owned()
        }
        _ => {
            return refuse(
                "invalid_oid",
                "oid must be 1-64 characters of A-Z, a-z, 0-9, '.', '_', ':' or '-'.",
            );
        }
    };

    let token = match token.as_deref() {
        None => None,
        Some(t) if t.len() == 16 && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) => {
            Some(t.to_owned())
        }
        Some(_) => {
            return refuse(
                "invalid_token",
                "token must be a token fingerprint: 16 lowercase hexadecimal characters.",
            );
        }
    };
    let ip = match ip.as_deref().map(str::parse::<IpAddr>) {
        None => None,
        Some(Ok(ip)) if token.is_none() => Some(ip.to_canonical()),
        Some(_) => {
            return refuse(
                "invalid_ip",
                "ip must be an IPv4 or IPv6 address, and not sent with token.",
            );
        }
    };
    let who = Appellant { oid, token, ip };
    let oid = &who.oid;

    let (appealed, hopper_status) = match corpus {
        Some(corpus) => corpus.appeal(&sha, &who).await,
        None => (Appealed::Unavailable("no hopper configured".into()), None),
    };
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let response = match appealed {
        Appealed::Status(status) => {
            let status = status.as_str();
            counts.record(status);
            tracing::info!(id, sha256 = %sha, oid = %oid, outcome = status, hopper_status, ms, "appeal relayed");
            Json(serde_json::json!({ "status": status, "sha256": sha })).into_response()
        }
        Appealed::Refused { code, message } => {
            counts.record("refused");
            tracing::warn!(id, sha256 = %sha, oid = %oid, outcome = "refused", hopper_status, ms, hopper_code = %code, "hopper refused the appeal");
            // Codes are a stable contract, so only ones this server also
            // speaks are relayed; the message is hopper's, cut to size.
            let code = match code.as_str() {
                "missing_sha256" => "missing_sha256",
                "invalid_sha256" => "invalid_sha256",
                "invalid_oid" => "invalid_oid",
                "invalid_token" => "invalid_token",
                "invalid_ip" => "invalid_ip",
                _ => "invalid_appeal",
            };
            let message: String = if message.is_empty() {
                "Hopper refused the appeal.".into()
            } else {
                message.chars().take(MAX_RELAYED_MESSAGE).collect()
            };
            ApiError::bad_request(code, message).v1()
        }
        Appealed::Unavailable(cause) => {
            counts.record("unavailable");
            tracing::warn!(id, sha256 = %sha, oid = %oid, outcome = "unavailable", hopper_status, ms, error = %cause, "appeal not filed: hopper gave no usable answer");
            Json(serde_json::json!({
                "status": "unavailable",
                "sha256": sha,
                "cause": "unreachable",
            }))
            .into_response()
        }
    };
    with_subject(response, Subject::sha256(&sha))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    const SHA: &str = "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    /// A response's status and JSON body.
    async fn read(response: Response) -> (StatusCode, serde_json::Value) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).expect("JSON body"))
    }

    /// A stub hopper answering every appeal with `status` and `body`, and the
    /// JSON bodies it was sent.
    async fn hopper(
        status: StatusCode,
        body: &'static str,
    ) -> (
        String,
        Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let app = axum::Router::new().route(
            "/v1/triage/appeals",
            axum::routing::post(move |Json(sent): Json<serde_json::Value>| {
                log.lock().expect("log").push(sent);
                async move { (status, [("content-type", "application/json")], body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{address}"), seen, task)
    }

    fn corpus(url: &str) -> Arc<Corpus> {
        Corpus::new(Some(url), None).expect("configured")
    }

    #[tokio::test]
    async fn malformed_appeals_are_refused_before_hopper_is_asked() {
        let long_oid = "o".repeat(MAX_OID_LEN + 1);
        let cases = [
            (String::from("oid=org1"), "missing_sha256"),
            (String::from("sha256=&oid=org1"), "missing_sha256"),
            (format!("sha256={}&oid=org1", &SHA[1..]), "invalid_sha256"),
            (format!("sha256={}g&oid=org1", &SHA[1..]), "invalid_sha256"),
            (
                format!("sha256=%20{}&oid=org1", &SHA[1..]),
                "invalid_sha256",
            ),
            (format!("sha256={SHA}"), "invalid_oid"),
            (format!("sha256={SHA}&oid="), "invalid_oid"),
            (format!("sha256={SHA}&oid=a%2Fb"), "invalid_oid"),
            (format!("sha256={SHA}&oid=a%20b"), "invalid_oid"),
            (format!("sha256={SHA}&oid={long_oid}"), "invalid_oid"),
        ];
        let (url, seen, task) = hopper(StatusCode::OK, r#"{"status":"queued"}"#).await;
        let c = corpus(&url);
        for (query, code) in cases {
            let (status, body) =
                read(appeal(Some(&c), &Appeals::default(), 1, Some(&query)).await).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            assert_eq!(body["error"]["code"], code, "{query}");
        }
        task.abort();
        assert!(seen.lock().expect("log").is_empty(), "hopper was asked");
    }

    #[tokio::test]
    async fn each_hopper_status_is_relayed() {
        let lower = SHA.to_ascii_lowercase();
        for status in ["queued", "upheld", "cleared", "unanalyzed"] {
            let reply: &'static str = format!(r#"{{"status":"{status}"}}"#).leak();
            let (url, seen, task) = hopper(StatusCode::OK, reply).await;
            let query = format!("sha256={SHA}&oid=org_1.a:b-c");
            let (code, body) =
                read(appeal(Some(&corpus(&url)), &Appeals::default(), 1, Some(&query)).await).await;
            task.abort();
            assert_eq!(code, StatusCode::OK, "{status}");
            assert_eq!(
                body,
                serde_json::json!({ "status": status, "sha256": lower }),
                "{status}"
            );
            assert_eq!(
                *seen.lock().expect("log"),
                vec![serde_json::json!({ "sha256": lower, "oid": "org_1.a:b-c" })],
                "hopper is sent the lowercased digest and the oid once",
            );
        }
    }

    /// Who appealed travels to hopper: a token fingerprint, or a visitor's
    /// address (an IPv4-mapped one as IPv4), never both, and each checked.
    #[tokio::test]
    async fn the_appellant_is_checked_and_forwarded() {
        let lower = SHA.to_ascii_lowercase();
        for (extra, sent) in [
            (
                "&token=0123456789abcdef",
                serde_json::json!({ "sha256": lower, "oid": "o", "token": "0123456789abcdef" }),
            ),
            (
                "&ip=203.0.113.9",
                serde_json::json!({ "sha256": lower, "oid": "o", "ip": "203.0.113.9" }),
            ),
            (
                "&ip=%3A%3Affff%3A203.0.113.9",
                serde_json::json!({ "sha256": lower, "oid": "o", "ip": "203.0.113.9" }),
            ),
            (
                "&ip=2001:DB8::7",
                serde_json::json!({ "sha256": lower, "oid": "o", "ip": "2001:db8::7" }),
            ),
        ] {
            let (url, seen, task) = hopper(StatusCode::OK, r#"{"status":"queued"}"#).await;
            let query = format!("sha256={SHA}&oid=o{extra}");
            let (code, _) =
                read(appeal(Some(&corpus(&url)), &Appeals::default(), 1, Some(&query)).await).await;
            task.abort();
            assert_eq!(code, StatusCode::OK, "{extra}");
            assert_eq!(*seen.lock().expect("log"), vec![sent], "{extra}");
        }

        let (url, seen, task) = hopper(StatusCode::OK, r#"{"status":"queued"}"#).await;
        let c = corpus(&url);
        for (extra, refusal) in [
            ("&token=0123", "invalid_token"),
            ("&token=0123456789ABCDEF", "invalid_token"),
            ("&token=", "invalid_token"),
            ("&ip=203.0.113", "invalid_ip"),
            ("&ip=fe80::1%25eth0", "invalid_ip"),
            ("&ip=", "invalid_ip"),
            ("&token=0123456789abcdef&ip=203.0.113.9", "invalid_ip"),
        ] {
            let query = format!("sha256={SHA}&oid=o{extra}");
            let (code, body) =
                read(appeal(Some(&c), &Appeals::default(), 1, Some(&query)).await).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "{extra}");
            assert_eq!(body["error"]["code"], refusal, "{extra}");
        }
        task.abort();
        assert!(seen.lock().expect("log").is_empty(), "hopper was asked");
    }

    /// Every way hopper fails to answer is `unavailable`, at 200: never a 404
    /// or a 5xx, which beamline would charge to this worker.
    #[tokio::test]
    async fn a_hopper_without_an_answer_is_unavailable() {
        let unavailable = serde_json::json!({
            "status": "unavailable",
            "sha256": SHA.to_ascii_lowercase(),
            "cause": "unreachable",
        });
        let query = format!("sha256={SHA}&oid=org1");
        // Port 1 refuses at once, so this measures the decision, not a timeout.
        for c in [Some(corpus("http://127.0.0.1:1")), None] {
            let (status, body) =
                read(appeal(c.as_deref(), &Appeals::default(), 1, Some(&query)).await).await;
            assert_eq!((status, body), (StatusCode::OK, unavailable.clone()));
        }
        for (status, reply) in [
            (StatusCode::NOT_FOUND, "404 page not found"),
            (StatusCode::METHOD_NOT_ALLOWED, ""),
            (StatusCode::OK, r#"{"status":"approved"}"#),
            (StatusCode::OK, "<html>gateway</html>"),
            (StatusCode::BAD_GATEWAY, ""),
        ] {
            let (url, seen, task) = hopper(status, reply).await;
            let answered =
                read(appeal(Some(&corpus(&url)), &Appeals::default(), 1, Some(&query)).await).await;
            task.abort();
            assert_eq!(
                answered,
                (StatusCode::OK, unavailable.clone()),
                "{status} {reply}"
            );
            let asked = seen.lock().expect("log").len();
            let expected = if status.is_server_error() { 2 } else { 1 };
            assert_eq!(asked, expected, "{status}: a 5xx alone is retried, once");
        }
    }

    /// Hopper counts only the appeals that reach it, so the ones that do not
    /// are counted here.
    #[tokio::test]
    async fn each_outcome_is_counted() {
        let counts = Appeals::default();
        let query = format!("sha256={SHA}&oid=org1");
        let (url, _seen, task) = hopper(StatusCode::OK, r#"{"status":"queued"}"#).await;
        for (c, raw) in [
            (Some(corpus(&url)), query.as_str()),
            (Some(corpus(&url)), "oid=org1"),
            (None, query.as_str()),
            (None, query.as_str()),
        ] {
            appeal(c.as_deref(), &counts, 1, Some(raw)).await;
        }
        task.abort();
        assert_eq!(
            counts.snapshot(),
            vec![("invalid", 1), ("queued", 1), ("unavailable", 2)]
        );
    }

    #[tokio::test]
    async fn a_hopper_refusal_is_relayed_as_a_bad_request() {
        let query = format!("sha256={SHA}&oid=org1");
        for (reply, code, message) in [
            (
                r#"{"error":{"code":"invalid_oid","message":"oid is not valid."}}"#,
                "invalid_oid",
                "oid is not valid.",
            ),
            (
                r#"{"error":{"code":"something_new","message":"No."}}"#,
                "invalid_appeal",
                "No.",
            ),
            (
                "bad request",
                "invalid_appeal",
                "Hopper refused the appeal.",
            ),
        ] {
            let (url, _seen, task) = hopper(StatusCode::BAD_REQUEST, reply).await;
            let (status, body) =
                read(appeal(Some(&corpus(&url)), &Appeals::default(), 1, Some(&query)).await).await;
            task.abort();
            assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
            assert_eq!(
                body,
                serde_json::json!({ "error": { "code": code, "message": message } }),
                "{reply}"
            );
        }
    }
}

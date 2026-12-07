//! Pre-start authoritative server clock synchronization.
//!
//! Queries `<server_url>/api/v1/time` (5-second timeout) before validating exam
//! schedule windows or activating lockdown, preventing candidates from shifting
//! their local OS clock prior to `exam-cli start`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;

/// Timeout for the pre-start server time HTTP request.
const SERVER_TIME_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct ServerTimeResponse {
    utc: String,
}

/// Parses a JSON response body of the form `{"utc": "<RFC3339>"}` into [`DateTime<Utc>`].
pub fn parse_server_time_json(body: &str) -> Result<DateTime<Utc>, String> {
    let parsed: ServerTimeResponse =
        serde_json::from_str(body).map_err(|e| format!("invalid time JSON: {e}"))?;
    DateTime::parse_from_rfc3339(parsed.utc.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| format!("invalid RFC3339 utc timestamp '{}': {e}", parsed.utc))
}

/// Parses a standard HTTP `Date` header (RFC 2822 / IMF-fixdate, e.g.
/// `"Tue, 08 Dec 2026 02:00:00 GMT"`) into [`DateTime<Utc>`].
pub fn parse_http_date_header(date_header: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc2822(date_header.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| format!("invalid HTTP Date header '{date_header}': {e}"))
}

/// Fetches authoritative UTC time from `<server_url>/api/v1/time` with a 5-second timeout.
///
/// Accepts JSON `{"utc": "<rfc3339>"}` on HTTP 2xx, or falls back to the standard HTTP
/// `Date` response header if JSON is absent or unparseable.
pub async fn sync_server_time(server_url: &str) -> Result<DateTime<Utc>, String> {
    let base = server_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("server_url must not be empty".to_string());
    }
    let endpoint = format!("{base}/api/v1/time");

    let client = reqwest::Client::builder()
        .timeout(SERVER_TIME_TIMEOUT)
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let response = client
        .get(&endpoint)
        .send()
        .await
        .map_err(|e| format!("failed to reach exam time server at '{endpoint}': {e}"))?;

    let status = response.status();
    let date_header = response
        .headers()
        .get(reqwest::header::DATE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    if status.is_success() {
        if let Ok(body) = response.text().await {
            if let Ok(dt) = parse_server_time_json(&body) {
                return Ok(dt);
            }
        }
    }

    if let Some(header_val) = date_header {
        return parse_http_date_header(&header_val);
    }

    Err(format!(
        "exam time server at '{endpoint}' returned HTTP {status} without valid UTC JSON or Date header"
    ))
}

#[cfg(test)]
mod tests {
    use chrono::{Datelike, Timelike};

    use super::*;

    #[test]
    fn parses_json_utc_timestamp() {
        let dt = parse_server_time_json(r#"{"utc":"2026-12-08T02:15:30Z"}"#).expect("valid json");
        assert_eq!(dt.year(), 2026);
        assert_eq!(dt.month(), 12);
        assert_eq!(dt.day(), 8);
        assert_eq!(dt.hour(), 2);
        assert_eq!(dt.minute(), 15);
        assert_eq!(dt.second(), 30);

        assert!(parse_server_time_json(r#"{"utc":"not-a-date"}"#).is_err());
        assert!(parse_server_time_json(r#"{"other":123}"#).is_err());
    }

    #[test]
    fn parses_standard_http_date_header() {
        let dt = parse_http_date_header("Tue, 08 Dec 2026 02:15:30 GMT").expect("valid http date");
        assert_eq!(dt.year(), 2026);
        assert_eq!(dt.month(), 12);
        assert_eq!(dt.day(), 8);
        assert_eq!(dt.hour(), 2);
        assert_eq!(dt.minute(), 15);
        assert_eq!(dt.second(), 30);

        assert!(parse_http_date_header("invalid date header").is_err());
    }
}

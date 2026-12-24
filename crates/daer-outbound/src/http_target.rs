// SPDX-License-Identifier: AGPL-3.0-only

use netune::Target;

/// Probes and subscriptions accept HTTP(S) only. Keep URL tokens out of diagnostics.
pub(crate) fn parse(raw: &str) -> Result<(Target, String), &'static str> {
    let uri = raw
        .trim()
        .parse::<http::Uri>()
        .map_err(|_| "invalid HTTP URL")?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return Err("expected an http or https URL");
    }
    let authority = uri.authority().ok_or("missing host")?;
    if authority.host().is_empty() || authority.as_str().contains('@') {
        return Err("expected a host without credentials");
    }
    if authority.as_str() != authority.host() && authority.port_u16().is_none() {
        return Err("invalid port");
    }
    // Uri supplies '/' even for a query-only URL. Netune owns default ports,
    // IPv6 dial authorities, TLS server names and the request path.
    Target::from_url(&uri.to_string()).map_err(|_| "invalid HTTP target")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_tokens_stay_out_of_the_dial_authority_and_server_name() {
        let (target, path) = parse("HTTPS://[2001:db8::1]?token=a%2Fb").expect("URL");
        assert_eq!(target.authority, "[2001:db8::1]:443");
        assert_eq!(target.tls_server_name(), Some("2001:db8::1"));
        assert_eq!(path, "/?token=a%2Fb");
        let (plain, _) = parse("http://example.org:8080/").expect("URL");
        assert_eq!(plain.authority, "example.org:8080");
        assert_eq!(plain.tls_server_name(), None);
    }

    #[test]
    fn invalid_http_targets_do_not_expose_subscription_tokens() {
        for raw in [
            "ws://host",
            "wss://host",
            "https://",
            "http://user@host",
            "https://host:65536",
            "http://host:bad",
        ] {
            let error = parse(&format!("{raw}/?token=secret")).expect_err("invalid");
            assert!(!error.contains("secret"));
        }
    }
}

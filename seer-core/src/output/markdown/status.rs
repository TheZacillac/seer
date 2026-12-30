use super::*;

impl MarkdownFormatter {
    pub(super) fn format_status(&self, response: &StatusResponse) -> String {
        let mut output = vec![
            format!("## Status: {}", MdSafe(&response.domain)),
            String::new(),
        ];
        let mut b = Bullets(&mut output);

        // A 4xx/5xx gets its meaning: the server answered (see `status_meaning`).
        let meaning = |code| {
            status_meaning(code)
                .map(|m| format!(" — {m}"))
                .unwrap_or_default()
        };
        if let Some(status) = response.http_status {
            let status_text = response.http_status_text.as_deref().unwrap_or("Unknown");
            let at = response
                .final_url
                .as_deref()
                .map(|u| format!(" at `{}`", MdCode(u)))
                .unwrap_or_default();
            b.raw(
                "HTTPS",
                format!(
                    "`{}` ({}){at}{}",
                    status,
                    MdSafe(status_text),
                    meaning(status)
                ),
            );
        } else if let Some(cause) = status_check_error(response, "http") {
            b.raw("HTTPS", check_failed(Some(MdSafe(cause))));
        }
        if let Some(ref plain) = response.plain_http {
            let target = plain
                .location
                .as_deref()
                .map(|l| format!(" to `{}`", MdCode(l)))
                .unwrap_or_default();
            b.raw(
                "HTTP",
                format!(
                    "`{}` ({}){target}{}",
                    plain.status,
                    MdSafe(&plain.status_text),
                    meaning(plain.status)
                ),
            );
        }
        b.opt("Site Title", &response.title);

        // SSL Certificate
        b.push(String::new());
        b.push("### SSL Certificate".to_string());
        b.push(String::new());
        if let Some(ref cert) = response.certificate {
            b.code("Subject", &cert.subject);
            b.text("Issuer", &cert.issuer);
            b.raw("Status", if cert.is_valid { "Valid" } else { "Invalid" });
            // `is_valid` is date-range only, so a mismatched cert still reads
            // "Valid" above; surface the hostname check explicitly (the human
            // formatter prints the same warning).
            let hostname = if cert.hostname_verified {
                "yes"
            } else {
                "**no** — ⚠ certificate hostname not verified"
            };
            b.raw("Hostname Match", hostname);
            b.date("Valid From", Some(cert.valid_from));
            b.raw("Expires", expiry(cert.valid_until, cert.days_until_expiry));
        } else {
            // The guess is only for a probe that recorded no cause. A cause
            // is remote text, so it is not wrapped in emphasis it could close.
            match status_check_error(response, "ssl") {
                Some(cause) => b.push(check_failed(Some(MdSafe(cause)))),
                None => b.push("*Not available (HTTPS may not be configured)*".to_string()),
            }
        }

        if let Some(ref caa) = response.caa {
            output.extend(self.render_caa_section(caa));
        }

        // Domain Expiration
        let mut b = Bullets(&mut output);
        if let Some(ref expiry_info) = response.domain_expiration {
            b.push(String::new());
            b.push("### Domain Registration".to_string());
            b.push(String::new());
            b.opt("Registrar", &expiry_info.registrar);
            let expires = expiry(expiry_info.expiration_date, expiry_info.days_until_expiry);
            b.raw("Expires", expires);
        }

        // DNS Resolution
        b.push(String::new());
        b.push("### DNS Resolution".to_string());
        b.push(String::new());
        if let Some(ref dns) = response.dns_resolution {
            b.raw("Resolves", if dns.resolves { "Yes" } else { "No" });
            b.code_opt("CNAME", &dns.cname_target);
            b.code_list("IPv4 (A)", &dns.a_records);
            b.code_list("IPv6 (AAAA)", &dns.aaaa_records);
            b.code_list("Nameservers", &dns.nameservers);
        } else {
            match status_check_error(response, "dns") {
                Some(cause) => b.push(check_failed(Some(MdSafe(cause)))),
                None => b.push(format!("*{}*", check_failed(None::<&str>))),
            }
        }

        output.join("\n")
    }

    pub(super) fn format_ssl(&self, report: &crate::ssl::SslReport) -> String {
        let mut output = vec![
            format!("## SSL Report: {}", MdSafe(&report.domain)),
            String::new(),
        ];
        let mut b = Bullets(&mut output);
        let yes_no = |ok: bool| if ok { "yes" } else { "no" };
        b.raw("Valid", yes_no(report.is_valid));
        b.raw("Hostname Match", yes_no(report.hostname_verified));
        b.raw("Days Until Expiry", expiry_phrase(report.days_until_expiry));
        b.opt("Protocol", &report.protocol_version);
        if let Some(summary) = report.legacy_tls.summary() {
            b.raw("Legacy TLS", &summary);
        }
        if let Some(summary) = report.weak_cipher.summary() {
            b.raw("Weak ciphers", &summary);
        }
        b.raw("OCSP stapling", yes_no(report.ocsp_stapled));
        b.code_list("SANs", &report.san_names);

        if !report.warnings.is_empty() {
            output.extend([String::new(), "### Warnings".to_string(), String::new()]);
            for w in &report.warnings {
                let tag = match w.severity {
                    crate::ssl::CertWarningSeverity::Critical => "**Critical**",
                    crate::ssl::CertWarningSeverity::Warning => "Warning",
                };
                output.push(format!("- ⚠ {}: {}", tag, MdSafe(&w.message)));
            }
        }

        if !report.chain.is_empty() {
            output.extend([
                String::new(),
                "### Certificate Chain".to_string(),
                String::new(),
                "| # | Subject | Issuer | Valid Until | Key |".to_string(),
                "| --- | --- | --- | --- | --- |".to_string(),
            ]);
            for (i, cert) in report.chain.iter().enumerate() {
                let key_info = match (&cert.key_type, cert.key_bits) {
                    (Some(kt), Some(bits)) => format!("{} ({} bits)", MdSafe(kt), bits),
                    (Some(kt), None) => format!("{}", MdSafe(kt)),
                    _ => "N/A".to_string(),
                };
                output.push(format!(
                    "| {} | {} | {} | {} | {} |",
                    i,
                    MdSafe(&cert.subject),
                    MdSafe(&cert.issuer),
                    crate::dates::ymd(cert.valid_until),
                    key_info
                ));
            }
        }

        if let Some(ref caa) = report.caa {
            output.extend(self.render_caa_section(caa));
        }

        output.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::StatusResponse;

    #[test]
    fn test_markdown_format_status() {
        let response = StatusResponse::new("example.com".to_string());
        let formatter = MarkdownFormatter::new();
        let output = formatter.format_status(&response);
        assert!(output.contains("## Status: example.com"));
        assert!(output.contains("### SSL Certificate"));
        assert!(output.contains("### DNS Resolution"));
    }

    #[test]
    fn status_reports_certificate_hostname_match() {
        // `is_valid` is date-range only, so a mismatched cert rendered as
        // "- **Status**: Valid" with no warning in markdown, while the human
        // formatter flagged it.
        let mut response = StatusResponse::new("example.com".to_string());
        response.certificate = Some(crate::status::CertificateInfo {
            issuer: "CN=Mock CA".to_string(),
            subject: "CN=other.example".to_string(),
            valid_from: "2025-01-01T00:00:00Z".parse().unwrap(),
            valid_until: "2027-01-01T00:00:00Z".parse().unwrap(),
            days_until_expiry: 180,
            is_valid: true,
            hostname_verified: false,
        });
        let out = MarkdownFormatter::new().format_status(&response);
        assert!(
            out.contains("- **Hostname Match**: **no** — ⚠ certificate hostname not verified"),
            "mismatch must be flagged:\n{out}"
        );

        if let Some(cert) = response.certificate.as_mut() {
            cert.hostname_verified = true;
        }
        let out = MarkdownFormatter::new().format_status(&response);
        assert!(out.contains("- **Hostname Match**: yes"), "got:\n{out}");
        assert!(!out.contains("not verified"), "got:\n{out}");
    }
}

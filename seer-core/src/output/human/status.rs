use super::*;

impl HumanFormatter {
    pub(super) fn format_status(&self, response: &StatusResponse) -> String {
        let mut output = vec![self.header(&format!("Status: {}", sanitize_line(&response.domain)))];
        let mut rows = self.rows(&mut output, "  ");

        // HTTPS, after its redirects
        if let Some(status) = response.http_status {
            let status_text =
                sanitize_line(response.http_status_text.as_deref().unwrap_or("Unknown"));
            let mut text = format!("{} ({})", status, status_text);
            if let Some(ref url) = response.final_url {
                text.push_str(&format!(" at {}", sanitize_line(url)));
            }
            if let Some(meaning) = status_meaning(status) {
                text.push_str(&format!(" — {meaning}"));
            }
            let styled = if (200..300).contains(&status) {
                self.success(&text)
            } else if (300..400).contains(&status) {
                self.warning(&text)
            } else {
                self.error(&text)
            };
            rows.kv("HTTPS", styled);
        } else if let Some(cause) = status_check_error(response, "http") {
            // No answer is not "nothing to show": say the probe failed, and why.
            let failed = check_failed(Some(sanitize_line(cause)));
            rows.kv("HTTPS", self.warning(&failed));
        }
        // Plain HTTP, its redirect not followed: upgrading to HTTPS is the
        // good answer, anything else serves the site insecurely.
        if let Some(ref plain) = response.plain_http {
            let mut text = format!("{} ({})", plain.status, sanitize_line(&plain.status_text));
            if let Some(ref location) = plain.location {
                text.push_str(&format!(" to {}", sanitize_line(location)));
            }
            if let Some(meaning) = status_meaning(plain.status) {
                text.push_str(&format!(" — {meaning}"));
            }
            let upgrades = plain
                .location
                .as_deref()
                .is_some_and(|l| l.starts_with("https://"));
            let styled = if upgrades {
                self.success(&text)
            } else {
                self.warning(&text)
            };
            rows.kv("HTTP", styled);
        }

        rows.opt("Site Title", &response.title);

        // SSL Certificate
        if let Some(ref cert) = response.certificate {
            let mut ssl = rows.section("SSL Certificate");
            ssl.text("Subject", &cert.subject);
            ssl.text("Issuer", &cert.issuer);
            let valid = if cert.is_valid {
                self.success("Valid")
            } else {
                self.error("Invalid")
            };
            ssl.kv("Status", valid);
            if !cert.hostname_verified {
                let warning = self.error("WARNING: certificate hostname not verified");
                ssl.push(format!("    {warning}"));
            }
            ssl.date("Valid From", Some(cert.valid_from));
            ssl.kv(
                "Expires",
                self.format_expiry_status(cert.valid_until, cert.days_until_expiry),
            );
        } else {
            // The "may not be configured" guess is only for a probe that
            // recorded no cause; a timeout or a refused handshake says so.
            let reason = match status_check_error(response, "ssl") {
                Some(cause) => check_failed(Some(sanitize_line(cause))),
                None => "Not available (HTTPS may not be configured)".to_string(),
            };
            rows.blank();
            rows.kv("SSL Certificate", self.warning(&reason));
        }

        // CAA policy (issuance-time authorization for certificate authorities)
        if let Some(ref caa) = response.caa {
            rows.extend(self.render_caa_block(caa, "  "));
        }

        // Domain Expiration
        if let Some(ref expiry) = response.domain_expiration {
            let mut registration = rows.section("Domain Registration");
            registration.opt("Registrar", &expiry.registrar);
            registration.kv(
                "Expires",
                self.format_expiry_status(expiry.expiration_date, expiry.days_until_expiry),
            );
        }

        // DNS Resolution
        if let Some(ref dns) = response.dns_resolution {
            let mut resolution = rows.section("DNS Resolution");
            if dns.resolves {
                resolution.push(format!("    {}", self.success("✓ Resolving")));
            } else {
                resolution.push(format!("    {}", self.error("✗ Domain does not resolve")));
            }
            if let Some(ref cname) = dns.cname_target {
                let target = self.success(&sanitize_line(cname));
                resolution.push(format!(
                    "    {}: Aliases to {}",
                    self.label("CNAME"),
                    target
                ));
            }
            for (label, values) in [
                ("IPv4 (A)", &dns.a_records),
                ("IPv6 (AAAA)", &dns.aaaa_records),
                ("Nameservers", &dns.nameservers),
            ] {
                if !values.is_empty() {
                    resolution.push(format!("    {}:", self.label(label)));
                    for value in values {
                        resolution.push(format!("      • {}", self.value(&sanitize_line(value))));
                    }
                }
            }
        } else {
            rows.blank();
            let failed = check_failed(status_check_error(response, "dns").map(sanitize_line));
            rows.kv("DNS Resolution", self.warning(&failed));
        }

        // CAA note sits at the very bottom of the whole status output,
        // un-indented, with a blank separator line.
        if let Some(ref caa) = response.caa {
            self.push_caa_note_footer(&mut output, caa);
        }

        output.join("\n")
    }

    pub(super) fn format_ssl(&self, report: &crate::ssl::SslReport) -> String {
        let mut output =
            vec![self.header(&format!("SSL Report: {}", sanitize_line(&report.domain)))];
        let mut rows = self.rows(&mut output, "  ");
        let yes_no = |ok: bool| {
            if ok {
                self.success("yes")
            } else {
                self.error("no")
            }
        };
        rows.kv("Valid", yes_no(report.is_valid));
        rows.kv("Hostname Match", yes_no(report.hostname_verified));
        rows.kv(
            "Days Until Expiry",
            self.expiry_countdown(report.days_until_expiry),
        );

        if !report.warnings.is_empty() {
            rows.push(format!("  {}:", self.label("Warnings")));
            for w in &report.warnings {
                let message = sanitize_line(&w.message);
                let rendered = match w.severity {
                    crate::ssl::CertWarningSeverity::Critical => self.error(&message),
                    crate::ssl::CertWarningSeverity::Warning => self.warning(&message),
                };
                rows.push(format!("    {} {}", self.error("⚠"), rendered));
            }
        }

        rows.opt("Protocol", &report.protocol_version);
        if let Some(summary) = report.legacy_tls.summary() {
            let summary = if report.legacy_tls.accepted().is_empty() {
                self.success(&summary)
            } else {
                self.error(&summary)
            };
            rows.kv("Legacy TLS", summary);
        }
        if let Some(summary) = report.weak_cipher.summary() {
            let summary = sanitize_line(&summary);
            let summary = if report.weak_cipher.accepted == Some(true) {
                self.error(&summary)
            } else {
                self.success(&summary)
            };
            rows.kv("Weak ciphers", summary);
        }
        rows.kv(
            "OCSP stapling",
            self.value(if report.ocsp_stapled { "yes" } else { "no" }),
        );
        if !report.san_names.is_empty() {
            let sans: Vec<String> = report.san_names.iter().map(|s| sanitize_line(s)).collect();
            rows.kv("SANs", self.value(&sans.join(", ")));
        }

        if !report.chain.is_empty() {
            rows.blank();
            rows.push(format!("  {}:", self.label("Certificate Chain")));
            for (i, cert) in report.chain.iter().enumerate() {
                rows.push(format!(
                    "    [{}] {}",
                    i,
                    self.value(&sanitize_line(&cert.subject))
                ));
                let mut detail = rows.at("        ");
                detail.text("Issuer", &cert.issuer);
                detail.opt("Algorithm", &cert.signature_algorithm);
                if let Some(ref key_type) = cert.key_type {
                    let key_type = sanitize_line(key_type);
                    let key = match cert.key_bits {
                        Some(bits) => format!("{key_type} ({bits} bits)"),
                        None => key_type,
                    };
                    detail.kv("Key", self.value(&key));
                }
                detail.kv(
                    "Validity",
                    format!(
                        "{} to {}",
                        self.value(&crate::dates::ymd(cert.valid_from)),
                        self.value(&crate::dates::ymd(cert.valid_until))
                    ),
                );
            }
        }

        if let Some(ref caa) = report.caa {
            rows.extend(self.render_caa_block(caa, "  "));
            self.push_caa_note_footer(&mut output, caa);
        }

        output.join("\n")
    }
}

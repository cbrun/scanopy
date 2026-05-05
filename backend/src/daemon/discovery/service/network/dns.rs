use std::net::IpAddr;
use std::time::Duration;

use anyhow::Error;
use tokio::time::timeout;

use super::NetworkScan;

impl NetworkScan {
    pub(super) async fn get_hostname_for_ip(&self, ip: IpAddr) -> Result<Option<String>, Error> {
        let hostname = match timeout(Duration::from_millis(2000), async {
            tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip)).await?
        })
        .await
        {
            Ok(Ok(hostname)) => hostname,
            _ => {
                tracing::trace!(%ip, "No reverse DNS hostname found");
                return Ok(None);
            }
        };

        let Some(hostname) = normalize_hostname(&hostname) else {
            tracing::trace!(%ip, ptr_hostname = %hostname, "Ignoring unusable reverse DNS hostname");
            return Ok(None);
        };

        let hostname_for_lookup = hostname.clone();
        match timeout(Duration::from_millis(2000), async move {
            tokio::task::spawn_blocking(move || dns_lookup::lookup_host(&hostname_for_lookup))
                .await?
        })
        .await
        {
            Ok(Ok(addrs)) => {
                if hostname_resolves_to_ip(addrs, ip) {
                    tracing::debug!(%ip, %hostname, "Using forward-confirmed reverse DNS hostname");
                    Ok(Some(hostname))
                } else {
                    tracing::trace!(%ip, %hostname, "Ignoring reverse DNS hostname that does not resolve back to IP");
                    Ok(None)
                }
            }
            _ => {
                tracing::trace!(%ip, %hostname, "Could not forward-confirm reverse DNS hostname");
                Ok(None)
            }
        }
    }
}

fn normalize_hostname(hostname: &str) -> Option<String> {
    let hostname = hostname.trim().trim_end_matches('.').to_lowercase();
    if hostname.is_empty() || hostname.parse::<IpAddr>().is_ok() || !hostname.contains('.') {
        return None;
    }

    Some(hostname)
}

fn hostname_resolves_to_ip(addrs: impl IntoIterator<Item = IpAddr>, ip: IpAddr) -> bool {
    addrs.into_iter().any(|addr| addr == ip)
}

#[cfg(test)]
mod tests {
    use super::normalize_hostname;

    #[test]
    fn normalizes_fqdn_trailing_dot() {
        assert_eq!(
            normalize_hostname("Jenkins.Example.Local."),
            Some("jenkins.example.local".to_string())
        );
    }

    #[test]
    fn rejects_empty_hostname() {
        assert_eq!(normalize_hostname("   "), None);
    }

    #[test]
    fn rejects_ip_like_hostname() {
        assert_eq!(normalize_hostname("192.168.29.11"), None);
    }

    #[test]
    fn rejects_single_label_hostname() {
        assert_eq!(normalize_hostname("jenkins"), None);
    }

    #[test]
    fn accepts_forward_confirmed_hostname() {
        let ip = "192.168.30.9".parse().unwrap();
        let addrs = vec!["192.168.30.9".parse().unwrap()];

        assert!(super::hostname_resolves_to_ip(addrs, ip));
    }

    #[test]
    fn rejects_hostname_resolving_elsewhere() {
        let ip = "192.168.30.9".parse().unwrap();
        let addrs = vec!["192.168.30.10".parse().unwrap()];

        assert!(!super::hostname_resolves_to_ip(addrs, ip));
    }
}

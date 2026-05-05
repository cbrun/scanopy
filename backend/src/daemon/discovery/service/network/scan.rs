use super::arp::{self, ArpScanResult};
use crate::daemon::discovery::integration::IntegrationRegistry;
use crate::daemon::discovery::service::ops::DiscoveryOps;
use crate::daemon::discovery::types::base::DiscoveryCriticalError;
use crate::daemon::utils::base::{DaemonUtils, PlatformDaemonUtils};
use crate::daemon::utils::scanner::{
    EndpointScanOptions, ScanConcurrencyController, can_arp_scan, scan_endpoints, scan_tcp_ports,
    scan_udp_ports,
};
use crate::server::credentials::r#impl::mapping::CredentialQueryPayloadDiscriminants;
use crate::server::discovery::r#impl::scan_settings::defaults;
use crate::server::ip_addresses::r#impl::base::{IPAddress, IPAddressBase};
use crate::server::ports::r#impl::base::PortType;
use crate::server::services::r#impl::base::{Service, ServiceMatchBaselineParams};
use crate::server::shared::types::entities::EntitySource;
use crate::server::{
    daemons::r#impl::base::DaemonMode,
    hosts::r#impl::{
        api::{DiscoveryHostRequest, HostResponse},
        base::{Host, HostBase},
    },
    subnets::r#impl::base::Subnet,
};
use anyhow::Error;
use cidr::IpCidr;
use futures::StreamExt;
use mac_address::MacAddress;
use pnet::datalink;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::{net::IpAddr, sync::Arc};
use tokio::sync::mpsc as tokio_mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    DeepScanParams, DiscoveredHostData, FULL_SCAN_COST_CS, LATE_ARRIVAL_GRACE_PERIOD,
    LIGHT_SCAN_COST_CS, MAX_DISCOVERY_DURATION, MAX_PROGRESS_REPORT_INTERVAL, NetworkScan,
    PROGRESS_ARP_PHASE, PROGRESS_DEEP_SCAN_PHASE, PROGRESS_GRACE_PHASE,
};

impl NetworkScan {
    pub async fn scan_and_process_hosts(
        &self,
        subnets: Vec<Subnet>,
        cancel: CancellationToken,
        ops: &DiscoveryOps,
        utils: &PlatformDaemonUtils,
    ) -> Result<Vec<(IpAddr, Host, DiscoveredHostData)>, Error> {
        let session = ops.get_session().await?;

        let interface_filter = ops.config_store.get_interfaces().await?;
        let (_, _, subnet_cidr_to_mac) = utils
            .get_own_interfaces(
                ops.discovery_type.clone(),
                session.info.daemon_id,
                session.info.network_id,
                &interface_filter,
            )
            .await?;

        // Filter out loopback subnets — they are not scannable
        let subnets: Vec<Subnet> = subnets
            .into_iter()
            .filter(|s| !s.base.subnet_type.is_loopback())
            .collect();

        // Get scan settings from discovery request, falling back to defaults
        let use_npcap = self.scan_settings.use_npcap_arp;
        let arp_retries = self
            .scan_settings
            .arp_retries
            .unwrap_or(defaults::arp_retries());
        let arp_rate_pps = self
            .scan_settings
            .arp_rate_pps
            .unwrap_or(defaults::arp_rate_pps());
        let scan_rate_pps = self
            .scan_settings
            .scan_rate_pps
            .unwrap_or(defaults::scan_rate_pps());
        let port_scan_batch_size = self
            .scan_settings
            .port_scan_batch_size
            .unwrap_or(defaults::port_scan_batch_size())
            .clamp(16, 1000);

        // Check ARP capability once before partitioning
        let arp_available = can_arp_scan(use_npcap);

        // Keep a copy of all subnets for integration context (Docker needs physical LAN subnets)
        let all_subnets = subnets.clone();

        // Partition subnets (not IPs) into interfaced vs non-interfaced.
        // IPs are generated per-subnet at point of use to avoid allocating a
        // single Vec with every IP across all subnets (which OOMs on bogus CIDRs).
        let (interfaced_subnets, non_interfaced_subnets): (Vec<_>, Vec<_>) = if arp_available {
            subnets.into_iter().partition(|s: &Subnet| {
                subnet_cidr_to_mac
                    .get(&s.base.cidr)
                    .and_then(|m| *m)
                    .is_some()
            })
        } else {
            (Vec::new(), subnets)
        };

        // Compute IP counts from prefix lengths without materializing all IPs
        let count_ips = |subnets: &[Subnet]| -> u64 {
            subnets
                .iter()
                .map(|s| 1u64 << (32 - s.base.cidr.network_length() as u64))
                .sum()
        };
        let interfaced_ip_count = count_ips(&interfaced_subnets);
        let non_interfaced_ip_count = count_ips(&non_interfaced_subnets);
        let total_ips = interfaced_ip_count + non_interfaced_ip_count;

        // Calculate estimated ARP duration for progress reporting
        let arp_target_count = interfaced_ip_count;
        let total_rounds = 1 + arp_retries as u64;
        let send_time_per_round_secs = arp_target_count / arp_rate_pps.max(1) as u64;
        let estimated_arp_duration = Duration::from_secs(
            total_rounds * (send_time_per_round_secs + arp::ROUND_WAIT.as_secs())
                + arp::POST_SCAN_RECEIVE.as_secs(),
        );
        let pipeline_start = Instant::now();

        tracing::info!(
            total_ips,
            interfaced_ips = interfaced_ip_count,
            non_interfaced_ips = non_interfaced_ip_count,
            estimated_arp_secs = estimated_arp_duration.as_secs(),
            arp_method = if cfg!(target_family = "windows") && !use_npcap {
                "SendARP"
            } else {
                "Broadcast"
            },
            "Starting continuous discovery pipeline"
        );

        ops.report_progress(0).await?;

        let arp_subnet_count = interfaced_subnets.len();

        // Use the port batch size from the coordinated calculation
        let effective_batch_size = port_scan_batch_size;

        // Calculate deep scan concurrency based on FDs available after ARP
        let mut deep_scan_concurrency =
            utils.get_optimal_deep_scan_concurrency(effective_batch_size, arp_subnet_count)?;

        // Create shared concurrency controller for graceful degradation
        let scan_controller = ScanConcurrencyController::new(effective_batch_size);

        let gateway_ips = utils.get_own_routing_table_gateway_ips().await?;

        // Create async channel for discovered hosts
        // Buffer size allows ARP to run ahead while deep scanning catches up
        let (host_tx, mut host_rx) =
            tokio_mpsc::channel::<(IpAddr, Subnet, Option<MacAddress>)>(256);

        // Start ARP scanning for interfaced subnets — build target IPs per-subnet.
        // ARP needs all targets upfront (multi-round retries), so a Vec is required.
        // Cap per-subnet based on the configurable arp_scan_cutoff prefix.
        let arp_cutoff = self
            .scan_settings
            .arp_scan_cutoff
            .unwrap_or(defaults::arp_scan_cutoff());
        let max_arp_targets: usize = 1usize << (32 - arp_cutoff as u32);

        if !interfaced_subnets.is_empty() {
            let mut subnet_to_ips: HashMap<IpCidr, (Subnet, Vec<std::net::Ipv4Addr>)> =
                HashMap::new();
            for subnet in &interfaced_subnets {
                let entry = subnet_to_ips
                    .entry(subnet.base.cidr)
                    .or_insert_with(|| (subnet.clone(), Vec::new()));
                for addr in subnet.base.cidr.iter().map(|a| a.address()) {
                    if let IpAddr::V4(ipv4) = addr {
                        entry.1.push(ipv4);
                        if entry.1.len() >= max_arp_targets {
                            tracing::warn!(
                                cidr = %subnet.base.cidr,
                                cutoff = format!("/{}", arp_cutoff),
                                max_ips = max_arp_targets,
                                "ARP target list truncated to /{} cutoff",
                                arp_cutoff
                            );
                            break;
                        }
                    }
                }
            }

            let actual_arp_targets: usize = subnet_to_ips.values().map(|(_, ips)| ips.len()).sum();
            tracing::info!(
                subnets = subnet_to_ips.len(),
                total_ips = actual_arp_targets,
                arp_retries,
                arp_rate_pps,
                cidrs = ?subnet_to_ips.keys().map(|c| c.to_string()).collect::<Vec<_>>(),
                "Starting ARP discovery"
            );

            // Start ARP scan for each subnet and forward results to async channel
            for (cidr, (subnet, target_ips)) in subnet_to_ips {
                if cancel.is_cancelled() {
                    return Err(Error::msg("Discovery session was cancelled"));
                }

                let subnet_mac = subnet_cidr_to_mac.get(&cidr).and_then(|m| *m);

                let Some(source_mac) = subnet_mac else {
                    tracing::warn!(cidr = %cidr, "No MAC address found for subnet, skipping ARP scan");
                    continue;
                };

                // Find the network interface for this subnet
                // Match by both MAC and having an IP in the target subnet to handle
                // bridge setups where physical and bridge interfaces share the same MAC
                let pnet_source_mac = pnet::util::MacAddr::from(source_mac.bytes());
                let interface = datalink::interfaces().into_iter().find(|iface| {
                    iface.mac.unwrap_or_default() == pnet_source_mac
                        && iface.ips.iter().any(|ip| cidr.contains(&ip.ip()))
                });

                let Some(interface) = interface else {
                    tracing::warn!(mac = %source_mac, "No interface found for MAC, skipping ARP scan");
                    continue;
                };

                // Get an IPv4 address from this interface (prefer one on the target subnet)
                let source_ipv4 = interface
                    .ips
                    .iter()
                    .filter_map(|ip_net| match ip_net.ip() {
                        IpAddr::V4(ip) => Some(ip),
                        IpAddr::V6(_) => None,
                    })
                    .find(|ip| cidr.contains(&IpAddr::V4(*ip)))
                    .or_else(|| {
                        interface.ips.iter().find_map(|ip_net| match ip_net.ip() {
                            IpAddr::V4(ip) => Some(ip),
                            IpAddr::V6(_) => None,
                        })
                    });

                let Some(source_ipv4) = source_ipv4 else {
                    tracing::warn!(
                        interface = %interface.name,
                        cidr = %cidr,
                        "No IPv4 address found on interface, skipping ARP scan"
                    );
                    continue;
                };

                let target_count = target_ips.len();
                tracing::debug!(
                    cidr = %cidr,
                    interface = %interface.name,
                    source_ip = %source_ipv4,
                    source_mac = %source_mac,
                    targets = target_count,
                    arp_rate_pps,
                    "Starting ARP scan"
                );

                match arp::scan_subnet(
                    &interface,
                    source_ipv4,
                    source_mac,
                    target_ips,
                    use_npcap,
                    arp_retries,
                    arp_rate_pps,
                ) {
                    Ok(arp_rx) => {
                        // Spawn a task to forward ARP results to the async channel
                        // Use spawn_blocking since std::sync::mpsc::recv_timeout is blocking
                        let host_tx = host_tx.clone();
                        let subnet = subnet.clone();

                        // Use a background thread for the blocking recv, forward via channel.
                        // Hard timeout prevents infinite hangs if the ARP receiver thread
                        // gets stuck (e.g., on bridge ip_addresses with continuous traffic).
                        std::thread::spawn(move || {
                            let forwarder_start = Instant::now();
                            let forwarder_timeout = Duration::from_secs(600); // 10 minutes
                            let mut forwarded = 0u64;
                            loop {
                                if forwarder_start.elapsed() >= forwarder_timeout {
                                    tracing::warn!(
                                        cidr = %cidr,
                                        forwarded,
                                        elapsed_secs = forwarder_start.elapsed().as_secs(),
                                        "ARP forwarder hit timeout, forcing exit"
                                    );
                                    break;
                                }

                                match arp_rx.recv_timeout(Duration::from_millis(100)) {
                                    Ok(ArpScanResult { ip, mac }) => {
                                        // Use blocking_send since we're in a std thread
                                        if host_tx
                                            .blocking_send((
                                                IpAddr::V4(ip),
                                                subnet.clone(),
                                                Some(mac),
                                            ))
                                            .is_err()
                                        {
                                            // Receiver dropped, stop forwarding
                                            break;
                                        }
                                        forwarded += 1;
                                    }
                                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                                }
                            }
                            tracing::debug!(
                                cidr = %cidr,
                                forwarded,
                                "ARP forwarder completed"
                            );
                        });
                    }
                    Err(e) => {
                        if DiscoveryCriticalError::is_critical_error(e.to_string()) {
                            tracing::error!(cidr = %cidr, error = %e, "Critical error starting ARP scan");
                        } else {
                            tracing::warn!(cidr = %cidr, error = %e, "ARP scan failed to start");
                        }
                    }
                }
            }
        }

        // Send all non-interfaced IPs directly to deep scanner (no discovery phase).
        // Key insight: ARP filters to responsive hosts before expensive port scanning.
        // For non-interfaced subnets where ARP isn't possible, just deep scan all IPs
        // directly - we're going to port scan them anyway.
        if !non_interfaced_subnets.is_empty() {
            tracing::info!(
                count = non_interfaced_ip_count,
                "Queuing non-interfaced IPs for deep scan (no ARP available)"
            );

            // Stream IPs directly from CIDR iterators — zero allocation.
            // Each IP is generated on-the-fly and sent through the channel.
            let host_tx = host_tx.clone();
            tokio::spawn(async move {
                for subnet in non_interfaced_subnets {
                    for addr in subnet.base.cidr.iter().map(|a| a.address()) {
                        if host_tx.send((addr, subnet.clone(), None)).await.is_err() {
                            return; // Receiver dropped
                        }
                    }
                }
            });
        }

        // Drop our copy of the sender so the channel closes when all forwarders are done
        drop(host_tx);

        // =============================================================
        // CONTINUOUS PIPELINE: Deep scan hosts as they arrive
        // =============================================================
        tracing::info!(
            deep_scan_concurrency,
            grace_period_secs = LATE_ARRIVAL_GRACE_PERIOD.as_secs(),
            "Deep scanning hosts as they are discovered"
        );

        let hosts_discovered = Arc::new(AtomicUsize::new(0));
        let hosts_scanned = Arc::new(AtomicUsize::new(0));
        let last_activity = Arc::new(std::sync::Mutex::new(Instant::now()));
        let mut results: Vec<(IpAddr, Host, DiscoveredHostData)> = Vec::new();

        // Batch-level progress tracking for smoother UX
        // TCP port scanning is the bulk of deep scan work
        let is_full_scan = self.scan_settings.is_full_scan;
        let scan_port_count = if is_full_scan {
            65535_usize
        } else {
            self.light_scan_ports.len()
        };
        let batches_per_host = scan_port_count.div_ceil(effective_batch_size);
        let scan_cost_cs = if is_full_scan {
            FULL_SCAN_COST_CS
        } else {
            LIGHT_SCAN_COST_CS
        };
        let total_cost = Arc::new(AtomicUsize::new(0));
        let completed_cost = Arc::new(AtomicUsize::new(0));

        // Collect hosts into a stream and process with concurrency limit
        // Use trait objects to allow spawning from different code paths
        #[allow(clippy::type_complexity)]
        let mut pending_scans: futures::stream::FuturesUnordered<
            std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Option<(IpAddr, Host, DiscoveredHostData)>>
                        + Send,
                >,
            >,
        > = futures::stream::FuturesUnordered::new();
        let mut channel_closed = false;
        let mut last_progress_report = 0u8;
        let mut last_progress_time = Instant::now();
        let mut deep_scan_started_at: Option<Instant> = None;

        // Buffer for hosts waiting to be scanned when at concurrency limit
        let mut pending_hosts: Vec<(IpAddr, Subnet, Option<MacAddress>)> = Vec::new();

        // Use interval instead of sleep - interval persists across select iterations
        // whereas sleep creates a new future each time and gets dropped when other branches fire
        let mut progress_ticker = tokio::time::interval(Duration::from_secs(1));

        // Helper to calculate phase-weighted progress
        // Note: counters passed by value to avoid borrowing issues in closure
        let calculate_progress = |channel_closed: bool,
                                  has_pending_scans: bool,
                                  grace_elapsed: Duration,
                                  total_cost_val: usize,
                                  completed_cost_val: usize,
                                  hosts_discovered_val: usize,
                                  hosts_scanned_val: usize|
         -> u8 {
            if !channel_closed {
                // ARP phase (0-30%): Based on elapsed time vs estimated duration
                let arp_elapsed = pipeline_start.elapsed();
                let arp_progress = if estimated_arp_duration.as_secs() > 0 {
                    (arp_elapsed.as_secs_f64() / estimated_arp_duration.as_secs_f64()).min(1.0)
                } else {
                    1.0
                };
                (arp_progress * PROGRESS_ARP_PHASE as f64) as u8
            } else if total_cost_val > 0
                && (completed_cost_val < total_cost_val || has_pending_scans)
            {
                // Deep scan phase (30-95%): Based on batch completion ratio for smooth progress
                let scan_progress = completed_cost_val as f64 / total_cost_val as f64;
                PROGRESS_ARP_PHASE + (scan_progress * PROGRESS_DEEP_SCAN_PHASE as f64) as u8
            } else if has_pending_scans && total_cost_val == 0 && hosts_discovered_val > 0 {
                // Channel closed but no batch info yet - use host-level progress
                // to avoid getting stuck at 30% when batches haven't been registered
                let host_progress =
                    (hosts_scanned_val as f64 / hosts_discovered_val as f64).min(1.0);
                PROGRESS_ARP_PHASE + (host_progress * PROGRESS_DEEP_SCAN_PHASE as f64) as u8
            } else if has_pending_scans {
                // Deep scan with no batch info yet - show minimal progress
                PROGRESS_ARP_PHASE
            } else {
                // Grace period phase (95-100%): Based on grace period elapsed
                let grace_progress = (grace_elapsed.as_secs_f64()
                    / LATE_ARRIVAL_GRACE_PERIOD.as_secs_f64())
                .min(1.0);
                PROGRESS_ARP_PHASE
                    + PROGRESS_DEEP_SCAN_PHASE
                    + (grace_progress * PROGRESS_GRACE_PHASE as f64) as u8
            }
        };

        let mut early_reported_hosts: HashMap<
            IpAddr,
            tokio::task::JoinHandle<Result<Uuid, Error>>,
        > = HashMap::new();

        loop {
            tokio::select! {
                // Try to receive new hosts from the channel
                host = host_rx.recv(), if !channel_closed => {
                    match host {
                        Some((ip, subnet, mac)) => {
                            // Only count ARP-confirmed hosts immediately.
                            // Non-interfaced hosts are counted after responsiveness
                            // check passes in deep_scan_host().
                            if mac.is_some() {
                                hosts_discovered.fetch_add(1, Ordering::Relaxed);
                            }
                            *last_activity.lock().unwrap() = Instant::now();

                            // Early-report a minimal host so the UI shows it immediately.
                            // Only for interfaced hosts (mac.is_some()) — they're confirmed
                            // responsive via ARP. Non-interfaced hosts must pass the TCP
                            // responsiveness check in deep_scan_host() first.
                            if mac.is_some()
                                && let std::collections::hash_map::Entry::Vacant(e) = early_reported_hosts.entry(ip)
                            {
                                let early_subnet = subnet.clone();
                                let early_cancel = cancel.clone();
                                let early_entity_buffer = ops.entity_buffer.clone();
                                let early_config_store = ops.config_store.clone();
                                let early_api_client = ops.api_client.clone();
                                let early_handle = tokio::spawn(async move {
                                    let host = Host::new(HostBase {
                                        name: ip.to_string(),
                                        network_id: early_subnet.base.network_id,
                                        source: EntitySource::Discovery { metadata: vec![] },
                                        ..Default::default()
                                    });
                                    let host_id = host.id;
                                    let ip_address = IPAddress::new(IPAddressBase {
                                        network_id: early_subnet.base.network_id,
                                        host_id: Uuid::nil(),
                                        name: None,
                                        subnet_id: early_subnet.id,
                                        ip_address: ip,
                                        mac_address: mac,
                                        position: 0,
                                    });
                                    let request = DiscoveryHostRequest {
                                        host,
                                        ip_addresses: vec![ip_address],
                                        ports: vec![],
                                        services: vec![],
                                        interfaces: vec![],
                                        subnets: vec![],
                                    };
                                    early_entity_buffer.push_host(request.clone()).await;
                                    let mode = early_config_store.get_mode().await?;
                                    match mode {
                                        DaemonMode::DaemonPoll => {
                                            let _response: HostResponse = early_api_client
                                                .post("/api/v1/hosts/discovery", &request, "Failed to create early host")
                                                .await?;
                                            Ok(host_id)
                                        }
                                        DaemonMode::ServerPoll => {
                                            let _actual = early_entity_buffer
                                                .await_host(&host_id, Duration::from_secs(120), &early_cancel)
                                                .await
                                                .ok_or_else(|| anyhow::anyhow!("Timeout waiting for early host creation"))?;
                                            Ok(host_id)
                                        }
                                    }
                                });
                                e.insert(early_handle);
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }

                            // Spawn deep scan if under concurrency limit, otherwise buffer
                            if pending_scans.len() < deep_scan_concurrency {
                                let cancel = cancel.clone();
                                let gateway_ips = gateway_ips.clone();
                                let hosts_scanned = hosts_scanned.clone();
                                let last_activity = last_activity.clone();
                                let completed_cost = completed_cost.clone();
                                let total_cost = total_cost.clone();
                                let hosts_discovered = hosts_discovered.clone();
                                let scan_controller = scan_controller.clone();

                                // Only count batches for hosts with MAC (known responsive from ARP).
                                // Non-interfaced hosts will have batches counted AFTER responsiveness check.
                                if mac.is_some() {
                                    let integration_cost = self.compute_integration_cost_for_ip(ip);
                                    total_cost.fetch_add(scan_cost_cs + integration_cost, Ordering::Relaxed);
                                }
                                let probe_raw_socket_ports = self.scan_settings.probe_raw_socket_ports;
                                let light_scan_ports = self.light_scan_ports.clone();
                                let all_subnets_ref = all_subnets.clone();
                                let early_host_handle = early_reported_hosts.remove(&ip);
                                pending_scans.push(Box::pin(async move {
                                    let early_host_id = match early_host_handle {
                                        Some(handle) => match handle.await {
                                            Ok(Ok(id)) => id,
                                            _ => Uuid::new_v4(),
                                        },
                                        None => Uuid::new_v4(),
                                    };

                                    let result = self
                                        .deep_scan_host(DeepScanParams {
                                            ip,
                                            subnet: &subnet,
                                            mac,
                                            cancel,
                                            scan_rate_pps,
                                            port_scan_batch_size: effective_batch_size,
                                            gateway_ips: &gateway_ips,
                                            completed_cost: Some(&completed_cost),
                                            total_cost: Some(&total_cost),
                                            hosts_discovered: Some(&hosts_discovered),
                                            batches_per_host,
                                            scan_cost_cs,
                                            scan_controller,
                                            probe_raw_socket_ports,
                                            early_host_id,
                                            is_full_scan,
                                            light_scan_ports: &light_scan_ports,
                                            credential_mappings: &self.credential_mappings,
                                            created_subnets: all_subnets_ref,
                                        }, ops, utils)
                                        .await;

                                    hosts_scanned.fetch_add(1, Ordering::Relaxed);
                                    *last_activity.lock().unwrap() = Instant::now();

                                    match result {
                                        Ok(Some(host)) => Some(host),
                                        Ok(None) => None,
                                        Err(e) => {
                                            if DiscoveryCriticalError::is_critical_error(e.to_string()) {
                                                tracing::error!(ip = %ip, error = %e, "Critical error in deep scan");
                                            } else {
                                                tracing::warn!(ip = %ip, error = %e, "Deep scan failed");
                                            }
                                            None
                                        }
                                    }
                                }));
                            } else {
                                // Only count batches for hosts with MAC (known responsive from ARP).
                                // Non-interfaced hosts will have batches counted AFTER responsiveness check.
                                if mac.is_some() {
                                    let integration_cost = self.compute_integration_cost_for_ip(ip);
                                    total_cost.fetch_add(scan_cost_cs + integration_cost, Ordering::Relaxed);
                                }
                                pending_hosts.push((ip, subnet, mac));
                            }
                        }
                        None => {
                            channel_closed = true;

                            tracing::info!(
                                hosts_discovered = hosts_discovered.load(Ordering::Relaxed),
                                pending_scans = pending_scans.len(),
                                pending_hosts = pending_hosts.len(),
                                total_cost = total_cost.load(Ordering::Relaxed),
                                completed_cost = completed_cost.load(Ordering::Relaxed),
                                elapsed_secs = pipeline_start.elapsed().as_secs(),
                                "Host discovery channel closed, transitioning to deep scan phase"
                            );

                            // ARP complete - recalculate concurrency without ARP FD reservation
                            // Those FDs (2 per subnet) are now available for deep scanning
                            if let Ok(new_concurrency) = utils.get_optimal_deep_scan_concurrency(
                                effective_batch_size,
                                0, // No more ARP channels open
                            ) && new_concurrency > deep_scan_concurrency {
                                tracing::info!(
                                    old = deep_scan_concurrency,
                                    new = new_concurrency,
                                    "Increasing deep scan concurrency"
                                );
                                deep_scan_concurrency = new_concurrency;
                            }
                        }
                    }
                }

                // Collect completed deep scans and spawn buffered hosts
                Some(result) = pending_scans.next(), if !pending_scans.is_empty() => {
                    if let Some(host) = result {
                        results.push(host);
                    }

                    // Spawn next buffered host if available
                    // Note: batches only counted for MAC hosts when buffered; non-MAC hosts
                    // have batches counted in deep_scan_host after responsiveness check
                    if let Some((ip, subnet, mac)) = pending_hosts.pop() {
                        let cancel = cancel.clone();
                        let gateway_ips = gateway_ips.clone();
                        let hosts_scanned = hosts_scanned.clone();
                        let last_activity = last_activity.clone();
                        let completed_cost = completed_cost.clone();
                        let total_cost = total_cost.clone();
                        let hosts_discovered = hosts_discovered.clone();
                        let scan_controller = scan_controller.clone();
                        let probe_raw_socket_ports = self.scan_settings.probe_raw_socket_ports;
                        let light_scan_ports = self.light_scan_ports.clone();
                        let all_subnets_ref = all_subnets.clone();
                        let early_host_handle = early_reported_hosts.remove(&ip);

                        pending_scans.push(Box::pin(async move {
                            let early_host_id = match early_host_handle {
                                Some(handle) => match handle.await {
                                    Ok(Ok(id)) => id,
                                    _ => Uuid::new_v4(),
                                },
                                None => Uuid::new_v4(),
                            };

                            let result = self
                                .deep_scan_host(DeepScanParams {
                                    ip,
                                    subnet: &subnet,
                                    mac,
                                    cancel,
                                    scan_rate_pps,
                                    port_scan_batch_size: effective_batch_size,
                                    gateway_ips: &gateway_ips,
                                    completed_cost: Some(&completed_cost),
                                    total_cost: Some(&total_cost),
                                    hosts_discovered: Some(&hosts_discovered),
                                    batches_per_host,
                                    scan_cost_cs,
                                    scan_controller,
                                    probe_raw_socket_ports,
                                    early_host_id,
                                    is_full_scan,
                                    light_scan_ports: &light_scan_ports,
                                    credential_mappings: &self.credential_mappings,
                                    created_subnets: all_subnets_ref,
                                }, ops, utils)
                                .await;

                            hosts_scanned.fetch_add(1, Ordering::Relaxed);
                            *last_activity.lock().unwrap() = Instant::now();

                            match result {
                                Ok(Some(host)) => Some(host),
                                Ok(None) => None,
                                Err(e) => {
                                    if DiscoveryCriticalError::is_critical_error(e.to_string()) {
                                        tracing::error!(ip = %ip, error = %e, "Critical error in deep scan");
                                    } else {
                                        tracing::warn!(ip = %ip, error = %e, "Deep scan failed");
                                    }
                                    None
                                }
                            }
                        }));
                    }
                }

                // Periodic progress update and grace period check
                _ = progress_ticker.tick() => {
                    let has_pending = !pending_scans.is_empty() || !pending_hosts.is_empty();
                    let grace_elapsed = last_activity.lock().unwrap().elapsed();
                    let total_cost_val = total_cost.load(Ordering::Relaxed);
                    let completed_cost_val = completed_cost.load(Ordering::Relaxed);
                    let hosts_discovered_val = hosts_discovered.load(Ordering::Relaxed);
                    let hosts_scanned_val = hosts_scanned.load(Ordering::Relaxed);

                    // Calculate and report progress (only if changed)
                    let progress = calculate_progress(
                        channel_closed,
                        has_pending,
                        grace_elapsed,
                        total_cost_val,
                        completed_cost_val,
                        hosts_discovered_val,
                        hosts_scanned_val,
                    );

                    // Update estimation atomics on the session
                    if let Ok(session) = ops.get_session().await {
                        session.hosts_discovered.store(hosts_discovered_val as u32, Ordering::Relaxed);

                        if channel_closed && hosts_scanned_val > 0 {
                            // Host-based estimation: uses actual per-host completion time
                            // which includes TCP + endpoints + SNMP + host creation — the
                            // real bottleneck, not just TCP port scanning batches.
                            let started = deep_scan_started_at.get_or_insert(Instant::now());
                            let deep_scan_elapsed = started.elapsed();
                            let time_per_host = deep_scan_elapsed.as_secs_f64() / hosts_scanned_val as f64;
                            let remaining_hosts = hosts_discovered_val.saturating_sub(hosts_scanned_val);
                            let remaining_secs = (remaining_hosts as f64 * time_per_host) as u32
                                + LATE_ARRIVAL_GRACE_PERIOD.as_secs() as u32;
                            session.estimated_remaining_secs.store(remaining_secs, Ordering::Relaxed);
                        } else if completed_cost_val > 0 {
                            // ARP phase still active — fall back to cost-based estimation
                            let started = deep_scan_started_at.get_or_insert(Instant::now());
                            let deep_scan_elapsed = started.elapsed();
                            let time_per_cost_unit = deep_scan_elapsed.as_secs_f64() / completed_cost_val as f64;
                            let remaining_cost = total_cost_val.saturating_sub(completed_cost_val);
                            let remaining_secs = (remaining_cost as f64 * time_per_cost_unit * 1.2) as u32
                                + LATE_ARRIVAL_GRACE_PERIOD.as_secs() as u32;
                            session.estimated_remaining_secs.store(remaining_secs, Ordering::Relaxed);
                        }
                    }

                    // Report progress if it changed OR if enough time has passed (heartbeat)
                    let time_since_last_report = last_progress_time.elapsed();
                    if progress != last_progress_report || time_since_last_report >= MAX_PROGRESS_REPORT_INTERVAL {
                        last_progress_report = progress;
                        last_progress_time = Instant::now();
                        let _ = ops.report_progress(progress.min(99)).await;
                    }

                    // Check grace period expiry
                    if channel_closed && !has_pending && grace_elapsed >= LATE_ARRIVAL_GRACE_PERIOD {
                            tracing::debug!(
                                elapsed_secs = grace_elapsed.as_secs(),
                                "Grace period expired, ending discovery"
                            );
                            break;
                    }
                }
            }

            // Check for cancellation
            if cancel.is_cancelled() {
                tracing::info!("Discovery cancelled by user");
                return Err(Error::msg("Discovery session was cancelled"));
            }

            // Global timeout safety net
            if pipeline_start.elapsed() >= MAX_DISCOVERY_DURATION {
                tracing::error!(
                    elapsed_secs = pipeline_start.elapsed().as_secs(),
                    hosts_discovered = hosts_discovered.load(Ordering::Relaxed),
                    hosts_scanned = hosts_scanned.load(Ordering::Relaxed),
                    pending_scans = pending_scans.len(),
                    pending_hosts = pending_hosts.len(),
                    channel_closed,
                    "Discovery hit global timeout, forcing completion"
                );
                break;
            }

            // Exit when channel closed, no pending scans/hosts, and grace period expired
            if channel_closed && pending_scans.is_empty() && pending_hosts.is_empty() {
                let elapsed = last_activity.lock().unwrap().elapsed();

                if elapsed >= LATE_ARRIVAL_GRACE_PERIOD {
                    break;
                }

                // Log status while waiting
                let discovered = hosts_discovered.load(Ordering::Relaxed);
                if discovered > 0 {
                    tracing::debug!(
                        discovered,
                        scanned = hosts_scanned.load(Ordering::Relaxed),
                        results = results.len(),
                        grace_remaining_secs = (LATE_ARRIVAL_GRACE_PERIOD - elapsed).as_secs(),
                        "Waiting for late arrivals"
                    );
                }
            }
        }

        ops.report_progress(100).await?;

        let discovered = hosts_discovered.load(Ordering::Relaxed);
        tracing::info!(
            hosts_discovered = discovered,
            hosts_scanned = hosts_scanned.load(Ordering::Relaxed),
            results = results.len(),
            elapsed_secs = pipeline_start.elapsed().as_secs(),
            "Discovery pipeline complete"
        );

        Ok(results)
    }

    async fn deep_scan_host(
        &self,
        params: DeepScanParams<'_>,
        ops: &DiscoveryOps,
        utils: &PlatformDaemonUtils,
    ) -> Result<Option<(IpAddr, Host, DiscoveredHostData)>, Error> {
        let DeepScanParams {
            ip,
            subnet,
            mac,
            cancel,
            scan_rate_pps,
            port_scan_batch_size,
            gateway_ips,
            completed_cost,
            total_cost,
            hosts_discovered,
            batches_per_host,
            scan_cost_cs,
            scan_controller,
            probe_raw_socket_ports,
            early_host_id,
            is_full_scan,
            light_scan_ports,
            credential_mappings,
            created_subnets,
        } = params;

        if cancel.is_cancelled() {
            return Err(Error::msg("Discovery was cancelled"));
        }

        // Use fixed batch size, limited by scan controller if FD exhaustion has occurred
        let effective_batch_size = port_scan_batch_size.min(scan_controller.batch_size());

        // For non-interfaced hosts (no MAC from ARP), check responsiveness first.
        // This avoids full 65k port scans on hosts that aren't online.
        let mut responsiveness_ports: HashSet<u16> = HashSet::new();
        if mac.is_none() {
            let discovery_ports: Vec<u16> = Service::all_discovery_ports()
                .iter()
                .filter(|p| p.is_tcp())
                .map(|p| p.number())
                .collect();

            tracing::debug!(
                ip = %ip,
                ports = discovery_ports.len(),
                "Checking responsiveness (non-interfaced host)"
            );

            let responsive_ports = scan_tcp_ports(
                ip,
                cancel.clone(),
                effective_batch_size,
                scan_rate_pps,
                discovery_ports,
                scan_controller.clone(),
            )
            .await?;

            if responsive_ports.is_empty() {
                tracing::debug!(ip = %ip, "Host unresponsive, skipping deep scan");
                return Ok(None);
            }

            // Host is responsive - NOW we count it in hosts_discovered and total_cost
            // This ensures only responsive hosts contribute to progress calculation
            if let Some(discovered) = hosts_discovered {
                discovered.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(total) = total_cost {
                // Compute integration cost from credential mappings for this IP
                let integration_cost_cs: usize = credential_mappings
                    .iter()
                    .filter_map(|m| {
                        let discriminant: CredentialQueryPayloadDiscriminants = m
                            .default_credential
                            .as_ref()
                            .map(|c| c.into())
                            .or_else(|| m.ip_overrides.first().map(|o| (&o.credential).into()))?;
                        let has_cred = m.ip_overrides.iter().any(|o| o.ip == ip)
                            || m.default_credential.is_some();
                        if has_cred {
                            let integration = IntegrationRegistry::get(discriminant);
                            Some(integration.estimated_seconds() as usize * 100)
                        } else {
                            None
                        }
                    })
                    .sum();
                total.fetch_add(scan_cost_cs + integration_cost_cs, Ordering::Relaxed);
            }

            tracing::debug!(
                ip = %ip,
                open_ports = responsive_ports.len(),
                "Host responsive, proceeding with deep scan"
            );

            // Track discovered ports so we don't re-scan them
            responsiveness_ports.extend(responsive_ports.iter().map(|(p, _)| p.number()));
        }

        let remaining_tcp_ports: Vec<u16> = if is_full_scan {
            (1..=65535)
                .filter(|p| !responsiveness_ports.contains(p))
                .collect()
        } else {
            // Light scan: only discovery ports + credential custom ports
            light_scan_ports
                .iter()
                .copied()
                .filter(|p| !responsiveness_ports.contains(p))
                .collect()
        };

        tracing::debug!(
            ip = %ip,
            is_full_scan,
            responsiveness_ports = responsiveness_ports.len(),
            remaining_ports = remaining_tcp_ports.len(),
            effective_batch_size,
            "Starting deep scan"
        );

        // Scan in batches with rate limiting and graceful degradation
        let mut all_tcp_ports = Vec::new();
        for chunk in remaining_tcp_ports.chunks(effective_batch_size) {
            if cancel.is_cancelled() {
                return Err(Error::msg("Discovery was cancelled"));
            }

            let open_ports = scan_tcp_ports(
                ip,
                cancel.clone(),
                effective_batch_size,
                scan_rate_pps,
                chunk.to_vec(),
                scan_controller.clone(),
            )
            .await?;
            all_tcp_ports.extend(open_ports);

            // Update cost-based progress: each batch contributes a fraction of scan_cost_cs
            if let Some(counter) = completed_cost {
                let cost_per_batch = if batches_per_host > 0 {
                    scan_cost_cs / batches_per_host
                } else {
                    0
                };
                counter.fetch_add(cost_per_batch, Ordering::Relaxed);
            }
        }

        let use_https_ports: HashMap<u16, bool> = all_tcp_ports
            .iter()
            .map(|(p, h)| (p.number(), *h))
            .collect();
        let mut open_ports: Vec<PortType> = all_tcp_ports.iter().map(|(p, _)| *p).collect();

        // Merge responsiveness check discovered ports (for non-interfaced hosts)
        for port_num in responsiveness_ports {
            let port = PortType::new_tcp(port_num);
            if !open_ports.contains(&port) {
                open_ports.push(port);
            }
        }
        open_ports.sort_by_key(|p| (p.number(), p.protocol()));
        open_ports.dedup();

        // Non-credentialed UDP scanning (DNS, NTP, DHCP, BACnet).
        // SNMP probing is now handled by SnmpIntegration.probe() below.
        let udp_ports = scan_udp_ports(
            ip,
            cancel.clone(),
            effective_batch_size,
            scan_rate_pps,
            subnet.base.cidr,
            gateway_ips.to_vec(),
            &[], // No SNMP credentials — SNMP probing handled by integration
        )
        .await?;
        open_ports.extend(udp_ports);

        // Integration probes — each checks connectivity and returns a ClientProbe for service matching
        use crate::daemon::discovery::integration::dispatch;
        let probe_results =
            dispatch::probe_integrations(ip, credential_mappings, &open_ports, &cancel, utils)
                .await?;
        open_ports.extend(probe_results.additional_ports.iter());
        // Mark integration probe costs as completed
        if let Some(counter) = completed_cost {
            for discriminant in probe_results.working_credential_ids.keys() {
                let integration = IntegrationRegistry::get(*discriminant);
                counter.fetch_add(
                    integration.estimated_seconds() as usize * 100,
                    Ordering::Relaxed,
                );
            }
        }
        let client_responses = &probe_results.client_responses;

        // Endpoint scanning
        let mut ports_to_check = open_ports.clone();
        let endpoint_only_ports = Service::endpoint_only_ports();
        ports_to_check.extend(endpoint_only_ports);
        ports_to_check.sort_by_key(|p| (p.number(), p.protocol()));
        ports_to_check.dedup();

        let accept_invalid_certs = ops.config_store.get_accept_invalid_scan_certs().await?;

        // DNS hostname lookup (SNMP sysName fallback now handled by SnmpIntegration.execute())
        let hostname = self.get_hostname_for_ip(ip).await?;

        let endpoint_responses = scan_endpoints(
            ip,
            cancel.clone(),
            EndpointScanOptions {
                hostname: hostname.clone(),
                filter_ports: Some(ports_to_check),
                use_https_ports: Some(use_https_ports),
                batch_size: effective_batch_size,
                probe_raw_socket_ports,
                accept_invalid_certs,
            },
        )
        .await?;

        for endpoint_response in &endpoint_responses {
            let port = endpoint_response.endpoint.port_type;
            if !open_ports.contains(&port) {
                open_ports.push(port);
            }
        }

        open_ports.sort_by_key(|p| (p.number(), p.protocol()));
        open_ports.dedup();

        if cancel.is_cancelled() {
            return Err(Error::msg("Discovery was cancelled"));
        }

        tracing::info!(
            ip = %ip,
            open_ports = open_ports.len(),
            endpoints = endpoint_responses.len(),
            "Deep scan complete"
        );

        // MAC enrichment from SNMP ipAddrTable now handled by SnmpIntegration.execute()
        let ip_address = IPAddress::new(IPAddressBase {
            network_id: subnet.base.network_id,
            host_id: Uuid::nil(), // Placeholder - server will set correct host_id
            name: None,
            subnet_id: subnet.id,
            ip_address: ip,
            mac_address: mac,
            position: 0,
        });

        // Filter raw socket ports from service matching when probe_raw_socket_ports is off,
        // matching the same filtering applied in scan_endpoints() for endpoint probing.
        if !probe_raw_socket_ports {
            open_ports.retain(|p| !p.is_raw_socket());
        }

        if let Ok(Some(mut host_data)) = ops
            .build_host_from_scan(
                ServiceMatchBaselineParams {
                    subnet,
                    ip_address: &ip_address,
                    all_ports: &open_ports,
                    endpoint_responses: &endpoint_responses,
                    virtualization: &None,
                    client_responses,
                },
                hostname,
                self.host_naming_fallback,
            )
            .await
        {
            // Reuse the early-reported host ID so the server updates the existing record
            host_data.host.id = early_host_id;

            // Execute integrations whose probe succeeded and service matched
            let execute_params = dispatch::ExecuteParams {
                ip,
                cancel: &cancel,
                ops,
                utils,
                open_ports: &open_ports,
                endpoint_responses: &endpoint_responses,
                host_id: early_host_id,
                host_naming_fallback: self.host_naming_fallback,
                created_subnets: &created_subnets,
                scanning_subnet: Some(subnet),
                ip_address_id: Some(ip_address.id),
            };
            dispatch::execute_integrations(
                credential_mappings,
                &probe_results,
                &mut host_data,
                &execute_params,
            )
            .await
            .ok();

            // Extract final state from host_data
            let host = host_data.host;
            let ip_addresses = host_data.ip_addresses;
            let ports = host_data.ports;
            let services = host_data.services;
            let interfaces = host_data.interfaces;
            let subnets = host_data.subnets;

            let services_count = services.len();
            let if_entries_count = interfaces.len();
            let docker_services = services
                .iter()
                .filter(|s| s.base.virtualization.is_some())
                .count();
            if docker_services > 0 {
                tracing::info!(
                    ip = %ip,
                    total_services = services_count,
                    docker_container_services = docker_services,
                    ip_addresses = ip_addresses.len(),
                    "Creating host with container services from integration"
                );
            }

            if let Ok(host_response) = ops
                .create_host(
                    host,
                    ip_addresses,
                    ports,
                    services,
                    interfaces,
                    subnets,
                    &cancel,
                )
                .await
            {
                tracing::info!(
                    ip = %ip,
                    services = services_count,
                    interfaces = if_entries_count,
                    "Host created"
                );
                let host_data = DiscoveredHostData {
                    docker_service_id: host_response
                        .services
                        .iter()
                        .find(|s| s.base.service_definition.id() == "Docker")
                        .map(|s| s.id),
                    ip_addresses: host_response.ip_addresses.clone(),
                };
                return Ok(Some((ip, host_response.to_host(), host_data)));
            } else {
                tracing::warn!(ip = %ip, "Host creation failed");
            }
        } else {
            tracing::debug!(ip = %ip, "Host processing returned None");
        }

        Ok(None)
    }
}

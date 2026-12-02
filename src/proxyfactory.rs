// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::config;
use crate::identity::SecretManager;
use crate::state::{DemandProxyState, WorkloadInfo};
use crate::tls;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tracing::{debug, error};

use crate::dns;
use crate::drain::DrainWatcher;

use crate::proxy::connection_manager::ConnectionManager;
use crate::proxy::{DefaultSocketFactory, Proxy, inbound::Inbound};
use crate::proxy::{Error, LocalWorkloadInformation, Metrics};

// Proxy factory creates ztunnel proxies using a socket factory.
// this allows us to create our proxies the same way in regular mode and in inpod mode.
pub struct ProxyFactory {
    config: Arc<config::Config>,
    state: DemandProxyState,
    cert_manager: Arc<SecretManager>,
    proxy_metrics: Arc<Metrics>,
    dns_metrics: Option<Arc<dns::Metrics>>,
    drain: DrainWatcher,
    crl_manager: Option<Arc<tls::crl::CrlManager>>,
}

impl ProxyFactory {
    pub fn new(
        config: Arc<config::Config>,
        state: DemandProxyState,
        cert_manager: Arc<SecretManager>,
        proxy_metrics: Arc<Metrics>,
        dns_metrics: Option<dns::Metrics>,
        drain: DrainWatcher,
    ) -> std::io::Result<Self> {
        let dns_metrics = match dns_metrics {
            Some(metrics) => Some(Arc::new(metrics)),
            None => {
                if config.dns_proxy {
                    error!("dns proxy configured but no dns metrics provided")
                }
                None
            }
        };

        // Initialize CRL manager if crl_path is set
        let crl_manager = if let Some(crl_path) = &config.crl_path {
            match tls::crl::CrlManager::new(crl_path.clone(), proxy_metrics.clone()) {
                Ok(manager) => {
                    let manager_arc = Arc::new(manager);

                    if let Err(e) = manager_arc.start_file_watcher() {
                        tracing::warn!(
                            "crl file watcher could not be started: {}. \
                            crl validation will continue with current file, but \
                            crl updates will require restarting ztunnel.",
                            e
                        );
                    }

                    Some(manager_arc)
                }
                Err(e) => {
                    tracing::warn!(
                        path = ?crl_path,
                        error = %e,
                        "failed to initialize crl manager"
                    );
                    None
                }
            }
        } else {
            None
        };

        Ok(ProxyFactory {
            config,
            state,
            cert_manager,
            proxy_metrics,
            dns_metrics,
            drain,
            crl_manager,
        })
    }

    pub async fn new_proxies_for_dedicated(
        &self,
        proxy_workload_info: WorkloadInfo,
    ) -> Result<ProxyResult, Error> {
        let base = crate::proxy::DefaultSocketFactory(self.config.socket_config);
        let factory: Arc<dyn crate::proxy::SocketFactory + Send + Sync> =
            if let Some(mark) = self.config.packet_mark {
                Arc::new(crate::proxy::MarkSocketFactory { inner: base, mark })
            } else {
                Arc::new(base)
            };
        self.new_proxies_from_factory(None, proxy_workload_info, factory)
            .await
    }

    /// Whether new_dns_capture_proxy serves the DNS capture addresses.
    pub fn serves_dns_capture_addresses(&self) -> bool {
        self.config.dns_proxy
    }

    /// Creates a DNS proxy for an in-pod workload on the DNS capture address `ip`, on the
    /// configured DNS proxy port. Returns None if the DNS proxy is disabled, or if, without
    /// port reuse, the configured DNS proxy listener already has this exact address.
    pub async fn new_dns_capture_proxy(
        &self,
        drain: DrainWatcher,
        workload_info: WorkloadInfo,
        socket_factory: Arc<dyn crate::proxy::SocketFactory + Send + Sync>,
        ip: IpAddr,
    ) -> Result<Option<dns::Server>, Error> {
        if !self.serves_dns_capture_addresses() {
            return Ok(None);
        }
        let address = SocketAddr::new(ip, self.config.dns_proxy_addr.port());
        // The configured listener replies from this address too. A listener on the unspecified
        // address would not: it replies from whichever source the route prefers, which breaks
        // the reverse NAT of the captured queries, so it does not stand in for this one.
        if !self.config.inpod_port_reuse
            && self
                .config
                .dns_proxy_addr
                .maybe_downgrade_ipv6(socket_factory.ipv6_enabled_localhost().unwrap_or(true))
                .into_iter()
                .any(|configured| configured == address)
        {
            debug!(%address, "the DNS proxy listener has this DNS capture address");
            return Ok(None);
        }
        let local_workload_information = Arc::new(LocalWorkloadInformation::new(
            Arc::new(workload_info),
            self.state.clone(),
            self.cert_manager.clone(),
        ));
        let server = dns::Server::bind(
            self.config.cluster_domain.clone(),
            vec![address],
            self.state.clone(),
            dns::forwarder_for_mode(
                self.config.proxy_mode,
                self.config.cluster_domain.clone(),
                socket_factory.clone(),
            )?,
            self.dns_metrics.clone().unwrap(),
            drain,
            socket_factory.as_ref(),
            local_workload_information.as_fetcher(),
            self.config.prefered_service_namespace.clone(),
            self.config.ipv6_enabled,
        )
        .await?;
        Ok(Some(server))
    }

    pub async fn new_proxies_from_factory(
        &self,
        proxy_drain: Option<DrainWatcher>,
        proxy_workload_info: WorkloadInfo,
        socket_factory: Arc<dyn crate::proxy::SocketFactory + Send + Sync>,
    ) -> Result<ProxyResult, Error> {
        let mut result: ProxyResult = Default::default();
        let drain = proxy_drain.unwrap_or_else(|| self.drain.clone());

        let mut resolver = None;

        let local_workload_information = Arc::new(LocalWorkloadInformation::new(
            Arc::new(proxy_workload_info),
            self.state.clone(),
            self.cert_manager.clone(),
        ));

        // Optionally create the DNS proxy.
        if self.config.dns_proxy {
            let server = dns::Server::new(
                self.config.cluster_domain.clone(),
                self.config.dns_proxy_addr,
                self.state.clone(),
                dns::forwarder_for_mode(
                    self.config.proxy_mode,
                    self.config.cluster_domain.clone(),
                    socket_factory.clone(),
                )?,
                self.dns_metrics.clone().unwrap(),
                drain.clone(),
                socket_factory.as_ref(),
                local_workload_information.as_fetcher(),
                self.config.prefered_service_namespace.clone(),
                self.config.ipv6_enabled,
            )
            .await?;
            resolver = Some(server.resolver());
            result.dns_proxy = Some(server);
        }

        // Optionally create the HBONE proxy.
        if self.config.proxy {
            let cm = ConnectionManager::default();
            let pi = crate::proxy::ProxyInputs::new(
                self.config.clone(),
                cm.clone(),
                self.state.clone(),
                self.proxy_metrics.clone(),
                socket_factory.clone(),
                resolver,
                local_workload_information,
                false,
                self.crl_manager.clone(),
            );
            result.connection_manager = Some(cm);
            result.proxy = Some(Proxy::from_inputs(pi, drain).await?);
        }

        Ok(result)
    }

    /// Creates an inbound listener specifically for ztunnel's own internal endpoints (metrics).
    /// This allows ztunnel to act as its own workload, enforcing policies on traffic directed to itself.
    /// This is distinct from the main inbound listener which handles traffic for other workloads proxied by ztunnel.
    pub async fn create_ztunnel_self_proxy_listener(
        &self,
    ) -> Result<Option<crate::proxy::inbound::Inbound>, Error> {
        if self.config.proxy_mode != config::ProxyMode::Shared {
            return Ok(None);
        }

        if let (Some(ztunnel_identity), Some(ztunnel_workload)) =
            (&self.config.ztunnel_identity, &self.config.ztunnel_workload)
        {
            tracing::info!(
                "creating ztunnel self-proxy listener with identity: {:?}",
                ztunnel_identity
            );

            let local_workload_information = Arc::new(LocalWorkloadInformation::new(
                Arc::new(ztunnel_workload.clone()),
                self.state.clone(),
                self.cert_manager.clone(),
            ));

            let socket_factory = Arc::new(DefaultSocketFactory(self.config.socket_config));

            let cm = ConnectionManager::default();

            let pi = crate::proxy::ProxyInputs::new(
                self.config.clone(),
                cm.clone(),
                self.state.clone(),
                self.proxy_metrics.clone(),
                socket_factory,
                None,
                local_workload_information,
                true,
                self.crl_manager.clone(),
            );

            let inbound = Inbound::new(pi, self.drain.clone()).await?;
            Ok(Some(inbound))
        } else {
            Ok(None)
        }
    }
}

#[derive(Default)]
pub struct ProxyResult {
    pub proxy: Option<Proxy>,
    pub dns_proxy: Option<dns::Server>,
    pub connection_manager: Option<ConnectionManager>,
}

#[cfg(test)]
mod tests {
    use hickory_resolver::config::{ResolverConfig, ResolverOpts};
    use prometheus_client::registry::Registry;

    use super::*;
    use crate::dns::{DNS_CAPTURE_IPV4, DNS_CAPTURE_IPV6};
    use crate::state::ProxyState;

    fn factory(config: config::Config, drain: DrainWatcher) -> ProxyFactory {
        let mut registry = Registry::default();
        let metrics = Arc::new(Metrics::new(&mut registry));
        let state = DemandProxyState::new(
            Arc::new(std::sync::RwLock::new(ProxyState::new(None))),
            None,
            ResolverConfig::default(),
            ResolverOpts::default(),
            metrics.clone(),
        );
        ProxyFactory::new(
            Arc::new(config),
            state,
            crate::identity::mock::new_secret_manager(std::time::Duration::from_secs(10)),
            metrics,
            Some(dns::Metrics::new(&mut registry)),
            drain,
        )
        .unwrap()
    }

    // Creates the DNS capture proxy of a workload with the given configuration.
    async fn dns_capture_proxy(
        config: config::Config,
        ip: IpAddr,
    ) -> Result<Option<dns::Server>, Error> {
        let (_drain_tx, drain_rx) = crate::drain::new();
        factory(config, drain_rx.clone())
            .new_dns_capture_proxy(
                drain_rx,
                WorkloadInfo {
                    name: "name".into(),
                    namespace: "ns".into(),
                    service_account: "sa".into(),
                },
                Arc::new(DefaultSocketFactory::default()),
                ip,
            )
            .await
    }

    fn config(dns_proxy_addr: &str, inpod_port_reuse: bool) -> config::Config {
        config::Config {
            dns_proxy_addr: config::Address::SocketAddr(dns_proxy_addr.parse().unwrap()),
            inpod_port_reuse,
            ..crate::test_helpers::test_config()
        }
    }

    const CAPTURE_V4: IpAddr = IpAddr::V4(DNS_CAPTURE_IPV4);

    // Without port reuse, a DNS proxy listener on the same address serves the captured queries,
    // and nothing else is bound.
    #[tokio::test]
    async fn dns_proxy_listener_on_the_capture_address_is_used_without_port_reuse() {
        let proxy = dns_capture_proxy(config("169.254.7.53:15053", false), CAPTURE_V4).await;
        assert!(proxy.unwrap().is_none());
    }

    // A listener on the unspecified address does not reply from the capture address, so the
    // capture address is bound in any case. It is not assigned in the test's network
    // namespace, so the bind fails.
    #[tokio::test]
    async fn dns_capture_addresses_are_bound_otherwise() {
        for (configured, inpod_port_reuse) in [
            ("0.0.0.0:15053", false),
            ("[::]:15053", false),
            ("169.254.7.53:15053", true),
            ("127.0.0.1:15053", false),
        ] {
            let proxy = dns_capture_proxy(config(configured, inpod_port_reuse), CAPTURE_V4).await;
            assert!(proxy.is_err(), "{configured} {inpod_port_reuse}");
        }
        let proxy = dns_capture_proxy(
            config("[fd16:9254:7127:1337:ffff:ffff:ffff:53]:15053", true),
            IpAddr::V6(DNS_CAPTURE_IPV6),
        )
        .await;
        assert!(proxy.is_err());
    }

    #[tokio::test]
    async fn no_dns_capture_proxy_without_dns_proxy() {
        let config = config::Config {
            dns_proxy: false,
            ..config("127.0.0.1:15053", true)
        };
        assert!(
            dns_capture_proxy(config, CAPTURE_V4)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn dns_capture_addresses_are_served_with_the_dns_proxy() {
        for dns_proxy in [true, false] {
            let config = config::Config {
                dns_proxy,
                ..config("127.0.0.1:15053", true)
            };
            let (_drain_tx, drain_rx) = crate::drain::new();
            assert_eq!(
                factory(config, drain_rx).serves_dns_capture_addresses(),
                dns_proxy
            );
        }
    }
}

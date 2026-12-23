use crate::{
    config::Config,
    net::{ForwardTCP, ForwardUDP, TCP_PROTOCOL, UDP_PROTOCOL, build_alpn, connect},
};
use color_eyre::eyre::ContextCompat;
use iroh::{Endpoint, RelayMode, endpoint::presets, protocol::Router};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub struct Network {
    cancel: CancellationToken,
    router: Router,
    routes: JoinSet<()>,
}

impl Network {
    pub async fn start(config: Config) -> color_eyre::Result<Self> {
        let cancel = CancellationToken::new();
        let key = config.key().context("Invalid identity")?;
        tracing::info!("Starting networking, public key {}", key.public());

        let mut endpoint_builder = if config.local_only.unwrap_or(false) {
            Endpoint::builder(presets::Empty)
        } else {
            Endpoint::builder(presets::N0)
        };
        endpoint_builder = endpoint_builder
            .address_lookup(MdnsAddressLookup::builder().build(key.public())?)
            .secret_key(key)
            .relay_mode(match config.relay {
                Some(url) => RelayMode::Custom(url.into()),
                None => RelayMode::Default,
            });
        if let Some(addr) = config.address {
            endpoint_builder = endpoint_builder.bind_addr(addr)?;
        }
        let endpoint = endpoint_builder.bind().await?;

        let mut router_builder = Router::builder(endpoint.clone());

        if let Some(routes) = config.forward {
            for route in routes {
                let id = route.id.clone();

                if route.tcp {
                    let alpn = build_alpn(TCP_PROTOCOL, &id)?;
                    let forward = ForwardTCP::new(route.clone(), cancel.child_token())?;

                    router_builder = router_builder.accept(alpn, forward);
                }

                if route.udp {
                    let alpn = build_alpn(UDP_PROTOCOL, &id)?;
                    let forward = ForwardUDP::new(route, cancel.child_token())?;

                    router_builder = router_builder.accept(alpn, forward);
                }
            }
        }

        let router = router_builder.spawn();
        let mut routes = JoinSet::new();
        for route in config.connect.into_iter().flatten() {
            connect(endpoint.clone(), route, cancel.child_token(), &mut routes);
        }

        Ok(Self {
            cancel,
            router,
            routes,
        })
    }

    pub async fn shutdown(mut self) -> color_eyre::Result<()> {
        self.cancel.cancel();
        // Wait for the connect tasks to release their listening sockets before
        // the next configuration can bind the same addresses.
        self.routes.shutdown().await;
        self.router.shutdown().await?;
        Ok(())
    }
}

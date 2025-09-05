use std::{net::SocketAddr, time::Instant};

use bbr::v3::Bbr;
use smallvec::SmallVec;
use zssp::Context;

use crate::{endpoint::Endpoint, transport::NetworkIo};

pub struct Connection<'ep, NetIo>
where
    NetIo: NetworkIo,
{
    endpoint: &'ep Endpoint<NetIo>,
    congestion_ctrl: Bbr,
    remote_addrs: SmallVec<[SocketAddr; 4]>,
    crypto_ctx: Context<CryptoConfig>,
    start: Instant,
}

struct CryptoConfig;

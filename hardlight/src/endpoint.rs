use crate::transport::NetworkIo;

pub struct Endpoint<NetIo>
where
    NetIo: NetworkIo,
{
    network: NetIo,
}

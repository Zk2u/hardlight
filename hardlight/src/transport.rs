use std::{io, net::SocketAddr};

pub struct DatagramBuffer;

pub type BufResult<T> = (io::Result<T>, DatagramBuffer);

pub trait NetworkIo {
    /// Called ONCE during Endpoint startup.
    fn bind(address: SocketAddr) -> io::Result<Self>
    where
        Self: Sized;

    /// Receives a UDP datagram from the network. HL will allocate a buffer for you,
    /// and you should return the buffer to HL when you're done with it.
    fn recv_from(
        &mut self,
        buf: DatagramBuffer,
    ) -> impl Future<Output = BufResult<(usize, SocketAddr)>> + Send;

    /// Sends a UDP datagram to the network. HL will allocate a buffer for you,
    /// and you should return the buffer to HL when you're done with it.
    fn send_to(
        &mut self,
        buf: DatagramBuffer,
        addr: SocketAddr,
    ) -> impl Future<Output = BufResult<usize>> + Send;
}

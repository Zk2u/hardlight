pub struct ConnectionConfig {
    /// How many packets to wait to arrive before ACKing
    pub ack_every_packets: u64,
    /// If self.ack_every_packets hasn't happened, HL will ACK a packet after this many microseconds.
    pub ack_fallback_us: u64,
}

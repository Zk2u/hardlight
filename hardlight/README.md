```rs
enum TransportPayload<'a> {
    Payload {
        payload: &'a [u8],
    },
    Ack {
        ack_seq: u64,
        missing: Vec<u64>
    }
}

let max_payload = (1500 - 16) * 256 - 16; // 379888 bytes
let payload = Vec::with_capacity(max_payload);
conn.send(&payload, true).await; // app
// Hardlight
serialize(TransportPayload::Data(payload)) -> zssp
zssp -> send_packet(seq, lossless, packet) // * number of fragments
if lossless {
    hl::remember_packet(seq, packet)
}
net::send(packet);

// RECEIVER
let missing = Vec::new();
let pkt = net::recv().await;
// pkt -> zssp
let (output, seq) = zssp.recv(pkt);
let mut should_send_ack = true;
// acks will ALWAYS be in ONE packet so will always return an output if it's an ack
if let Some(bytes) = output {
    let transport_payload = deserialize(bytes);
    match transport_payload {
        TransportPayload::Payload { payload } => {
            // ack or queue in batch for an ack

        },
        TransportPayload::Ack { ack_seq, missing } => {
            should_send_ack = false;
            // update bbr in our transmit path
        }
    }
}

if should_send_ack {
    Ack(seq, ...) -> zssp
    zssp -> send_packet(id, false, ack_pkt)
}

```

1500 byte MTU

16 byte ZFP header
encrypted envelope {
    --- HL header
    (byte 1)
        ack or payload (bool)
        if payload, also whether datagram or not (bool)
        ..next 6 bits merged into 14bit payload length
    (byte 2, 14-bit be) payload length
    (varint) seq no
    if payload && !datagram, (varint) stream ID
    ---
    (payload_len) payload
    ---
    padding 0xDE
}
16 byte AES tag

```rs
let payload = [0u8; 15_000];
let mut bytes_sent = 0;
while bytes_sent >= payload.len() {
    bytes_sent += stream.send(bytes).await?;
}


conn.read_datagram();
conn.send_datagram();

SendStream
RecvStream

```

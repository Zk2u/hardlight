fn main() {
    let cm = hl::ConnectionManager::builder()
        .with_tokio_io()
        // .with_io(io)
        .with_storage(storage)
        .with_identity(identity)
        .with_config(config)
        .build();
    let peer_static_key = "xxx";
    let peer_sock_addr = "127.0.0.1:8080".try_into().unwrap();

    let conn = cm.connect(peer_static_key, peer_sock_addr).await.unwrap();
    let (stream_out, stream_in) = conn.stream(stream_id);
    stream_out.send("Hello, world!".into()).await.unwrap();
    let data = "Hello, world!";
    let payload = stream_out
        .build_payload(Some(data.as_bytes().len().try_into().unwrap()))
        .write(data.as_bytes())
        .unwrap();
    payload.send().await.unwrap();
    let payload = stream_out
        .build_lossy_payload(Some(data.as_bytes().len().try_into().unwrap()))
        .write(data.as_bytes())
        .unwrap();
    payload.send().await.unwrap();
}

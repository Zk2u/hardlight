pub const MIN_MTU: usize = zssp::proto::MIN_TRANSPORT_MTU;
pub const MIN_ENVELOPE_SIZE: usize =
    MIN_MTU - zssp::proto::HEADER_SIZE - zssp::crypto::AES_GCM_TAG_SIZE;

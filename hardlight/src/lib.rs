use std::marker::PhantomData;

pub mod ack_frame;
pub mod ack_tracker;
pub mod config;
pub mod conn;
pub mod endpoint;
pub mod envelope;
mod macros;
pub mod proto;
pub mod transport;
pub mod varint;

const MAX_PAYLOAD_SIZE: usize = (1500 - 16) * 256 - 16;
const MAX_STREAM_PAYLOAD_SIZE: usize = MAX_PAYLOAD_SIZE - 2;

pub struct PayloadSize<Constraint: MaxPayloadSize> {
    size: usize,
    _constraint: PhantomData<Constraint>,
}

#[derive(Debug)]
pub struct InvalidPayloadSize;

impl<Constraint: MaxPayloadSize> PayloadSize<Constraint> {
    pub fn new(size: usize) -> Result<Self, InvalidPayloadSize> {
        if size > Constraint::MAX_PAYLOAD_SIZE || size == 0 {
            Err(InvalidPayloadSize)
        } else {
            Ok(Self {
                size,
                _constraint: PhantomData,
            })
        }
    }

    pub fn size(&self) -> usize {
        self.size
    }
}

pub trait MaxPayloadSize {
    const MAX_PAYLOAD_SIZE: usize;
}

impl<'c, Needs> MaxPayloadSize for PayloadBuilder<'c, Needs>
where
    Needs: Need,
{
    const MAX_PAYLOAD_SIZE: usize = MAX_PAYLOAD_SIZE;
}

impl<'c, 's, Needs> MaxPayloadSize for StreamPayloadBuilder<'c, 's, Needs>
where
    Needs: Need,
{
    const MAX_PAYLOAD_SIZE: usize = MAX_STREAM_PAYLOAD_SIZE;
}

trait Need {}

struct NeedsSizeHint;
impl Need for NeedsSizeHint {}

pub struct Connection;

// fn test() {
//     let conn = Connection;
//     let data = b"data";
//     let payload = conn
//         .build_lossy()
//         .with_size_hint(PayloadSize::new(data.len()).unwrap())
//         .write(data)
//         .unwrap()
//         .finish();
//     payload.send().await;
// }

impl Connection {
    #[allow(private_interfaces)]
    pub fn build_lossy(&self) -> PayloadBuilder<'_, NeedsSizeHint> {
        PayloadBuilder {
            conn: self,
            lossless: false,
            data: Vec::new(),
            _needs: PhantomData,
        }
    }

    #[allow(private_interfaces)]
    pub fn build_lossless(&self) -> PayloadBuilder<'_, NeedsSizeHint> {
        PayloadBuilder {
            conn: self,
            lossless: true,
            data: Vec::new(),
            _needs: PhantomData,
        }
    }
}

impl<'c, N: Need> Builder for PayloadBuilder<'c, N> {
    type Builder<Needs: Need> = PayloadBuilder<'c, Needs>;
    type Output = Payload<'c>;
}

impl<'c> WithSize for PayloadBuilder<'c, NeedsSizeHint> {
    fn with_size_hint(mut self, size_hint: PayloadSize<Self>) -> PayloadBuilder<'c, NeedsData> {
        self.data.reserve(size_hint.size);
        PayloadBuilder {
            conn: self.conn,
            lossless: self.lossless,
            data: self.data,
            _needs: PhantomData,
        }
    }

    fn without_size_hint(self) -> PayloadBuilder<'c, NeedsData> {
        PayloadBuilder {
            conn: self.conn,
            lossless: self.lossless,
            data: self.data,
            _needs: PhantomData,
        }
    }
}

pub struct Payload<'c> {
    conn: &'c Connection,
    lossless: bool,
    data: Vec<u8>,
}

impl Payload<'_> {
    pub fn lossless(&self) -> bool {
        self.lossless
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn conn(&self) -> &Connection {
        self.conn
    }
}

impl<'c> WithDataInternal for PayloadBuilder<'c, NeedsData> {
    fn inner_vec(&self) -> &Vec<u8> {
        &self.data
    }

    fn inner_vec_mut(&mut self) -> &mut Vec<u8> {
        &mut self.data
    }

    fn finish(self) -> Self::Output {
        Payload {
            conn: self.conn,
            lossless: self.lossless,
            data: self.data,
        }
    }
}

#[allow(private_bounds)]
pub struct PayloadBuilder<'c, Needs: Need> {
    conn: &'c Connection,
    lossless: bool,
    data: Vec<u8>,
    _needs: PhantomData<Needs>,
}

pub struct Stream<'c> {
    id: u16,
    connection: &'c Connection,
}

impl<'c> Stream<'c> {
    #[allow(private_interfaces)]
    pub fn build_payload(&self) -> StreamPayloadBuilder<'c, '_, NeedsSizeHint> {
        StreamPayloadBuilder {
            stream: self,
            data: Vec::new(),
            _needs: PhantomData,
        }
    }
}

struct StreamPayloadBuilder<'c, 's, Needs: Need> {
    stream: &'s Stream<'c>,
    data: Vec<u8>,
    _needs: PhantomData<Needs>,
}

trait Builder {
    /// The builder type generic against what else it needs.
    type Builder<Needs: Need>;
    /// The final output the builder will produce.
    type Output;
}

#[allow(private_bounds, private_interfaces)]
pub trait WithSize: MaxPayloadSize + Builder {
    fn with_size_hint(self, size_hint: PayloadSize<Self>) -> Self::Builder<NeedsData>
    where
        Self: Sized;
    fn without_size_hint(self) -> Self::Builder<NeedsData>;
}

impl<'c, 's, N: Need> Builder for StreamPayloadBuilder<'c, 's, N> {
    type Builder<Needs: Need> = StreamPayloadBuilder<'c, 's, Needs>;
    type Output = StreamPayload<'c, 's>;
}

impl<'c, 's> WithSize for StreamPayloadBuilder<'c, 's, NeedsSizeHint> {
    fn with_size_hint(mut self, size_hint: PayloadSize<Self>) -> Self::Builder<NeedsData> {
        self.data.reserve(size_hint.size);
        self.data.extend_from_slice(&self.stream.id.to_le_bytes());
        StreamPayloadBuilder {
            stream: self.stream,
            data: self.data,
            _needs: PhantomData,
        }
    }

    fn without_size_hint(mut self) -> Self::Builder<NeedsData> {
        self.data.extend_from_slice(&self.stream.id.to_le_bytes());
        StreamPayloadBuilder {
            stream: self.stream,
            data: self.data,
            _needs: PhantomData,
        }
    }
}

struct NeedsData;
impl Need for NeedsData {}

#[derive(Debug)]
pub struct PayloadTooLarge;

#[allow(private_interfaces, private_bounds)]
pub trait WithData: MaxPayloadSize + Builder {
    fn write(self, data: &[u8]) -> Result<Self, PayloadTooLarge>
    where
        Self: Sized;
    fn space_available(&self) -> usize;
    fn reserve(&mut self, new_size: PayloadSize<Self>)
    where
        Self: Sized;
    fn finish(self) -> Self::Output;
}

trait WithDataInternal: MaxPayloadSize + Builder {
    fn inner_vec(&self) -> &Vec<u8>;
    fn inner_vec_mut(&mut self) -> &mut Vec<u8>;
    fn finish(self) -> Self::Output;
}

impl<'c, 's> WithDataInternal for StreamPayloadBuilder<'c, 's, NeedsData> {
    fn inner_vec(&self) -> &Vec<u8> {
        &self.data
    }

    fn inner_vec_mut(&mut self) -> &mut Vec<u8> {
        &mut self.data
    }

    fn finish(self) -> Self::Output {
        StreamPayload {
            stream: self.stream,
            data: self.data,
        }
    }
}

impl<T> WithData for T
where
    T: WithDataInternal,
{
    fn write(mut self, data: &[u8]) -> Result<Self, PayloadTooLarge>
    where
        Self: Sized,
    {
        if self.inner_vec().len() + data.len() > Self::MAX_PAYLOAD_SIZE {
            Err(PayloadTooLarge)
        } else {
            self.inner_vec_mut().extend_from_slice(data);
            Ok(self)
        }
    }

    fn space_available(&self) -> usize {
        Self::MAX_PAYLOAD_SIZE - self.inner_vec().len()
    }

    fn reserve(&mut self, new_size: PayloadSize<Self>) {
        let additional = new_size.size.saturating_sub(self.inner_vec().len());
        self.inner_vec_mut().reserve(additional);
    }

    #[allow(private_interfaces)]
    fn finish(self) -> Self::Output {
        self.finish()
    }
}

pub struct StreamPayload<'c, 's> {
    stream: &'s Stream<'c>,
    data: Vec<u8>,
}

impl StreamPayload<'_, '_> {
    pub fn data(&self) -> &[u8] {
        &self.data[2..]
    }
}

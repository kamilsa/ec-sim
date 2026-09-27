//! Request-response push codec for RLNC packets (`/ec-sim/rlnc/1.0.0`).

use std::io;

use futures::prelude::*;
use libp2p::request_response::{self, Codec, ProtocolSupport};
use libp2p::StreamProtocol;

use crate::events::{hex_bytes, now_us};
use crate::rlnc::WirePacket;
use sha2::{Digest, Sha256};

pub const RLNC_PROTOCOL: &str = "/ec-sim/rlnc/1.0.0";

/// Tiny ack carried in the response.
#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub struct RlncAck;

#[derive(Debug, Clone, Default)]
pub struct RlncCodec;

impl Codec for RlncCodec {
    type Protocol = StreamProtocol;
    type Request = WirePacket;
    type Response = RlncAck;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<WirePacket>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut vec = Vec::new();
        io.take(16 * 1024 * 1024).read_to_end(&mut vec).await?;
        let packet = WirePacket::decode(&vec).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if !packet.sender.is_empty() {
            let id = hex_bytes(&Sha256::digest(&vec));
            event!("wire_recv", t_us = now_us(), peer = packet.sender,
                id = id, topic = RLNC_PROTOCOL, bytes = vec.len());
        }
        Ok(packet)
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<RlncAck>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut vec = Vec::new();
        io.take(1024).read_to_end(&mut vec).await?;
        bincode::deserialize(&vec).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let data = req.encode();
        io.write_all(&data).await?;
        if !req.recipient.is_empty() {
            let id = hex_bytes(&Sha256::digest(&data));
            event!("wire_send", t_us = now_us(), peer = req.recipient,
                id = id, topic = RLNC_PROTOCOL, bytes = data.len());
        }
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let data = bincode::serialize(&res).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        io.write_all(&data).await
    }
}

pub type RlncBehaviour = request_response::Behaviour<RlncCodec>;

pub fn rlnc_behaviour() -> RlncBehaviour {
    request_response::Behaviour::with_codec(
        RlncCodec,
        [(
            StreamProtocol::new(RLNC_PROTOCOL),
            ProtocolSupport::Full,
        )],
        request_response::Config::default(),
    )
}

//! The `Debug` of the two packet forms (#1671): an Engine.IO packet's payload
//! and a Socket.IO packet's data print as their length, `<N bytes>`, never
//! their text. A message frame carries a serialized `AuthMessage` whole (its
//! payload, its certificates), an open frame the session's id, and a
//! connect's data the client's auth object: each the variant's name, its
//! namespace and its ack id as the derive printed them, the carried text as
//! a length.

use std::fmt::{Debug, Formatter, Result};

use super::codec::{EngineIoPacket, SocketIoPacket};
use crate::util::debug_redact::{Bytes, JsonBytes};

impl Debug for EngineIoPacket {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        let (name, payload) = match self {
            EngineIoPacket::Open(p) => ("Open", p),
            EngineIoPacket::Ping(p) => ("Ping", p),
            EngineIoPacket::Pong(p) => ("Pong", p),
            EngineIoPacket::Message(p) => ("Message", p),
            EngineIoPacket::Close => return f.write_str("Close"),
            EngineIoPacket::Upgrade => return f.write_str("Upgrade"),
            EngineIoPacket::Noop => return f.write_str("Noop"),
        };
        f.debug_tuple(name)
            .field(&Bytes(payload.as_bytes()))
            .finish()
    }
}

impl Debug for SocketIoPacket {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self {
            SocketIoPacket::Connect { nsp, ack_id, data } => f
                .debug_struct("Connect")
                .field("nsp", nsp)
                .field("ack_id", ack_id)
                .field("data", &data.as_ref().map(JsonBytes))
                .finish(),
            SocketIoPacket::Disconnect { nsp, ack_id } => f
                .debug_struct("Disconnect")
                .field("nsp", nsp)
                .field("ack_id", ack_id)
                .finish(),
            SocketIoPacket::Event { nsp, ack_id, data } => f
                .debug_struct("Event")
                .field("nsp", nsp)
                .field("ack_id", ack_id)
                .field("data", &JsonBytes(data))
                .finish(),
            SocketIoPacket::Ack { nsp, ack_id, data } => f
                .debug_struct("Ack")
                .field("nsp", nsp)
                .field("ack_id", ack_id)
                .field("data", &JsonBytes(data))
                .finish(),
            SocketIoPacket::ConnectError { nsp, ack_id, data } => f
                .debug_struct("ConnectError")
                .field("nsp", nsp)
                .field("ack_id", ack_id)
                .field("data", &data.as_ref().map(JsonBytes))
                .finish(),
        }
    }
}

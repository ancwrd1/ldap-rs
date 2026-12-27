use std::io;

use bytes::{Buf, BufMut, BytesMut};
use log::{error, trace};
use rasn::error::DecodeErrorKind;
use rasn::{
    ber,
    de::{Decode, Needed},
};
use rasn_ldap::{LdapMessage, ProtocolOp};
use tokio_util::codec::{Decoder, Encoder};

use crate::error::Error;

/// Maximum size of a received message. Bounds the memory a server can make the client allocate.
const MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Operation name for logging. The message contents must not be logged: they may include
/// passwords, SASL tokens and other sensitive attribute values.
fn op_name(msg: &LdapMessage) -> &'static str {
    match msg.protocol_op {
        ProtocolOp::BindRequest(_) => "BindRequest",
        ProtocolOp::BindResponse(_) => "BindResponse",
        ProtocolOp::UnbindRequest(_) => "UnbindRequest",
        ProtocolOp::SearchRequest(_) => "SearchRequest",
        ProtocolOp::SearchResEntry(_) => "SearchResEntry",
        ProtocolOp::SearchResDone(_) => "SearchResDone",
        ProtocolOp::SearchResRef(_) => "SearchResRef",
        ProtocolOp::ModifyRequest(_) => "ModifyRequest",
        ProtocolOp::ModifyResponse(_) => "ModifyResponse",
        ProtocolOp::AddRequest(_) => "AddRequest",
        ProtocolOp::AddResponse(_) => "AddResponse",
        ProtocolOp::DelRequest(_) => "DelRequest",
        ProtocolOp::DelResponse(_) => "DelResponse",
        ProtocolOp::ExtendedReq(_) => "ExtendedReq",
        ProtocolOp::ExtendedResp(_) => "ExtendedResp",
        _ => "Other",
    }
}

pub struct LdapCodec;

impl Decoder for LdapCodec {
    type Item = LdapMessage;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if !src.has_remaining() {
            return Ok(None);
        }

        let mut decoder = ber::de::Decoder::new(src, ber::de::DecoderOptions::ber());

        match LdapMessage::decode(&mut decoder) {
            Ok(msg) => {
                let len = decoder.decoded_len();
                src.advance(len);
                trace!(
                    "Decoded message of {len} bytes: id {}, {}",
                    msg.message_id,
                    op_name(&msg)
                );
                Ok(Some(msg))
            }
            Err(err) => {
                if let DecodeErrorKind::Incomplete { needed } = *err.kind {
                    trace!("Incomplete request, needed: {needed:?}");
                    let missing = match needed {
                        Needed::Size(size) => size.get(),
                        _ => 1,
                    };
                    if src.len().saturating_add(missing) > MAX_MESSAGE_SIZE {
                        error!("Message exceeds the maximum size of {MAX_MESSAGE_SIZE} bytes");
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "LDAP message is too large").into());
                    }
                    Ok(None)
                } else {
                    error!("Decoder error: {err}");
                    Err(err.into())
                }
            }
        }
    }
}

impl Encoder<LdapMessage> for LdapCodec {
    type Error = Error;

    fn encode(&mut self, item: LdapMessage, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let encoded = ber::encode(&item)?;
        trace!(
            "Encoded message of {} bytes: id {}, {}",
            encoded.len(),
            item.message_id,
            op_name(&item)
        );
        dst.reserve(encoded.len());
        dst.put_slice(&encoded);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rasn_ldap::{AuthenticationChoice, BindRequest};

    use super::*;

    static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

    struct CaptureLogger;

    impl log::Log for CaptureLogger {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }

        fn log(&self, record: &log::Record) {
            LOG.lock().unwrap().push(record.args().to_string());
        }

        fn flush(&self) {}
    }

    #[test]
    fn test_credentials_are_not_logged() {
        log::set_logger(&CaptureLogger).unwrap();
        log::set_max_level(log::LevelFilter::Trace);

        let auth = AuthenticationChoice::Simple(b"s3cr3t-passw0rd".as_slice().into());
        let req = BindRequest::new(3, "cn=log-test".into(), auth);
        let msg = LdapMessage::new(77123, ProtocolOp::BindRequest(req));

        let mut buf = BytesMut::new();
        LdapCodec.encode(msg.clone(), &mut buf).unwrap();
        assert_eq!(LdapCodec.decode(&mut buf).unwrap(), Some(msg));

        let log = LOG.lock().unwrap().clone();
        assert_eq!(log.iter().filter(|l| l.contains("id 77123, BindRequest")).count(), 2);
        assert!(!log.iter().any(|l| l.contains("s3cr3t") || l.contains("log-test")));
    }

    #[test]
    fn test_oversized_message_is_rejected() {
        // definite length of 1 GiB
        let mut buf = BytesMut::from([0x30, 0x84, 0x40, 0, 0, 0].as_slice());
        assert!(LdapCodec.decode(&mut buf).is_err());

        // the same length nested in an indefinite length message
        let mut buf = BytesMut::from([0x30, 0x80, 2, 1, 2, 0x64, 0x84, 0x40, 0, 0, 0].as_slice());
        assert!(LdapCodec.decode(&mut buf).is_err());
    }

    #[test]
    fn test_partial_message_within_limit_is_accepted() {
        // definite length of 16 MiB
        let mut buf = BytesMut::from([0x30, 0x84, 1, 0, 0, 0].as_slice());
        assert!(matches!(LdapCodec.decode(&mut buf), Ok(None)));
    }
}

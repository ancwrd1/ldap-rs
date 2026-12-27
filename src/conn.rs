use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
};

use futures::channel::mpsc;
use futures::{SinkExt, Stream, StreamExt};
use log::debug;

use crate::{
    TlsOptions,
    channel::{LdapChannel, LdapMessageReceiver, LdapMessageSender},
    error::Error,
    oid,
    rasn_ldap::{LdapMessage, ProtocolOp},
};

const CHANNEL_SIZE: usize = 1024;

// Pending requests, or None after the connection is terminated
type RequestMap = Arc<RwLock<Option<HashMap<u32, LdapMessageSender>>>>;

#[derive(Clone)]
pub struct LdapConnection {
    requests: RequestMap,
    channel_sender: LdapMessageSender,
}

impl LdapConnection {
    pub async fn connect<A>(address: A, port: u16, tls_options: TlsOptions) -> Result<Self, Error>
    where
        A: AsRef<str>,
    {
        let (channel_sender, mut channel_receiver) =
            LdapChannel::for_client(address, port).connect(tls_options).await?;
        let connection = Self {
            requests: Arc::new(RwLock::new(Some(HashMap::new()))),
            channel_sender,
        };

        let requests = connection.requests.clone();

        tokio::spawn(async move {
            while let Some(msg) = channel_receiver.next().await {
                match msg.protocol_op {
                    // Check for notice of disconnection.
                    // FIXME: This fails on MS AD because it returns a faulty response.
                    // However the channel will be disconnected anyway.
                    ProtocolOp::ExtendedResp(resp)
                        if resp.response_name.as_deref() == Some(oid::NOTICE_OF_DISCONNECTION_OID) =>
                    {
                        debug!("Notice of disconnection received, exiting");
                        break;
                    }
                    _ => {
                        let sender = requests
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_ref()
                            .and_then(|r| r.get(&msg.message_id))
                            .cloned();
                        if let Some(mut sender) = sender {
                            let _ = sender.send(msg).await;
                        }
                    }
                }
            }
            debug!("Connection terminated");
            // Wake up pending requests and refuse the new ones
            requests.write().unwrap_or_else(|e| e.into_inner()).take();
        });

        Ok(connection)
    }

    pub async fn send_recv_stream(&mut self, msg: LdapMessage) -> Result<MessageStream, Error> {
        let id = msg.message_id;
        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);

        // Register the request before sending it, otherwise a quick response may be lost
        self.requests
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .ok_or(Error::ConnectionClosed)?
            .insert(id, tx);

        // Unregisters the request on drop, including when sending fails or is cancelled
        let stream = MessageStream {
            id,
            requests: self.requests.clone(),
            receiver: rx,
        };

        self.channel_sender.send(msg).await?;

        Ok(stream)
    }

    pub async fn send(&mut self, msg: LdapMessage) -> Result<(), Error> {
        Ok(self.channel_sender.send(msg).await?)
    }

    pub async fn send_recv(&mut self, msg: LdapMessage) -> Result<LdapMessage, Error> {
        Ok(self
            .send_recv_stream(msg)
            .await?
            .next()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "Connection closed"))?)
    }
}

pub struct MessageStream {
    id: u32,
    requests: RequestMap,
    receiver: LdapMessageReceiver,
}

impl Stream for MessageStream {
    type Item = LdapMessage;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.receiver).poll_next(cx)
    }
}

impl Drop for MessageStream {
    fn drop(&mut self) {
        if let Some(requests) = self.requests.write().unwrap_or_else(|e| e.into_inner()).as_mut() {
            requests.remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::FutureExt;
    use rasn_ldap::UnbindRequest;
    use tokio::{io::AsyncWriteExt, net::TcpListener, time::timeout};

    use super::*;

    fn new_msg(id: u32) -> LdapMessage {
        LdapMessage::new(id, ProtocolOp::UnbindRequest(UnbindRequest))
    }

    #[test]
    fn test_request_is_registered_before_sending() {
        // Fill up the channel so that the next send has to wait
        let (mut channel_sender, _receiver) = mpsc::channel(0);
        channel_sender.try_send(new_msg(1)).unwrap();

        let requests: RequestMap = Arc::new(RwLock::new(Some(HashMap::new())));
        let mut connection = LdapConnection {
            requests: requests.clone(),
            channel_sender,
        };
        let is_registered = || requests.read().unwrap().as_ref().unwrap().contains_key(&2);

        let mut request = Box::pin(connection.send_recv_stream(new_msg(2)));
        assert!(request.as_mut().now_or_never().is_none());
        assert!(is_registered());

        // Cancelled request must not stay registered
        drop(request);
        assert!(!is_registered());
    }

    #[tokio::test]
    async fn test_requests_fail_after_notice_of_disconnection() {
        // ExtendedResponse with id 0, result 'unavailable' and the notice of disconnection OID
        let mut notice = vec![0x30, 36, 2, 1, 0, 0x78, 31, 0x0a, 1, 52, 4, 0, 4, 0, 0x8a, 22];
        notice.extend_from_slice(oid::NOTICE_OF_DISCONNECTION_OID);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut connection = LdapConnection::connect("127.0.0.1", port, TlsOptions::default())
            .await
            .unwrap();

        // The server keeps the socket open after the notice
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(&notice).await.unwrap();

        timeout(Duration::from_secs(5), async {
            while connection.requests.read().unwrap().is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("notice of disconnection is not handled");

        let res = timeout(Duration::from_secs(5), connection.send_recv(new_msg(2))).await;
        assert!(matches!(res, Ok(Err(Error::ConnectionClosed))));
    }
}

// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Upstreams for the tests to ask.

use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use domain::base::iana::{Rcode, Rtype};
use domain::base::{MessageBuilder, Name};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::{dns, rng};

pub fn query_for(name: &str, qtype: Rtype) -> Vec<u8> {
    let mut b = MessageBuilder::new_vec();
    b.header_mut().set_rd(true);
    b.header_mut()
        .set_id(u16::from_ne_bytes(rng::unpredictable()));
    let mut q = b.question();
    q.push((Name::<Vec<u8>>::from_str(name).unwrap(), qtype))
        .unwrap();
    q.finish()
}

pub fn query() -> Vec<u8> {
    query_for("example.com.", Rtype::A)
}

/// A bare reply to `query`: the same message, marked as a response.
pub fn response(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] |= 0x80;
    response
}

/// An answer to `query` with this rcode and no records.
pub fn empty_answer(query: &[u8], rcode: Rcode) -> Vec<u8> {
    let msg = dns::parse(query.to_vec()).unwrap();
    MessageBuilder::new_vec()
        .start_answer(&msg, rcode)
        .unwrap()
        .finish()
}

/// UDP mock that has `answer` make a reply to every query, or none, and sends
/// it `delay` later. Returns its URL.
pub async fn udp_mock<F>(delay: Duration, mut answer: F) -> String
where
    F: FnMut(&[u8], u16) -> Option<Vec<u8>> + Send + 'static,
{
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Some(reply) = answer(&buf[..n], peer.port()) else {
                continue;
            };
            let sock = sock.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = sock.send_to(&reply, peer).await;
            });
        }
    });
    format!("udp://{addr}")
}

/// UDP mock that replies to every query with `rcode`.
pub async fn mock(rcode: Rcode) -> String {
    mock_after(rcode, Duration::ZERO).await
}

/// UDP mock that replies with `rcode` after `delay`.
pub async fn mock_after(rcode: Rcode, delay: Duration) -> String {
    mock_counting(rcode, delay).await.0
}

/// UDP mock answering `rcode` after `delay`; counts the queries it got.
pub async fn mock_counting(rcode: Rcode, delay: Duration) -> (String, Arc<AtomicU32>) {
    let asked = Arc::new(AtomicU32::new(0));
    let seen = asked.clone();
    let url = udp_mock(delay, move |query, _| {
        seen.fetch_add(1, Ordering::Relaxed);
        Some(empty_answer(query, rcode))
    });
    (url.await, asked)
}

/// UDP mock that reads every query and never answers; counts them.
pub async fn mock_silent() -> (String, Arc<AtomicU32>) {
    let asked = Arc::new(AtomicU32::new(0));
    let seen = asked.clone();
    let url = udp_mock(Duration::ZERO, move |_, _| {
        seen.fetch_add(1, Ordering::Relaxed);
        None
    });
    (url.await, asked)
}

/// UDP mock answering after `delay`; lists the port each query came from.
pub async fn mock_listing_ports(delay: Duration) -> (String, Arc<Mutex<Vec<u16>>>) {
    let ports = Arc::new(Mutex::new(Vec::new()));
    let seen = ports.clone();
    let url = udp_mock(delay, move |query, port| {
        seen.lock().unwrap().push(port);
        Some(empty_answer(query, Rcode::NOERROR))
    });
    (url.await, ports)
}

pub fn distinct(ports: &Mutex<Vec<u16>>) -> usize {
    let mut ports = ports.lock().unwrap().clone();
    ports.sort_unstable();
    ports.dedup();
    ports.len()
}

/// A TCP upstream that reads each query the way a server does — prefix, then
/// exactly that many bytes — and sends what `answer` makes of it in a single
/// write, so any stall measured against it is on the querying side. Returns its
/// URL and the number of connections it was asked on.
pub async fn tcp_mock<F>(answer: F) -> (String, Arc<AtomicU32>)
where
    F: Fn(&[u8]) -> Vec<u8> + Clone + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (format!("tcp://{addr}"), serve_tcp(listener, answer))
}

/// [`tcp_mock`] on a listener of the caller's.
pub fn serve_tcp<F>(listener: TcpListener, answer: F) -> Arc<AtomicU32>
where
    F: Fn(&[u8]) -> Vec<u8> + Clone + Send + 'static,
{
    let conns = Arc::new(AtomicU32::new(0));
    let seen = conns.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::Relaxed);
            stream.set_nodelay(true).unwrap();
            let answer = answer.clone();
            tokio::spawn(async move {
                while let Ok(len) = stream.read_u16().await {
                    let mut query = vec![0u8; usize::from(len)];
                    if stream.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    let reply = answer(&query);
                    let mut frame = (reply.len() as u16).to_be_bytes().to_vec();
                    frame.extend_from_slice(&reply);
                    if stream.write_all(&frame).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    conns
}

/// A UDP socket and a TCP listener on one port. A port free for one may be
/// taken for the other, by a test running beside this one.
pub async fn same_port() -> (UdpSocket, TcpListener) {
    loop {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        if let Ok(listener) = TcpListener::bind(addr).await {
            return (sock, listener);
        }
    }
}

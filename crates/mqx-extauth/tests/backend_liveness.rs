use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use mongodb::bson::{Document, doc, from_slice, to_vec};
use mqx_auth::external::Verdict;
use mqx_extauth::{Library, load};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinSet,
    time::{Instant, pause, resume, sleep_until, timeout, timeout_at},
};

// mongo-rust-driver uses one connection for discovery and another for
// commands. Answer handshake requests, but leave an accepted find pending.
async fn mongo_peer(mut socket: TcpStream, arrived: Arc<Mutex<Option<oneshot::Sender<()>>>>) {
    let hello = to_vec(&doc! {
        "ok": 1.0,
        "ismaster": true,
        "isWritablePrimary": true,
        "helloOk": true,
        "minWireVersion": 0,
        "maxWireVersion": 25,
        "maxBsonObjectSize": 16 * 1024 * 1024,
        "maxMessageSizeBytes": 48_000_000,
        "logicalSessionTimeoutMinutes": 30,
    })
    .unwrap();
    let ok = to_vec(&doc! { "ok": 1.0 }).unwrap();
    const OP_MSG: u32 = 2013;
    const OP_MSG_PREFIX: [u8; 5] = [0; 5]; // flags, followed by a kind-0 BSON section
    while let Ok(len) = socket.read_u32_le().await {
        let id = socket.read_u32_le().await.unwrap();
        let _response = socket.read_u32_le().await.unwrap();
        assert_eq!(socket.read_u32_le().await.unwrap(), OP_MSG);
        let mut request = vec![0; usize::try_from(len).unwrap() - 16];
        socket.read_exact(&mut request).await.unwrap();
        assert_eq!(request[4], 0);
        let command: Document = from_slice(&request[5..]).unwrap();
        let response = match command.keys().next().map(String::as_str) {
            Some("isMaster" | "hello") => &hello,
            Some("endSessions") => &ok,
            Some("find") => {
                assert_eq!(command.get_str("find").unwrap(), "users");
                if let Some(arrived) = arrived.lock().unwrap().take() {
                    let _ = arrived.send(());
                }
                // Keep the command socket open but never send a find response.
                std::future::pending::<()>().await;
                break;
            }
            name => panic!("unexpected MongoDB command {name:?}"),
        };
        let mut header = [0; 16];
        let length = u32::try_from(header.len() + OP_MSG_PREFIX.len() + response.len()).unwrap();
        header[..4].copy_from_slice(&length.to_le_bytes());
        header[8..12].copy_from_slice(&id.to_le_bytes());
        header[12..].copy_from_slice(&OP_MSG.to_le_bytes());
        if socket.write_all(&header).await.is_err()
            || socket.write_all(&OP_MSG_PREFIX).await.is_err()
            || socket.write_all(response).await.is_err()
        {
            break;
        }
    }
}

#[tokio::test]
async fn connected_mongo_that_never_answers_find_cannot_hang_a_check() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (arrived, waiting) = oneshot::channel();
    let arrived = Arc::new(Mutex::new(Some(arrived)));
    let server = tokio::spawn(async move {
        let mut peers = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (socket, _) = accepted.unwrap();
                    peers.spawn(mongo_peer(socket, Arc::clone(&arrived)));
                }
                Some(result) = peers.join_next() => result.unwrap(),
            }
        }
    });
    let plugin = load(
        Library::GoAuth,
        vec![
            ("backends".into(), "mongo".into()),
            ("mongo_host".into(), "127.0.0.1".into()),
            ("mongo_port".into(), port.to_string()),
        ],
        true,
    )
    .await
    .unwrap();
    let started = Instant::now();
    let check = timeout_at(
        started + Duration::from_secs(62),
        plugin.authenticate("client", Some("user"), Some(b"password")),
    );
    tokio::pin!(check);
    // Complete the real TCP discovery and command handshakes before pausing.
    tokio::select! {
        result = &mut check => panic!("authentication finished before find arrived: {result:?}"),
        arrived = timeout(Duration::from_secs(3), waiting) => {
            arrived.expect("MongoDB did not receive find").unwrap();
        }
    }
    pause();
    // The 60s lookup budget includes the handshakes, not just the silent read.
    sleep_until(started + Duration::from_secs(59)).await;
    assert!(futures_util::poll!(check.as_mut()).is_pending());
    assert_eq!(
        check
            .await
            .expect("MongoDB check exceeded the test deadline"),
        Verdict::Error
    );
    resume();
    timeout(Duration::from_secs(3), plugin.halt())
        .await
        .unwrap();
    server.abort();
}

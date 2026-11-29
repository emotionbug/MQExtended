use std::io::{self, Write as _};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::{line, protocol_error};

/// RESP2 replies used by go-auth's Redis backend and cache.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Nil,
    Simple(Vec<u8>),
    Bulk(Vec<u8>),
    Integer(i64),
    Array(Vec<Value>),
    Error(String),
}

pub(crate) struct Connection {
    socket: BufReader<TcpStream>,
    buffer: Vec<u8>,
}

impl Connection {
    pub(crate) async fn connect(host: &str, port: u16) -> io::Result<Self> {
        // be-redis.c: be_redis_reconnect uses a 2.5s connect timeout.
        Self::connect_with_timeout(host, port, Duration::from_millis(2500)).await
    }

    pub(crate) async fn connect_with_timeout(
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<Self> {
        let socket = tokio::time::timeout(timeout, TcpStream::connect((host, port))).await??;
        Ok(Self {
            socket: BufReader::new(socket),
            buffer: Vec::new(),
        })
    }

    pub(crate) async fn command(
        &mut self,
        arguments: &[impl AsRef<[u8]>],
    ) -> io::Result<Option<Vec<u8>>> {
        // Hiredis's connect timeout does not cover AUTH, SELECT, or queries.
        // A peer that stops replying must not leave the backend lock held.
        let result = tokio::time::timeout(Duration::from_secs(3), async {
            self.send(arguments).await?;
            self.reply().await
        })
        .await?;
        self.recycle_buffer();
        result
    }

    pub(crate) async fn command_value(&mut self, arguments: &[&[u8]]) -> io::Result<Value> {
        self.send(arguments).await?;
        let result = self.value().await;
        self.recycle_buffer();
        result
    }

    fn recycle_buffer(&mut self) {
        if self.buffer.capacity() > 64 * 1024 {
            self.buffer = Vec::new();
        }
    }

    async fn send(&mut self, arguments: &[impl AsRef<[u8]>]) -> io::Result<()> {
        self.buffer.clear();
        write!(self.buffer, "*{}\r\n", arguments.len())?;
        for arg in arguments {
            let arg = arg.as_ref();
            write!(self.buffer, "${}\r\n", arg.len())?;
            self.buffer.extend_from_slice(arg);
            self.buffer.extend_from_slice(b"\r\n");
        }
        self.socket.write_all(&self.buffer).await
    }

    async fn value(&mut self) -> io::Result<Value> {
        let mut arrays: Vec<(usize, Vec<Value>)> = Vec::new();
        loop {
            line(&mut self.socket, &mut self.buffer).await?;
            let (kind, data) = self.buffer.split_first().ok_or_else(protocol_error)?;
            let mut value = match kind {
                b'$' => match count(data)? {
                    Some(size) => Value::Bulk(self.read_bulk(size).await?),
                    None => Value::Nil,
                },
                b'*' => match count(data)? {
                    None => Value::Nil,
                    Some(0) => Value::Array(Vec::new()),
                    Some(size) => {
                        if arrays.len() == 128 {
                            return Err(protocol_error());
                        }
                        // Only allocate for elements after they have arrived.
                        arrays.push((size, Vec::new()));
                        continue;
                    }
                },
                b'+' => Value::Simple(data.to_vec()),
                b'-' => Value::Error(String::from_utf8_lossy(data).into_owned()),
                b':' => Value::Integer(
                    std::str::from_utf8(data)
                        .ok()
                        .and_then(|number| number.parse().ok())
                        .ok_or_else(protocol_error)?,
                ),
                _ => return Err(protocol_error()),
            };
            loop {
                let Some((size, array)) = arrays.last_mut() else {
                    return Ok(value);
                };
                array.push(value);
                if array.len() != *size {
                    break;
                }
                value = Value::Array(arrays.pop().expect("a complete array").1);
            }
        }
    }

    async fn read_bulk(&mut self, size: usize) -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        if (&mut self.socket)
            .take(size as u64)
            .read_to_end(&mut data)
            .await?
            != size
        {
            return Err(protocol_error());
        }
        self.end_of_bulk().await?;
        Ok(data)
    }

    async fn reply(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut unread = 1usize;
        let mut top = true;
        // hiredis returns an ordinary reply object on Redis command errors,
        // arrays, integers, and status replies. None of these is a STRING.
        while unread > 0 {
            unread -= 1;
            line(&mut self.socket, &mut self.buffer).await?;
            let (kind, data) = self.buffer.split_first().ok_or_else(protocol_error)?;
            match kind {
                b'$' => {
                    if let Some(count) = count(data)? {
                        if top {
                            return Ok(Some(self.read_bulk(count).await?));
                        }
                        if tokio::io::copy(
                            &mut (&mut self.socket).take(count as u64),
                            &mut tokio::io::sink(),
                        )
                        .await?
                            != count as u64
                        {
                            return Err(protocol_error());
                        }
                        self.end_of_bulk().await?;
                    }
                }
                b'*' => {
                    unread = unread
                        .checked_add(count(data)?.unwrap_or_default())
                        .ok_or_else(protocol_error)?;
                }
                b':' => {
                    std::str::from_utf8(data)
                        .ok()
                        .and_then(|num| num.parse::<i64>().ok())
                        .ok_or_else(protocol_error)?;
                }
                b'+' | b'-' => (),
                _ => return Err(protocol_error()),
            }
            top = false;
        }
        Ok(None)
    }

    async fn end_of_bulk(&mut self) -> io::Result<()> {
        let mut ending = [0; 2];
        self.socket.read_exact(&mut ending).await?;
        if ending != *b"\r\n" {
            return Err(protocol_error());
        }
        Ok(())
    }
}

fn count(bytes: &[u8]) -> io::Result<Option<usize>> {
    if bytes == b"-1" {
        Ok(None)
    } else {
        std::str::from_utf8(bytes)
            .ok()
            .and_then(|num| num.parse().ok())
            .map(Some)
            .ok_or_else(protocol_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        net::TcpListener,
        time::{advance, pause, timeout},
    };

    #[tokio::test]
    async fn authplug_redis_without_a_reply_has_a_command_deadline() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (client, peer) =
            tokio::join!(Connection::connect("127.0.0.1", port), listener.accept());
        let mut client = client.unwrap();
        let (mut peer, _) = peer.unwrap();
        let command = timeout(Duration::from_secs(4), client.command(&[b"get", b"key"]));
        let stalled = async {
            let mut request = [0; 22];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"*2\r\n$3\r\nget\r\n$3\r\nkey\r\n");
            pause();
            advance(Duration::from_secs(3)).await;
        };
        let (reply, ()) = tokio::join!(command, stalled);
        assert_eq!(reply.unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn resp_releases_large_scratch_storage_without_losing_the_reply() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (client, peer) =
            tokio::join!(Connection::connect("127.0.0.1", port), listener.accept());
        let mut client = client.unwrap();
        let (mut peer, _) = peer.unwrap();
        let mut wire = vec![b'x'; 128 * 1024];
        wire[0] = b'+';
        wire.extend_from_slice(b"\r\n");
        let remote = async {
            let mut bytes = [0; 14];
            peer.read_exact(&mut bytes).await.unwrap();
            peer.write_all(&wire).await.unwrap();
        };
        let (reply, ()) = tokio::join!(client.command_value(&[b"ping"]), remote);
        assert_eq!(
            reply.unwrap(),
            Value::Simple(wire[1..wire.len() - 2].to_vec())
        );
        assert!(client.buffer.capacity() <= 64 * 1024);
    }
}

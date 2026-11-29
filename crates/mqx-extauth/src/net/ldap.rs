use std::time::Duration;

use ldap3::{
    Ldap, LdapConnAsync, Scope, SearchResult,
    result::{LdapError, Result},
};
use tokio::{sync::Mutex, task::JoinHandle, time::timeout};
use url::Url;

const BUDGET: Duration = Duration::from_secs(60);

pub(crate) struct Connection {
    ldap: Ldap,
    driver: JoinHandle<()>,
}

impl Connection {
    pub(crate) async fn open(url: &Url) -> Result<Self> {
        let (conn, ldap) = timeout(BUDGET, LdapConnAsync::from_url(url)).await??;
        let driver = tokio::spawn(async move {
            let _ = conn.drive().await;
        });
        Ok(Self { ldap, driver })
    }

    pub(crate) async fn bind(&mut self, dn: &str, password: &str) -> Result<()> {
        timeout(BUDGET, self.ldap.simple_bind(dn, password))
            .await??
            .success()?;
        Ok(())
    }

    pub(crate) async fn unbind(&mut self) -> Result<()> {
        timeout(BUDGET, self.ldap.unbind()).await?
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // Dropping just Ldap does not interrupt a driver blocked sending to
        // the socket. Cancel the driver on timeout, cancellation, or reload.
        self.driver.abort();
    }
}

pub(crate) struct Service {
    url: Url,
    dn: String,
    password: String,
    connection: Mutex<Option<Connection>>,
}

impl Service {
    pub(crate) fn new(url: Url, dn: &str, password: &str, connection: Connection) -> Self {
        Self {
            url,
            dn: dn.into(),
            password: password.into(),
            connection: Mutex::new(Some(connection)),
        }
    }

    pub(crate) async fn search<S: AsRef<str> + Send + Sync>(
        &self,
        base: &str,
        scope: Scope,
        filter: &str,
        attrs: &[S],
    ) -> Result<SearchResult> {
        // Each network step has a deadline; queueing behind stalled searches
        // must have one too, or waiting for the service socket can dominate it.
        let mut saved = timeout(BUDGET, self.connection.lock()).await?;
        let mut conn = match saved.take().filter(|conn| !conn.driver.is_finished()) {
            Some(mut conn) => {
                match timeout(BUDGET, conn.ldap.search(base, scope, filter, attrs)).await? {
                    Ok(result) => {
                        *saved = Some(conn);
                        return Ok(result);
                    }
                    Err(LdapError::FilterParsing) => {
                        *saved = Some(conn);
                        return Err(LdapError::FilterParsing);
                    }
                    // be-ldap.c: be_ldap_getuser and ldap.go: GetUser both
                    // search under the service identity. Rebind if the old
                    // socket died before it could complete the search.
                    Err(_) => {
                        drop(conn);
                        self.reopen().await?
                    }
                }
            }
            None => self.reopen().await?,
        };
        let result = timeout(BUDGET, conn.ldap.search(base, scope, filter, attrs)).await??;
        *saved = Some(conn);
        Ok(result)
    }

    async fn reopen(&self) -> Result<Connection> {
        let mut conn = Connection::open(&self.url).await?;
        conn.bind(&self.dn, &self.password).await?;
        Ok(conn)
    }

    pub(crate) async fn close(&self) -> Result<()> {
        let connection = timeout(BUDGET, self.connection.lock()).await?.take();
        if let Some(mut conn) = connection {
            conn.unbind().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    async fn request(peer: &mut TcpStream, operation: u8) -> u8 {
        assert_eq!(peer.read_u8().await.unwrap(), 0x30);
        let mut body = vec![0; usize::from(peer.read_u8().await.unwrap())];
        peer.read_exact(&mut body).await.unwrap();
        assert_eq!(&body[..2], &[2, 1]);
        assert_eq!(body[3], operation);
        body[2]
    }

    async fn success(peer: &mut TcpStream, id: u8, operation: u8) {
        peer.write_all(&[0x30, 12, 2, 1, id, operation, 7, 10, 1, 0, 4, 0, 4, 0])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn ldap_search_rebinds_after_service_connection_is_closed() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = Url::parse(&format!("ldap://{}", listener.local_addr().unwrap())).unwrap();
        let remote = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let bind = request(&mut socket, 0x60).await;
            success(&mut socket, bind, 0x61).await;
            drop(socket);
            let (mut socket, _) = listener.accept().await.unwrap();
            let bind = request(&mut socket, 0x60).await;
            success(&mut socket, bind, 0x61).await;
            let search = request(&mut socket, 0x63).await;
            success(&mut socket, search, 0x65).await;
        });
        let mut conn = Connection::open(&url).await.unwrap();
        conn.bind("cn=service", "secret").await.unwrap();
        let service = Service::new(url, "cn=service", "secret", conn);
        let result = service
            .search("dc=example", Scope::Subtree, "(uid=client)", &["dn"])
            .await
            .unwrap();
        assert!(result.success().unwrap().0.is_empty());
        remote.await.unwrap();
    }

    #[tokio::test]
    async fn timed_out_ldap_search_closes_the_transport() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = Url::parse(&format!("ldap://{}", listener.local_addr().unwrap())).unwrap();
        let (conn, peer) = tokio::join!(Connection::open(&url), listener.accept());
        let (mut peer, _) = peer.unwrap();
        let service = Service::new(url, "", "", conn.unwrap());
        tokio::time::pause();
        let search = service.search("dc=example", Scope::Subtree, "(uid=client)", &["dn"]);
        tokio::pin!(search);
        assert!(futures_util::poll!(&mut search).is_pending());
        tokio::time::advance(BUDGET).await;
        assert!(matches!(search.await, Err(LdapError::Timeout { .. })));
        // No later caller can inherit a socket with an abandoned search.
        let mut remainder = Vec::new();
        peer.read_to_end(&mut remainder).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn ldap_search_waiting_for_the_service_socket_can_time_out() {
        let service = Service {
            url: Url::parse("ldap://localhost").unwrap(),
            dn: String::new(),
            password: String::new(),
            connection: Mutex::new(None),
        };
        let _active_search = service.connection.lock().await;
        let search = service.search("dc=example", Scope::Subtree, "(uid=client)", &["dn"]);
        let result = timeout(BUDGET + Duration::from_secs(1), search).await;
        assert!(matches!(result, Ok(Err(LdapError::Timeout { .. }))));
    }
}

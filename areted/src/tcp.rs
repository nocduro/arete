use std::io::Result as IoResult;
use std::net::SocketAddr;

use salvo::conn::tcp::TcpCoupler;
use salvo::conn::{Accepted, Acceptor, Holding, Listener, StraightStream};
use salvo::fuse::{ArcFuseFactory, FuseInfo, TransProto};
use salvo::http::Version;
use salvo::http::uri::Scheme;
use tokio::net::{TcpListener as TokioTcpListener, TcpStream, ToSocketAddrs};

/// A TCP listener that sets `TCP_NODELAY` on every accepted connection.
///
/// Salvo's built-in `TcpListener` does not set this, which causes ~40ms
/// delays from Nagle's algorithm interacting with TCP delayed ACK.
pub struct NoDelayTcpListener<T> {
    local_addr: T,
}

impl<T: ToSocketAddrs + Send + 'static> NoDelayTcpListener<T> {
    pub fn new(local_addr: T) -> Self {
        Self { local_addr }
    }
}

impl<T: ToSocketAddrs + Send + 'static> Listener for NoDelayTcpListener<T> {
    type Acceptor = NoDelayTcpAcceptor;

    async fn try_bind(self) -> salvo::Result<Self::Acceptor> {
        let inner = TokioTcpListener::bind(self.local_addr).await?;
        let holdings = vec![Holding {
            local_addr: inner.local_addr()?.into(),
            http_versions: vec![Version::HTTP_11],
            http_scheme: Scheme::HTTP,
        }];
        Ok(NoDelayTcpAcceptor { inner, holdings })
    }
}

pub struct NoDelayTcpAcceptor {
    inner: TokioTcpListener,
    holdings: Vec<Holding>,
}

impl Acceptor for NoDelayTcpAcceptor {
    type Coupler = TcpCoupler<StraightStream<TcpStream>>;
    type Stream = StraightStream<TcpStream>;

    fn holdings(&self) -> &[Holding] {
        &self.holdings
    }

    async fn accept(
        &mut self,
        fuse_factory: Option<ArcFuseFactory>,
    ) -> IoResult<Accepted<Self::Coupler, Self::Stream>> {
        self.inner.accept().await.map(move |(conn, remote_addr)| {
            let _ = conn.set_nodelay(true);
            let local_addr: SocketAddr = self.holdings[0]
                .local_addr
                .clone()
                .into_std()
                .expect("valid socket addr");
            let fusewire = fuse_factory.map(|f| {
                f.create(FuseInfo {
                    trans_proto: TransProto::Tcp,
                    remote_addr: remote_addr.into(),
                    local_addr: local_addr.into(),
                })
            });
            Accepted {
                coupler: TcpCoupler::new(),
                stream: StraightStream::new(conn, fusewire.clone()),
                fusewire,
                remote_addr: remote_addr.into(),
                local_addr: local_addr.into(),
                http_scheme: Scheme::HTTP,
            }
        })
    }
}

//! A minimal upstream for the benchmark: one fixed response, HTTP/1.1
//! keep-alive, no parsing beyond finding the end of the request head.
//!
//! It exists so that a measurement of the gateway is not a measurement of
//! whatever was standing in for a backend.
//!
//!     cargo run --release --example upstream -- 127.0.0.1:9000

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 17\r\n\r\n{\"upstream\":true}";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:9000".to_owned());

    let listener = TcpListener::bind(&addr).await?;
    eprintln!("upstream on {addr}");

    loop {
        let (mut stream, _) = listener.accept().await?;

        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);

            let mut buffer = Vec::with_capacity(8_192);
            let mut chunk = [0_u8; 8_192];

            loop {
                let read = match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => read,
                };

                buffer.extend_from_slice(&chunk[..read]);

                // Answer once per request head in the buffer, so a
                // pipelined client is not left waiting.
                while let Some(end) = find_head_end(&buffer) {
                    buffer.drain(..end);

                    if stream.write_all(RESPONSE).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

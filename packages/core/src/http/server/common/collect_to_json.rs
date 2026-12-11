use crate::http::server::common::error::AppError;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use serde::de::DeserializeOwned;

pub(crate) trait CollectToJson {
    async fn collect_to_json<T: DeserializeOwned>(self) -> Result<T, AppError>;
}

impl CollectToJson for Incoming {
    async fn collect_to_json<T: DeserializeOwned>(self) -> Result<T, AppError> {
        let bytes = self.collect().await?.to_bytes();
        serde_json::from_slice::<T>(&bytes).map_err(|err| {
            tracing::warn!("Failed to parse JSON body: {err:#}");
            AppError::BadRequest("Invalid JSON body".to_string())
        })
    }
}


#[cfg(test)]
mod security_validation_tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // Regression-style proof: the production CollectToJson implementation
    // accepts and materializes a body far larger than ordinary JSON metadata,
    // because it calls Incoming::collect() without a byte limit.
    #[tokio::test]
    async fn accepts_twelve_mib_json_body_without_a_size_limit() {
        const BODY_BYTES: usize = 12 * 1024 * 1024;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|request: Request<Incoming>| async move {
                let response = match request
                    .into_body()
                    .collect_to_json::<serde_json::Value>()
                    .await
                {
                    Ok(value) => {
                        let length = value["data"].as_str().unwrap().len();
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(length.to_string())))
                            .unwrap()
                    }
                    Err(_) => Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::new(Bytes::from_static(b"rejected")))
                        .unwrap(),
                };
                Ok::<_, std::convert::Infallible>(response)
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });

        let payload = format!(r#"{{"data":"{}"}}"#, "A".repeat(BODY_BYTES));
        let mut client = TcpStream::connect(address).await.unwrap();
        let headers = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        client.write_all(headers.as_bytes()).await.unwrap();
        client.write_all(payload.as_bytes()).await.unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.contains("200 OK"), "unexpected response: {response}");
        assert!(
            response.contains(&BODY_BYTES.to_string()),
            "server did not report the complete body length: {response}"
        );
        server.await.unwrap();
    }
}

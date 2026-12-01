//! Stats wire fields match Xray-core 26.11.9 app/stats/command/command.proto.
use crate::Result;
use prost::Message;
use serde_json::{json, Value};
use std::time::Duration;
#[derive(Clone, PartialEq, Message)]
struct QueryStatsRequest {
    #[prost(string, tag = "1")]
    pattern: String,
    #[prost(bool, tag = "2")]
    reset: bool,
}
#[derive(Clone, PartialEq, Message)]
struct Stat {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int64, tag = "2")]
    value: i64,
}
#[derive(Clone, PartialEq, Message)]
struct QueryStatsResponse {
    #[prost(message, repeated, tag = "1")]
    stat: Vec<Stat>,
}
pub async fn statistics(port: u16) -> Result<Value> {
    let endpoint = tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{port}"))?
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(1));
    let channel = endpoint.connect().await?;
    let mut client = tonic::client::Grpc::new(channel).max_decoding_message_size(1024 * 1024);
    client.ready().await.map_err(|_| "Xray API not ready")?;
    let response: tonic::Response<QueryStatsResponse> = client
        .unary(
            tonic::Request::new(QueryStatsRequest {
                pattern: "outbound>>>".into(),
                reset: false,
            }),
            tonic::codegen::http::uri::PathAndQuery::from_static(
                "/xray.app.stats.command.StatsService/QueryStats",
            ),
            tonic::codec::ProstCodec::default(),
        )
        .await?;
    let mut out = json!({});
    for stat in response.into_inner().stat {
        let parts: Vec<_> = stat.name.split(">>>").collect();
        if parts.len() == 4 && parts[0] == "outbound" && parts[2] == "traffic" {
            out[parts[1]][parts[3]] = json!(stat.value.max(0) as u64);
        }
    }
    Ok(out)
}

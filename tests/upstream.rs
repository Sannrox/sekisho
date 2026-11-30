//! The upstream client against an engine that speaks one-shot JSON MCP: one
//! POST body, one JSON reply, 204 for a notification, no session id, no GET
//! stream, protocol `2024-11-05`.

use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use sekisho::config::UpstreamConfig;

const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

/// Every message the engine received, with the namespace header it carried.
type Received = Arc<Mutex<Vec<(serde_json::Value, Option<String>)>>>;

async fn engine() -> (UpstreamConfig, Received) {
    let received = Received::default();
    let log = received.clone();
    let app = axum::Router::new().route(
        "/mcp",
        axum::routing::post(move |headers: HeaderMap, body: axum::body::Bytes| {
            let log = log.clone();
            async move {
                let message: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let namespace = headers
                    .get("x-sekai-namespace")
                    .map(|value| value.to_str().unwrap().to_string());
                log.lock().unwrap().push((message.clone(), namespace));
                let Some(id) = message.get("id").cloned() else {
                    return StatusCode::NO_CONTENT.into_response();
                };
                let result = match message["method"].as_str() {
                    Some("initialize") => serde_json::json!({
                        "protocolVersion": "2024-11-05",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "engine", "version": "1" },
                    }),
                    Some("tools/list") => serde_json::json!({
                        "tools": [{ "name": "search", "inputSchema": { "type": "object" } }],
                    }),
                    Some("tools/call") => serde_json::json!({
                        "content": [{ "type": "text", "text": "found" }],
                    }),
                    _ => return StatusCode::BAD_REQUEST.into_response(),
                };
                axum::Json(serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                    .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let upstream = UpstreamConfig {
        name: "engine".into(),
        url: format!("http://{address}/mcp"),
        token_file: None,
        audience: Some("engine".into()),
        namespace: Some("acme".into()),
    };
    (upstream, received)
}

fn methods(received: &Received) -> Vec<String> {
    received
        .lock()
        .unwrap()
        .iter()
        .map(|(message, _)| message["method"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_call_names_the_namespace_and_needs_no_session() {
    let (upstream, received) = engine().await;
    let result = sekisho::upstream::call_tool(
        &upstream,
        "search",
        None,
        "delegated".into(),
        Some(axum::http::HeaderValue::from_static("acme")),
        TRACEPARENT,
        None,
    )
    .await
    .unwrap();
    assert_eq!(result.content[0].as_text().unwrap().text, "found");
    assert_eq!(
        methods(&received),
        ["initialize", "notifications/initialized", "tools/call"],
        "the 204 notification is not retried as a handshake"
    );
    assert!(
        received
            .lock()
            .unwrap()
            .iter()
            .all(|(_, namespace)| namespace.as_deref() == Some("acme")),
        "every message of the call carries the namespace"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_are_listed_from_a_json_reply_in_the_configured_namespace() {
    let (upstream, received) = engine().await;
    let tools = sekisho::upstream::list_tools(&upstream, None)
        .await
        .unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].0, "search");
    assert_eq!(
        methods(&received),
        ["initialize", "notifications/initialized", "tools/list"]
    );
    assert!(
        received
            .lock()
            .unwrap()
            .iter()
            .all(|(_, namespace)| namespace.as_deref() == Some("acme")),
        "every message of the listing carries the namespace"
    );
}

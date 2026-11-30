//! MCP client calls to an upstream server: list its tools, call one.
//!
//! Each call opens a short stateless connection. The listing token is only
//! used to list tools on an engine upstream. A tool call carries the delegated
//! token exchanged for that caller and tool ([`crate::exchange`]), or the
//! destination credential on an egress upstream, never a credential the
//! agent could read. Engine requests also name the engine namespace
//! (`x-sekai-namespace`): the upstream's configured one when listing, the
//! delegated token's on a call.
//!
//! The transport is Streamable HTTP, which also reaches engines that answer
//! each request with one JSON body, a notification with 204, and never issue
//! a session id.

use std::collections::HashMap;
use std::path::Path;

use axum::http::{HeaderName, HeaderValue};

use rmcp::model::{CallToolRequestParams, CallToolResult, ClientConfig, JsonObject};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ServiceExt as _, service::RunningService};

use crate::config::UpstreamConfig;
use crate::registry::ToolVersion;

const NAMESPACE_HEADER: &str = "x-sekai-namespace";

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("upstream {upstream}: {message}")]
    Call { upstream: String, message: String },
}

fn error(upstream: &UpstreamConfig, message: impl std::fmt::Display) -> UpstreamError {
    UpstreamError::Call {
        upstream: upstream.name.clone(),
        message: message.to_string(),
    }
}

pub(crate) fn timed_out_call(upstream: &UpstreamConfig) -> UpstreamError {
    error(upstream, "tool call exceeded the execution time limit")
}

pub(crate) fn timed_out(upstream: &UpstreamConfig) -> UpstreamError {
    error(upstream, "tool listing timed out")
}

async fn connect(
    upstream: &UpstreamConfig,
    bearer: Option<String>,
    headers: HashMap<HeaderName, HeaderValue>,
    client: Option<reqwest::Client>,
) -> Result<RunningService<rmcp::RoleClient, ClientConfig>, UpstreamError> {
    let mut transport =
        StreamableHttpClientTransportConfig::with_uri(upstream.url.clone()).custom_headers(headers);
    if let Some(bearer) = bearer {
        transport = transport.auth_header(bearer);
    }
    let transport = match client {
        Some(client) => StreamableHttpClientTransport::with_client(client, transport),
        None => StreamableHttpClientTransport::from_config(transport),
    };
    ClientConfig::default()
        .serve(transport)
        .await
        .map_err(|e| error(upstream, e))
}

fn read_token(path: &Path) -> std::io::Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

/// The upstream's current tools as registry versions.
pub async fn list_tools(
    upstream: &UpstreamConfig,
    client: Option<reqwest::Client>,
) -> Result<Vec<(String, ToolVersion)>, UpstreamError> {
    let bearer = upstream
        .token_file
        .as_deref()
        .map(read_token)
        .transpose()
        .map_err(|e| error(upstream, e))?;
    let mut headers = HashMap::new();
    if let Some(namespace) = &upstream.namespace {
        let value = HeaderValue::from_str(namespace).map_err(|e| error(upstream, e))?;
        headers.insert(HeaderName::from_static(NAMESPACE_HEADER), value);
    }
    let client = connect(upstream, bearer, headers, client).await?;
    let tools = client
        .list_all_tools()
        .await
        .map_err(|e| error(upstream, e));
    let _ = client.cancel().await;
    Ok(tools?
        .into_iter()
        .map(|tool| {
            (
                tool.name.to_string(),
                ToolVersion {
                    description: tool.description.map(|text| text.to_string()),
                    input_schema: serde_json::Value::Object((*tool.input_schema).clone()),
                },
            )
        })
        .collect())
}

/// `namespace` is set on engine calls, from the delegated token's scope.
pub async fn call_tool(
    upstream: &UpstreamConfig,
    tool: &str,
    arguments: Option<JsonObject>,
    delegated_token: String,
    namespace: Option<HeaderValue>,
    traceparent: &str,
    client: Option<reqwest::Client>,
) -> Result<CallToolResult, UpstreamError> {
    let mut headers = HashMap::new();
    if let Ok(value) = HeaderValue::from_str(traceparent) {
        headers.insert(HeaderName::from_static("traceparent"), value);
    }
    if let Some(namespace) = namespace {
        headers.insert(HeaderName::from_static(NAMESPACE_HEADER), namespace);
    }
    let client = connect(upstream, Some(delegated_token), headers, client).await?;
    let mut params = CallToolRequestParams::new(tool.to_string());
    params.arguments = arguments;
    let result = client
        .call_tool(params)
        .await
        .map_err(|e| error(upstream, e));
    let _ = client.cancel().await;
    result
}

pub mod args;
pub mod cancel;
pub mod env;
pub mod error;
pub mod peer;
pub mod protocol;
pub mod server;
pub mod tools;
pub mod transport;

pub use env::{McpDevice, McpEnv};
pub use error::{ToolError, ToolResult};

use crate::env::McpEnv as Env;

/// `airhand mcp`：stdio MCP 服务，返回进程退出码
pub fn run_stdio(env: Env) -> i32 {
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("airhand mcp: can't start the async runtime: {e}");
            return 1;
        }
    };
    rt.block_on(async {
        let server = server::McpServer::new(env);
        let reader = tokio::io::BufReader::new(tokio::io::stdin());
        let writer = tokio::io::stdout();
        match transport::stdio::serve(reader, writer, server).await {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("airhand mcp: {e}");
                1
            }
        }
    })
}

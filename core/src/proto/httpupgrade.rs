//! HTTPUpgrade 传输（Xray `httpupgrade`）。
//!
//! 和 WebSocket 的唯一区别：**回 101 之后就是裸流，不再有 ws 帧**。
//! 因此握手请求可以省掉 `Sec-WebSocket-Key` / `Sec-WebSocket-Accept`，
//! 但对端仍要求 `Upgrade` 与 `Connection` 头。
//!
//! 之所以值得单独支持：机场把 ws 换成 httpupgrade 常被用来绕过对 ws 握手的特征识别，
//! 而解析侧一旦不认这个 type，整条节点会被丢掉。

use crate::logging;
use crate::outbound::{io_err, BoxStream, PrefixedStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 握手响应头上限；超过视为畸形，避免无限读。
const MAX_HEAD: usize = 8192;

pub async fn wrap(
    mut stream: BoxStream,
    path: &str,
    host: &str,
    early_data: &[u8],
) -> std::io::Result<BoxStream> {
    if path.contains(['\r', '\n', '\0']) || host.contains(['\r', '\n', '\0']) {
        return Err(io_err("HTTPUpgrade 握手参数包含非法换行或空字符"));
    }
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}", path)
    };
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n",
        path, host
    );
    // 部分服务端会检查 ws 版本头，带上更稳；值不参与校验。
    req.push_str("Sec-WebSocket-Version: 13\r\n");
    req.push_str("User-Agent: Mozilla/5.0 (Linux; Android 14)\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut resp = Vec::new();
    let mut buf = [0u8; 1024];
    let mut scan_from = 0usize;
    let end = loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(io_err("HTTPUpgrade 握手被关闭"));
        }
        resp.extend_from_slice(&buf[..n]);
        if let Some(pos) = resp[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            break scan_from + pos + 4;
        }
        scan_from = resp.len().saturating_sub(3);
        if resp.len() > MAX_HEAD {
            return Err(io_err("HTTPUpgrade 响应过长"));
        }
    };
    let head = String::from_utf8_lossy(&resp[..end]);
    if !(head.starts_with("HTTP/1.1 101") || head.starts_with("HTTP/1.0 101")) {
        return Err(io_err(format!(
            "HTTPUpgrade 握手失败: {}",
            head.lines().next().unwrap_or("")
        )));
    }

    // 101 头部之后紧跟的数据属于上层协议（VLESS/VMess 首包），必须保留。
    let mut leftover = early_data.to_vec();
    leftover.extend_from_slice(&resp[end..]);
    logging::info(
        "httpupgrade",
        format!(
            "已建立 {}",
            path.split('?').next().unwrap_or(&path)
        ),
    );
    Ok(Box::new(PrefixedStream::new(leftover, stream)))
}

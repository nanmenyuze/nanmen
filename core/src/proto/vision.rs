//! XTLS Vision 兼容层（`flow=xtls-rprx-vision`）。
//!
//! Xray 服务端的 Vision 帧在 TLS 应用数据之上再加一层：
//! `[首次 16B UUID][command 1B][contentLen 2B BE][paddingLen 2B BE][content][padding]`。
//! 命令 0=continue、1=end、2=direct。这里做客户端侧的封包/解包；
//! 不启用 direct splice，保持 continue/end 模式即可与 Xray 服务端互通。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::outbound::{io_err, BoxStream};

const CMD_CONTINUE: u8 = 0;
const CMD_END: u8 = 1;
const CMD_DIRECT: u8 = 2;
const MAX_CONTENT: usize = 65535;

pub fn wrap(inner: BoxStream, uuid: [u8; 16]) -> BoxStream {
    Box::new(VisionStream {
        inner,
        uuid,
        write_uuid_pending: true,
        pending_out: Vec::new(),
        pending_out_pos: 0,
        pending_accept: 0,
        read_buf: Vec::new(),
        plain: Vec::new(),
        state: ReadState::Uuid,
        first_frame: true,
        direct: false,
        net_buf: [0u8; 4096],
    })
}

#[derive(Debug)]
enum ReadState {
    Uuid,
    Header,
    Content { need: usize, padding: usize },
    Padding(usize),
}

struct VisionStream {
    inner: BoxStream,
    uuid: [u8; 16],
    write_uuid_pending: bool,
    pending_out: Vec<u8>,
    pending_out_pos: usize,
    pending_accept: usize,
    read_buf: Vec<u8>,
    plain: Vec<u8>,
    state: ReadState,
    first_frame: bool,
    direct: bool,
    net_buf: [u8; 4096],
}

impl VisionStream {
    fn build_frame(&mut self, content: &[u8], command: u8) -> Vec<u8> {
        let mut padding = if self.write_uuid_pending {
            (900usize.saturating_sub(content.len()) + rand::thread_rng().gen_range(0..500))
                .min(4096)
        } else if content.len() < 900 {
            rand::thread_rng().gen_range(0..128)
        } else {
            0
        };
        if padding > 65535 {
            padding = 65535;
        }
        let mut frame = Vec::with_capacity(21 + content.len() + padding);
        if self.write_uuid_pending {
            frame.extend_from_slice(&self.uuid);
            self.write_uuid_pending = false;
        }
        frame.push(command);
        frame.extend_from_slice(&(content.len() as u16).to_be_bytes());
        frame.extend_from_slice(&(padding as u16).to_be_bytes());
        frame.extend_from_slice(content);
        frame.resize(frame.len() + padding, 0);
        frame
    }

    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_out_pos < self.pending_out.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.pending_out[self.pending_out_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io_err("Vision: 底层流写返回 0")));
                }
                Poll::Ready(Ok(n)) => self.pending_out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_out.clear();
        self.pending_out_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn consume_frames(&mut self) -> io::Result<()> {
        loop {
            if self.direct {
                self.plain.append(&mut self.read_buf);
                return Ok(());
            }
            match self.state {
                ReadState::Uuid => {
                    if self.read_buf.len() < 16 {
                        return Ok(());
                    }
                    if self.first_frame && self.read_buf[..16] != self.uuid {
                        // 服务端没有按 Vision 封装（例如已切 direct），按裸流处理。
                        self.direct = true;
                        continue;
                    }
                    self.read_buf.drain(..16);
                    self.first_frame = false;
                    self.state = ReadState::Header;
                }
                ReadState::Header => {
                    if self.read_buf.len() < 5 {
                        return Ok(());
                    }
                    let command = self.read_buf[0];
                    let content_len =
                        u16::from_be_bytes([self.read_buf[1], self.read_buf[2]]) as usize;
                    let padding_len =
                        u16::from_be_bytes([self.read_buf[3], self.read_buf[4]]) as usize;
                    self.read_buf.drain(..5);
                    if command == CMD_DIRECT {
                        self.direct = true;
                        continue;
                    }
                    if content_len == 0 {
                        self.state = ReadState::Padding(padding_len);
                    } else {
                        self.state = ReadState::Content {
                            need: content_len,
                            padding: padding_len,
                        };
                    }
                }
                ReadState::Content { need, padding } => {
                    if self.read_buf.is_empty() {
                        return Ok(());
                    }
                    let take = need.min(self.read_buf.len());
                    self.plain.extend_from_slice(&self.read_buf[..take]);
                    self.read_buf.drain(..take);
                    let left = need - take;
                    self.state = if left == 0 {
                        ReadState::Padding(padding)
                    } else {
                        ReadState::Content {
                            need: left,
                            padding,
                        }
                    };
                }
                ReadState::Padding(need) => {
                    if need == 0 {
                        self.state = ReadState::Header;
                        continue;
                    }
                    if self.read_buf.is_empty() {
                        return Ok(());
                    }
                    let take = need.min(self.read_buf.len());
                    self.read_buf.drain(..take);
                    let left = need - take;
                    self.state = if left == 0 {
                        ReadState::Header
                    } else {
                        ReadState::Padding(left)
                    };
                }
            }
        }
    }

    fn fill_plain_from_buf(&mut self, buf: &mut ReadBuf<'_>) {
        let take = self.plain.len().min(buf.remaining());
        buf.put_slice(&self.plain[..take]);
        self.plain.drain(..take);
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.plain.is_empty() {
            this.fill_plain_from_buf(buf);
            return Poll::Ready(Ok(()));
        }
        loop {
            this.consume_frames()?;
            if !this.plain.is_empty() {
                this.fill_plain_from_buf(buf);
                return Poll::Ready(Ok(()));
            }
            let mut net = ReadBuf::new(&mut this.net_buf);
            match Pin::new(&mut this.inner).poll_read(cx, &mut net) {
                Poll::Ready(Ok(())) => {
                    let n = net.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_buf.extend_from_slice(net.filled());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending_out.is_empty() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(MAX_CONTENT);
            this.pending_accept = take;
            this.pending_out = this.build_frame(&buf[..take], CMD_CONTINUE);
            this.pending_out_pos = 0;
        }
        match this.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => {
                let n = this.pending_accept;
                this.pending_accept = 0;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_out.is_empty() {
            match this.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        if this.pending_out.is_empty() && !this.write_uuid_pending {
            this.pending_out = this.build_frame(&[], CMD_END);
            this.pending_out_pos = 0;
        }
        match this.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

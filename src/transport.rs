use serde_json::Value;
use std::io::{self, BufRead, Read, Write};

/// Default hard upper bound (4 MiB) on a single JSON-RPC frame over stdio transport.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Transport abstraction so stdio ships in v1 and Streamable HTTP plugs in cleanly later.
pub trait JsonRpcTransport {
    fn read_message(&mut self) -> io::Result<Option<Value>>;
    fn write_message(&mut self, msg: &Value) -> io::Result<()>;
}

pub struct StdioTransport<R: BufRead, W: Write> {
    reader: R,
    writer: W,
    max_frame_bytes: usize,
    raw_buf: Vec<u8>,
}

impl<R: BufRead, W: Write> StdioTransport<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self::with_max_frame_bytes(reader, writer, DEFAULT_MAX_FRAME_BYTES)
    }

    pub fn with_max_frame_bytes(reader: R, writer: W, max_frame_bytes: usize) -> Self {
        Self {
            reader,
            writer,
            max_frame_bytes,
            raw_buf: Vec::new(),
        }
    }

    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }
}

impl<R: BufRead, W: Write> JsonRpcTransport for StdioTransport<R, W> {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        let limit = self.max_frame_bytes.saturating_add(1) as u64;
        loop {
            self.raw_buf.clear();
            let n = (&mut self.reader)
                .take(limit)
                .read_until(b'\n', &mut self.raw_buf)?;
            if n == 0 {
                return Ok(None);
            }
            if self.raw_buf.len() > self.max_frame_bytes {
                self.raw_buf.clear();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "MCP JSON-RPC frame exceeds max_frame_bytes ({})",
                        self.max_frame_bytes
                    ),
                ));
            }
            let line = std::str::from_utf8(&self.raw_buf).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid UTF-8 in MCP JSON-RPC frame: {e}"),
                )
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val: Value = serde_json::from_str(trimmed)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(Some(val));
        }
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        let line = serde_json::to_string(msg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let wire_len = line.len().saturating_add(1);
        if wire_len > self.max_frame_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "outbound MCP JSON-RPC frame ({wire_len} bytes) exceeds max_frame_bytes ({})",
                    self.max_frame_bytes
                ),
            ));
        }
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }
}

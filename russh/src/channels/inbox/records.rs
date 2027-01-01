//! One ordered record per message, without retaining a ChannelMsg and a
//! separate allocation for each byte of a fragmented data stream.
use std::collections::LinkedList;

use crate::ChannelMsg;

const BLOCK: usize = 16 * 1024;
const CONTROL: u8 = 0;
const BYTE: u8 = 1;
const EXT_BYTE: u8 = 2;
const DATA: u8 = 3;
const EXT_DATA: u8 = 4;

#[derive(Debug, Default)]
pub(super) struct Records {
    blocks: LinkedList<Vec<u8>>,
    offset: usize,
    controls: LinkedList<ChannelMsg>,
    pub(super) payload: u32,
}

impl Records {
    // Both headers and bodies can span blocks. Only the first and last
    // blocks have slack, and an empty queue reuses at most one block.
    fn append(&mut self, mut src: &[u8]) {
        while !src.is_empty() {
            let tail = match self.blocks.back_mut() {
                Some(block) if block.len() < BLOCK => block,
                _ => {
                    self.blocks.push_back(Vec::with_capacity(BLOCK));
                    continue;
                }
            };
            let (part, rest) = src.split_at(src.len().min(BLOCK - tail.len()));
            tail.extend_from_slice(part);
            src = rest;
        }
    }

    pub(super) fn push(&mut self, message: ChannelMsg) {
        let (ext, data) = match message {
            ChannelMsg::Data { data } => (None, data),
            ChannelMsg::ExtendedData { ext, data } => (Some(ext), data),
            other => {
                self.controls.push_back(other);
                self.append(&[CONTROL]);
                return;
            }
        };
        // The engine already debited the u32 receive window. Empty data
        // never enters this queue. At most six record bytes per payload
        // byte, even for a stream of distinct one-byte extensions.
        let len = data.len() as u32;
        let tag = match (len, ext) {
            (1, None) => BYTE,
            (1, Some(_)) => EXT_BYTE,
            (_, None) => DATA,
            (_, Some(_)) => EXT_DATA,
        };
        self.append(&[tag]);
        if len != 1 {
            self.append(&len.to_be_bytes());
        }
        if let Some(code) = ext {
            self.append(&code.to_be_bytes());
        }
        self.append(&data);
        self.payload += len;
    }

    // Only pop reads these private records, under the same lock as push.
    fn read(&mut self, mut dst: &mut [u8]) {
        while !dst.is_empty() {
            let Some(head) = self.blocks.front_mut() else {
                unreachable!("push writes a complete record");
            };
            let (_, remaining) = head.split_at(self.offset);
            let n = remaining.len().min(dst.len());
            let (part, rest) = dst.split_at_mut(n);
            part.copy_from_slice(remaining.split_at(n).0);
            dst = rest;
            self.offset += n;
            if self.offset == head.len() {
                self.offset = 0;
                head.clear();
                if self.blocks.len() > 1 {
                    self.blocks.pop_front();
                }
            }
        }
    }

    fn word(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.read(&mut bytes);
        u32::from_be_bytes(bytes)
    }

    pub(super) fn pop(&mut self) -> Option<ChannelMsg> {
        if self.payload == 0 && self.controls.is_empty() {
            return None;
        }
        let mut tag = [0];
        self.read(&mut tag);
        let [tag] = tag;
        if tag == CONTROL {
            return self.controls.pop_front();
        }
        let len = match tag {
            BYTE | EXT_BYTE => 1,
            DATA | EXT_DATA => self.word(),
            _ => unreachable!("push writes a known tag"),
        };
        let ext = matches!(tag, EXT_BYTE | EXT_DATA).then(|| self.word());
        let mut data = vec![0; len as usize];
        self.read(&mut data);
        self.payload -= len;
        let data = data.into();
        Some(match ext {
            Some(ext) => ChannelMsg::ExtendedData { ext, data },
            None => ChannelMsg::Data { data },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::inbox::Inbox;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use tokio::sync::Notify;

    fn inbox() -> Arc<Inbox> {
        Inbox::new(Arc::new(Notify::new()), 8)
    }

    fn take(queue: &Inbox) -> Option<ChannelMsg> {
        match queue.poll_recv(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(msg) => msg,
            Poll::Pending => None,
        }
    }

    #[test]
    fn split_headers_and_bodies_keep_each_packet_and_its_credit() {
        for left in 1..=10 {
            let queue = inbox();
            let first = BLOCK - left - 5;
            queue
                .send(ChannelMsg::Data {
                    data: vec![42; first].into(),
                })
                .unwrap();
            let body: Vec<_> = (0..2 * BLOCK + 11).map(|i| i as u8).collect();
            queue
                .send(ChannelMsg::ExtendedData {
                    ext: 0x01020304,
                    data: body.clone().into(),
                })
                .unwrap();
            queue
                .send(ChannelMsg::ExtendedData {
                    ext: 0x01020304,
                    data: vec![7].into(),
                })
                .unwrap();
            queue
                .send(ChannelMsg::Data {
                    data: vec![].into(),
                })
                .unwrap();
            queue.send(ChannelMsg::Eof).unwrap();
            let Some(ChannelMsg::Data { data: held }) = take(&queue) else {
                unreachable!();
            };
            assert_eq!(queue.take_consumed(), first as u32);
            assert!(
                matches!(take(&queue), Some(ChannelMsg::ExtendedData { ext: 0x01020304, data }) if data == body)
            );
            assert!(
                matches!(take(&queue), Some(ChannelMsg::ExtendedData { ext: 0x01020304, data }) if data.as_ref() == [7])
            );
            assert!(matches!(take(&queue), Some(ChannelMsg::Eof)));
            assert_eq!(queue.take_consumed(), body.len() as u32 + 1);
            assert_eq!(queue.state().queue.blocks.len(), 1);
            queue
                .send(ChannelMsg::Data {
                    data: vec![1; BLOCK].into(),
                })
                .unwrap();
            assert_eq!(held, vec![42; first]);
            queue.close_reader();
            assert!(queue.state().queue.blocks.is_empty());
        }
    }

    #[test]
    fn full_window_with_both_control_allowances_at_the_last_block_byte() {
        let queue = inbox();
        const WINDOW: usize = 256 * 1024;
        queue
            .send(ChannelMsg::Data {
                data: vec![0; BLOCK - 6].into(),
            })
            .unwrap();
        for new_size in 1..=128 {
            queue.send(ChannelMsg::WindowAdjusted { new_size }).unwrap();
        }
        assert!(matches!(take(&queue), Some(ChannelMsg::Data { .. })));
        assert_eq!(queue.take_consumed(), (BLOCK - 6) as u32);
        for i in 0..WINDOW {
            queue
                .send(ChannelMsg::ExtendedData {
                    data: vec![i as u8].into(),
                    ext: if i % 2 == 0 { 0 } else { u32::MAX },
                })
                .unwrap();
            if i < 128 {
                queue
                    .send(ChannelMsg::ExitStatus {
                        exit_status: i as u32,
                    })
                    .unwrap();
            }
        }
        assert_eq!(queue.state().queue.blocks.len(), 98);
        assert_eq!(queue.take_consumed(), 0);
        for n in 1..=128 {
            assert!(
                matches!(take(&queue), Some(ChannelMsg::WindowAdjusted { new_size }) if new_size == n)
            );
        }
        for i in 0..WINDOW {
            let code = if i % 2 == 0 { 0 } else { u32::MAX };
            assert!(
                matches!(take(&queue), Some(ChannelMsg::ExtendedData { data, ext }) if ext == code && data.as_ref() == [i as u8])
            );
            if i < 128 {
                assert!(
                    matches!(take(&queue), Some(ChannelMsg::ExitStatus { exit_status }) if exit_status == i as u32)
                );
            }
        }
        assert_eq!(queue.take_consumed(), WINDOW as u32);
        assert_eq!(queue.state().queue.blocks.len(), 1);
    }

    #[test]
    fn abandoning_a_partial_queue_returns_each_byte_once() {
        let queue = inbox();
        for len in [1, 2, BLOCK, BLOCK - 5] {
            queue
                .send(ChannelMsg::Data {
                    data: vec![0; len].into(),
                })
                .unwrap();
        }
        assert!(matches!(take(&queue), Some(ChannelMsg::Data { .. })));
        queue.close_reader();
        queue.close_reader();
        assert_eq!(queue.take_consumed(), (2 * BLOCK - 2) as u32);
        assert!(
            queue
                .send(ChannelMsg::Data {
                    data: vec![3].into()
                })
                .is_err()
        );
        assert_eq!(queue.take_consumed(), 1);
        assert_eq!(queue.take_consumed(), 0);
        assert!(queue.state().queue.blocks.is_empty());
    }
}

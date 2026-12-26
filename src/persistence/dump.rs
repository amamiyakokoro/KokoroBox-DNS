//! Narrow adapter for the v5.3.4 mosdns_cache_v2 wire format.
//! Only plain IN A/AAAA positives are eligible across process boundaries.
use flate2::{bufread::GzDecoder, Compression, GzBuilder};
use prost::Message;
use std::io::{self, Read, Write};

const FORMAT: &[u8] = b"mosdns_cache_v2";
const BLOCK_LIMIT: usize = 1 << 20;
pub const LIMIT: usize = 16 << 20;

#[derive(Clone, Message)]
struct Block {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<Entry>,
}

#[derive(Clone, Message)]
struct Entry {
    #[prost(bytes, tag = "1")]
    key: Vec<u8>,
    #[prost(bytes, tag = "2")]
    msg: Vec<u8>,
    #[prost(int64, tag = "3")]
    expires: i64,
    #[prost(int64, tag = "4")]
    answer_expires: i64,
    #[prost(int64, tag = "5")]
    stored: i64,
}

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (part, rest) = buf.split_at_checked(n)?;
    *buf = rest;
    Some(part)
}

// MosDNS packs names either literally or with RFC 1035 pointers.
fn skip_name(buf: &mut &[u8]) -> Option<()> {
    loop {
        match take(buf, 1)?[0] {
            0 => return Some(()),
            n @ 1..=63 => {
                take(buf, n.into())?;
            }
            192..=255 => return take(buf, 1).map(|_| ()),
            _ => return None,
        }
    }
}

fn positive_ttl(mut buf: &[u8]) -> Option<i64> {
    let header = take(&mut buf, 12)?;
    let answers = u16::from_be_bytes([header[6], header[7]]);
    if header[2] & 0xfa != 0x80
        || header[3] & 15 != 0
        || header[4..6] != [0, 1]
        || answers == 0
        || header[8..] != [0; 4]
    {
        return None;
    }
    skip_name(&mut buf)?;
    let question = take(&mut buf, 4)?;
    let len = match question {
        [0, 1, 0, 1] => 4,
        [0, 28, 0, 1] => 16,
        _ => return None,
    };
    let mut ttl = u32::MAX;
    for _ in 0..answers {
        skip_name(&mut buf)?;
        if take(&mut buf, 4)? != question {
            return None;
        }
        ttl = ttl.min(u32::from_be_bytes(take(&mut buf, 4)?.try_into().ok()?));
        if take(&mut buf, 2)? != [0, len] {
            return None;
        }
        take(&mut buf, len.into())?;
    }
    (buf.is_empty() && (1..=i32::MAX as u32).contains(&ttl)).then_some(ttl.into())
}

impl Entry {
    fn prepare(&mut self, now: i64) -> bool {
        if self.key.is_empty() || self.expires != self.answer_expires || self.expires <= now {
            return false;
        }
        let Some(ttl) = positive_ttl(&self.msg) else {
            return false;
        };
        // v5.3.4 writes the two absolute deadlines but omits msg_stored_time.
        // Recover the original second, never reset the age at a restart.
        let since = self.expires - ttl;
        if since <= 0 || since > now || (self.stored != 0 && self.stored != since) {
            return false;
        }
        self.stored = since;
        true
    }
}

pub fn empty() -> io::Result<Vec<u8>> {
    GzBuilder::new()
        .filename(FORMAT)
        .write(Vec::new(), Compression::fast())
        .finish()
}

#[derive(Default, serde::Serialize)]
pub(super) struct Stats {
    pub eligible: usize,
    skipped: usize,
    min_remaining_secs: Option<i64>,
    max_remaining_secs: Option<i64>,
}

// Repairing the omitted stored time can make an otherwise valid block grow.
// Split on entry boundaries, preserving order and accounting for every header.
fn write_block(mut block: Block, out: &mut impl Write, budget: &mut usize) -> io::Result<()> {
    if block.entries.is_empty() {
        return Ok(());
    }
    let n = block.encoded_len();
    if n > BLOCK_LIMIT {
        if block.entries.len() == 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let entries = block.entries.split_off(block.entries.len() / 2);
        write_block(block, out, budget)?;
        return write_block(Block { entries }, out, budget);
    }
    *budget = budget
        .checked_sub(8 + n)
        .ok_or(io::ErrorKind::InvalidData)?;
    out.write_all(&(n as u64).to_be_bytes())?;
    out.write_all(&block.encode_to_vec())
}

pub fn fresh(data: &[u8], now: i64) -> io::Result<Vec<u8>> {
    filter(data, now, &mut Stats::default())
}

pub(super) fn filter(data: &[u8], now: i64, stats: &mut Stats) -> io::Result<Vec<u8>> {
    let invalid = io::ErrorKind::InvalidData;
    let mut input = GzDecoder::new(data);
    if input.header().and_then(|h| h.filename()) != Some(FORMAT) {
        return Err(invalid.into());
    }
    let mut output = GzBuilder::new()
        .filename(FORMAT)
        .write(Vec::new(), Compression::fast());
    let mut remaining = LIMIT;
    let mut output_budget = LIMIT;
    let mut size = [0; 8];
    while input.read(&mut size[..1])? != 0 {
        input.read_exact(&mut size[1..])?;
        let n = usize::try_from(u64::from_be_bytes(size)).map_err(|_| invalid)?;
        if !(1..=BLOCK_LIMIT).contains(&n) {
            return Err(invalid.into());
        }
        remaining = remaining.checked_sub(n + 8).ok_or(invalid)?;
        let mut buf = vec![0; n];
        input.read_exact(&mut buf)?;
        let mut block = Block::decode(&buf[..]).map_err(|_| invalid)?;
        block.entries.retain_mut(|e| {
            if !e.prepare(now) {
                stats.skipped += 1;
                return false;
            }
            let left = e.expires - now;
            stats.eligible += 1;
            stats.min_remaining_secs = Some(left.min(stats.min_remaining_secs.unwrap_or(left)));
            stats.max_remaining_secs = Some(left.max(stats.max_remaining_secs.unwrap_or(left)));
            true
        });
        write_block(block, &mut output, &mut output_budget)?;
    }
    if !input.into_inner().is_empty() {
        return Err(invalid.into());
    }
    let bytes = output.finish()?;
    if bytes.len() > LIMIT {
        return Err(invalid.into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> Entry {
        let mut msg = vec![
            0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'x', 0, 0, 1, 0, 1,
        ];
        msg.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]);
        Entry {
            key: vec![1],
            msg,
            expires: 130,
            answer_expires: 130,
            stored: 0,
        }
    }

    fn pack(body: &[u8]) -> Vec<u8> {
        let mut encoder = GzBuilder::new()
            .filename(FORMAT)
            .write(Vec::new(), Compression::fast());
        encoder.write_all(body).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn age_survives_multiple_restarts_without_rebasing() {
        let body = Block {
            entries: vec![entry()],
        }
        .encode_to_vec();
        let data = pack(&[&(body.len() as u64).to_be_bytes()[..], &body].concat());
        let warm = fresh(&fresh(&data, 110).unwrap(), 129).unwrap();
        let mut buf = Vec::new();
        GzDecoder::new(&warm[..]).read_to_end(&mut buf).unwrap();
        let block = Block::decode(&buf[8..]).unwrap();
        assert_eq!(block.entries[0].stored, 100);
        assert_eq!(block.entries[0].expires, 130);
        assert_eq!(fresh(&warm, 130).unwrap(), pack(&[]));
        assert_eq!(fresh(&data, 99).unwrap(), pack(&[]));
        let mut lazy = entry();
        lazy.expires = 180;
        assert!(!lazy.prepare(110));
        let mut inconsistent = entry();
        inconsistent.stored = 101;
        assert!(!inconsistent.prepare(110));
    }

    #[test]
    fn plain_positives_only() {
        for (index, byte) in [
            (3, 0x83),
            (3, 0x82),
            (2, 0x83),
            (7, 0),
            (9, 1),
            (11, 1),
            (22, 5),
            (28, 0),
            (30, 16),
        ] {
            let mut e = entry();
            e.msg[index] = byte;
            assert!(!e.prepare(110));
        }
        let mut e = entry();
        for n in 0..e.msg.len() {
            assert_eq!(positive_ttl(&e.msg[..n]), None);
        }
        e.msg[7] = 2;
        let mut second = e.msg[19..].to_vec();
        second[9] = 20;
        e.msg.extend(second);
        assert_eq!(positive_ttl(&e.msg), Some(20));
        let mut v6 = entry();
        v6.msg[16] = 28;
        v6.msg[22] = 28;
        v6.msg[30] = 16;
        v6.msg.extend([0; 12]);
        assert!(v6.prepare(110));
    }

    #[test]
    fn report_excludes_expired_and_ineligible_entries_across_routes() {
        let mut stats = Stats::default();
        let mut later = entry();
        later.expires = 140;
        later.answer_expires = 140;
        let mut bad = entry();
        bad.msg[3] = 0x83;
        let body = Block {
            entries: vec![entry(), later, bad],
        }
        .encode_to_vec();
        let data = pack(&[&(body.len() as u64).to_be_bytes()[..], &body].concat());
        filter(&data, 120, &mut stats).unwrap();
        assert_eq!((stats.eligible, stats.skipped), (2, 1));
        assert_eq!(
            (stats.min_remaining_secs, stats.max_remaining_secs),
            (Some(10), Some(20))
        );
        filter(&data, 130, &mut stats).unwrap();
        assert_eq!((stats.eligible, stats.skipped), (3, 3));
        let mut expired = Stats::default();
        filter(&data, 140, &mut expired).unwrap();
        assert_eq!(
            (
                expired.eligible,
                expired.skipped,
                expired.min_remaining_secs
            ),
            (0, 3, None)
        );
    }

    // Synthetic padding keeps these wire-size tests independent of real names.
    fn padded(n: usize) -> Block {
        let mut block = Block {
            entries: vec![entry(), entry()],
        };
        for (i, e) in block.entries.iter_mut().enumerate() {
            e.key = vec![i as u8; n / 2 - 128];
        }
        let spare = n - block.encoded_len();
        let key = &mut block.entries[0].key;
        key.resize(key.len() + spare, 0);
        assert_eq!(block.encoded_len(), n);
        block
    }

    #[test]
    fn repaired_full_block_splits_and_round_trips_in_order() {
        let mut data = Vec::new();
        let mut budget = BLOCK_LIMIT + 8;
        write_block(padded(BLOCK_LIMIT), &mut data, &mut budget).unwrap();
        assert_eq!(budget, 0);
        let repaired = fresh(&pack(&data), 110).unwrap();
        let mut stats = Stats::default();
        let second = filter(&repaired, 129, &mut stats).unwrap();
        assert_eq!(stats.eligible, 2);
        let mut reader = GzDecoder::new(second.as_slice());
        for i in 0..2 {
            let mut header = [0; 8];
            reader.read_exact(&mut header).unwrap();
            let mut payload = vec![0; u64::from_be_bytes(header) as usize];
            reader.read_exact(&mut payload).unwrap();
            let block = Block::decode(&payload[..]).unwrap();
            assert_eq!(block.entries.len(), 1);
            let e = &block.entries[0];
            assert_eq!((e.key[0], e.stored, e.expires), (i, 100, 130));
        }
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
        assert_eq!(fresh(&second, 130).unwrap(), empty().unwrap());
    }

    #[test]
    fn expanded_route_and_oversized_single_entry_fail_before_publication() {
        let mut block = padded(BLOCK_LIMIT - 8);
        let mut raw = Vec::new();
        let mut budget = LIMIT;
        for _ in 0..LIMIT / BLOCK_LIMIT {
            write_block(block.clone(), &mut raw, &mut budget).unwrap();
        }
        assert_eq!((raw.len(), budget), (LIMIT, 0));
        // Input fits exactly. Reconstructed timestamps exceed the route limit.
        let data = pack(&raw);
        assert!(data.len() < LIMIT);
        assert_eq!(
            fresh(&data, 110).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        block.entries.truncate(1);
        block.entries[0].key.resize(BLOCK_LIMIT, 1);
        let mut out = Vec::new();
        let mut space = LIMIT;
        assert!(write_block(block, &mut out, &mut space).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn invalid_dump_fails_as_a_unit() {
        let empty = pack(&[]);
        for input in [
            &empty[..empty.len() - 1],
            &[0u8; 18],
            &pack(&[0xff; 8]),
            &pack(&[1]),
            &pack(&[0, 0, 0, 0, 0, 0, 0, 1, 255]),
            &[&empty[..], &empty].concat(),
        ] {
            assert!(fresh(input, 110).is_err());
        }
    }
}

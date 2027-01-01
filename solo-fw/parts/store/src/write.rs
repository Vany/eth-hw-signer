//! The one code that programs flash. A set is encoded record by record into the buffer, programmed word by word with
//! the manifest last, read back and compared against the encoding again; then `Last`. A failure takes the whole set again
//! behind it, once.
use crate::codec::*;
use crate::format::*;
use crate::*;

/// One record of a set, encoded into the buffer when its turn comes.
#[derive(Clone, Copy)]
pub(crate) enum Part<'a> {
    Key {
        id: u8,
        hash: [u8; 32],
        s_in: u64,
        rec: &'a KeyRecord,
        /// The stored record and the caller's, which `rec` is the merge of; `None` for the first record of a stay.
        from: Option<(&'a KeyRecord, &'a KeyRecord)>,
    },
    Item {
        id: u8,
        item: &'a KeyItem,
    },
    Board(&'a BoardRecord),
    Identity {
        identity: &'a Identity,
        blob: &'a [u8],
    },
    Wiped(&'a Wiped),
    /// A damaged head as a kind 7 record, under the head's own `seq`; a key's with its kept floors, or none.
    Damaged {
        id: u8,
        kind: u8,
        seq: u64,
        floors: Option<&'a Floors>,
    },
    /// A head copied word for word, its `seq` and `A_rec` as they were; `words`: its body's length.
    Copy {
        from: usize,
        words: usize,
    },
    /// Borrowed: a part by value would carry all 42 heads, and a compaction holds 43 parts.
    Manifest(&'a SetMan),
}

/// Where a set goes: behind the log; at the first word of an erased segment that becomes the log (a provisioning); or
/// at the first word of an erased segment with `Next` left alone (a wipe).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Where {
    Log,
    First(usize),
    Wipe(usize),
}

impl Part<'_> {
    /// Its length in words.
    pub(crate) fn words(&self) -> usize {
        2 + match self {
            Part::Key { .. } => words_of(KEY_BODY),
            Part::Item { .. } => words_of(ITEM_BODY),
            Part::Board(_) => words_of(BOARD_BODY),
            Part::Identity { blob, .. } => words_of(IDENTITY_FIXED + blob.len()),
            Part::Wiped(_) => words_of(WIPED_BODY),
            Part::Damaged { kind, .. } => if *kind == KIND_KEY { words_of(DAMAGED_KEY_BODY) } else { 1 },
            Part::Copy { words, .. } => *words,
            Part::Manifest(m) => words_of(8 + 8 * m.n),
        }
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// The part's bytes in the buffer, its frame at 0: a fresh record under `seq` and `a_rec`, or the copy's own words.
    pub(crate) fn materialize(&mut self, part: &Part, seq: u64, a_rec: u32, start: usize) -> Option<usize> {
        match part {
            Part::Copy { from, words } => {
                let Read::Complete(raw) = self.read_record(*from) else { return None };
                (raw.words == *words).then_some(2 + raw.words)
            }
            Part::Key { id, hash, s_in, rec, .. } => {
                put_key(&mut Writer::new(&mut self.buf[16..]), hash, *s_in, rec)?;
                frame(&mut self.buf, KIND_KEY, *id, KEY_BODY, seq, a_rec)
            }
            Part::Item { id, item } => {
                put_item(&mut Writer::new(&mut self.buf[16..]), item)?;
                frame(&mut self.buf, KIND_ITEM, *id, ITEM_BODY, seq, a_rec)
            }
            Part::Board(board) => {
                put_board(&mut Writer::new(&mut self.buf[16..]), board)?;
                frame(&mut self.buf, KIND_BOARD, 0, BOARD_BODY, seq, a_rec)
            }
            Part::Identity { identity, blob } => {
                put_identity(&mut Writer::new(&mut self.buf[16..]), identity, blob)?;
                frame(&mut self.buf, KIND_IDENTITY, 0, IDENTITY_FIXED + blob.len(), seq, a_rec)
            }
            Part::Wiped(wiped) => {
                put_wiped(&mut Writer::new(&mut self.buf[16..]), wiped)?;
                frame(&mut self.buf, KIND_WIPED, 0, WIPED_BODY, seq, a_rec)
            }
            Part::Damaged { id, kind, seq, floors } => {
                put_damaged(&mut Writer::new(&mut self.buf[16..]), *kind, *floors)?;
                frame(&mut self.buf, KIND_DAMAGED, *id, if *kind == KIND_KEY { DAMAGED_KEY_BODY } else { 1 }, *seq, a_rec)
            }
            Part::Manifest(m) => {
                put_manifest(&mut Writer::new(&mut self.buf[16..]), m, start)?;
                frame(&mut self.buf, KIND_MANIFEST, 0, 8 + 8 * m.n, seq, a_rec)
            }
        }
    }

    /// Programs the set word by word, the manifest's final word last, then reads all of it back and compares.
    fn program_and_check(&mut self, parts: &[Part], base: usize, seq: u64, a_rec: u32) -> bool {
        for pass in 0..2 {
            let mut at = base;
            for part in parts {
                let Some(words) = self.materialize(part, seq, a_rec, base) else { return false };
                for i in 0..words {
                    let Ok(w) = self.buf[i * 16..i * 16 + 16].try_into() else { return false };
                    if pass == 0 {
                        if self.flash.program_word(at + i, w).is_err() {
                            return false;
                        }
                    } else if self.flash.read_word(at + i) != Ok(w) {
                        return false;
                    }
                }
                // The buffer holds what the flash was just compared with.
                if let (1, Part::Key { from: Some((stored, new)), .. }) = (pass, part) {
                    if !self.decode_key_from_buffer().is_some_and(|back| crate::commit::follows(stored, new, &back)) {
                        return false;
                    }
                }
                at += words;
            }
        }
        true
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// `Ok`: the manifest's address and the set's first word, once it is programmed, read back equal and `Last` names
    /// the manifest. `RetryLater` before anything is touched when the set would cross its segment's end; `Flash` when the
    /// second try failed too.
    pub(crate) fn write_set(&mut self, parts: &[Part], seq: u64, a_rec: u32, to: Where) -> Res<(usize, usize)> {
        let Some(last_part) = parts.last() else { return Err(CommitError::Flash) };
        let total: usize = parts.iter().map(Part::words).sum();
        // A segment called erased is always opened at its first word, whatever `Next` says about it.
        let (seg, first, moves_next, fresh, wipe) = match to {
            Where::Log => match self.next_pos() {
                (s, off) => (s, if self.seg_state(s) == SEG_ERASED { 0 } else { off }, true, self.seg_state(s) == SEG_ERASED, false),
            },
            Where::First(s) => (s, 0, true, true, false),
            Where::Wipe(s) => (s, 0, false, true, true),
        };
        if first + total > SEG_WORDS {
            return Err(CommitError::RetryLater);
        }
        for attempt in 0..2 {
            let start = first + attempt * total;
            if start + total > SEG_WORDS {
                break;
            }
            // The segment's first write: `Segments` := used before that; nothing but a wipe ever writes beside a wiped
            // record: its segment is `erasing` before its first word.
            if attempt == 0 && fresh {
                self.set_seg(seg, if wipe { SEG_ERASING } else { SEG_USED })?;
            }
            // A wipe neither reads nor moves `Next`: its position lives here.
            if moves_next {
                self.set_reg(Register::Next, ((seg << 16) | (start + total)) as u32)?;
            }
            let base = seg * SEG_WORDS + start;
            if self.program_and_check(parts, base, seq, a_rec) {
                let last = base + total - last_part.words();
                self.set_reg(Register::Last, (last + 1) as u32)?;
                return Ok((last, start));
            }
        }
        Err(CommitError::Flash)
    }

    /// The manifest as the buffer holds it after a write: the bytes the flash was compared with, with its `seq` and `A_rec`.
    pub(crate) fn man_from_buffer(&self, at: usize) -> Option<Man> {
        let words = Header::parse(self.buf[..16].try_into().ok()?)?.words;
        let body = 16..16 * words + 16;
        let fin = self.buf.get(body.end..body.end + 16)?;
        let mut man = get_manifest(&mut Reader::new(&self.buf[body]), at, words)?;
        (man.seq, man.a_rec) = (be64(&fin[..8]), be32(&fin[8..12]));
        Some(man)
    }

    /// The manifest of a set: R's heads, those in `changes` (kind, id, offset behind the set's first word, `seq`) at their
    /// offset and those in `without` gone, the rest where they were; in the order 20 keys, 20 items, board, identity.
    pub(crate) fn new_manifest(&self, changes: &[(u8, u8, u16, u64)], without: &[(u8, u8)], retired: u8, spare: u8) -> SetMan {
        let mut m = SetMan {
            retired,
            spare,
            wiped: None,
            n: 0,
            heads: [SetHead { kind: 0, id: 0, seq: 0, at: At::Keep(0) }; MAX_HEADS],
        };
        for kind in [KIND_KEY, KIND_ITEM, KIND_BOARD, KIND_IDENTITY] {
            for id in 0..if kind <= KIND_ITEM { K_MAX } else { 1 } as u8 {
                let change = changes.iter().find(|(k, i, _, _)| *k == kind && *i == id);
                let dropped = without.iter().any(|(k, i)| *k == kind && *i == id);
                let head = match (change, self.man.as_ref().and_then(|r| r.head(kind, id))) {
                    (Some((_, _, off, seq)), _) => SetHead { kind, id, seq: *seq, at: At::InSet(*off) },
                    (None, Some(h)) if !dropped => SetHead { kind, id, seq: h.seq, at: At::Keep(h.addr) },
                    _ => continue,
                };
                m.heads[m.n] = head;
                m.n += 1;
            }
        }
        m
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// The body of the record in the buffer, as a fresh decode needs it: exactly the body, padding included.
    pub(crate) fn body_in_buffer(&self) -> Option<&[u8]> {
        let words = Header::parse(self.buf[..16].try_into().ok()?)?.words;
        Some(&self.buf[16..16 * words + 16])
    }
}

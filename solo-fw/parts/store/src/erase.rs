//! Erasing a segment (§6.5), at once where the rules say so, otherwise from `idle` once the wait is over.
use crate::format::*;
use crate::*;

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// `Segments` := erasing; 16 pages; every word reads blank; `Segments` := erased. `Ok(true)`: erased now.
    /// `Ok(false)`: an erase error or a word that isn't blank: the value stays and the segment waits.
    pub(crate) fn erase_segment(&mut self, seg: usize) -> Res<bool> {
        self.set_seg(seg, SEG_ERASING)?;
        let mut pages = seg * SEG_PAGES..(seg + 1) * SEG_PAGES;
        let mut words = seg * SEG_WORDS..(seg + 1) * SEG_WORDS;
        let ok = pages.all(|p| self.flash.erase_page(p).is_ok()) && words.all(|w| self.flash.read_word(w) == Ok(BLANK));
        if ok {
            self.set_seg(seg, SEG_ERASED)?;
            self.starved = false;
            // What an erase took can't be read any more, this start or the next.
            if self.identity.is_some() && self.identity_at / SEG_WORDS == seg {
                self.identity = None;
            }
        } else {
            self.stuck |= 1 << seg;
        }
        Ok(ok)
    }

    /// No erase touches the segment of the newest manifest or of a head it names, except a wipe's step 4.
    fn protected(&self, seg: usize) -> bool {
        self.man.is_some_and(|m| {
            m.seg() == seg || m.heads[..m.n].iter().any(|h| usize::from(h.addr) / SEG_WORDS == seg)
        })
    }

    /// The erases that wait: from `idle` once `now_ms` is past the wait, at most one try per segment and start of the
    /// board, and only in `Ready` or `AwaitProvisioning`: what looks unused on a frozen board may hold the only identity
    /// and the only floors.
    pub(crate) fn idle_erases(&mut self, now_ms: u64) {
        if now_ms < WAIT_MS || !matches!(self.state, BoardState::Ready | BoardState::AwaitProvisioning) {
            return;
        }
        for seg in 0..SEGMENTS {
            if self.erase_tried >> seg & 1 == 1 || self.seg_state(seg) == SEG_ERASED || self.protected(seg) {
                continue;
            }
            self.erase_tried |= 1 << seg;
            let _ = self.erase_segment(seg);
        }
    }

    /// A bit for each segment whose erase failed or didn't read blank since the start.
    pub fn stuck_segments(&self) -> u8 {
        self.stuck
    }
}

//! The decoder's state machine: the whole `impl BeefDecoder`, moved from `beef_stream.rs`
//! (#1187); [`Step`] beside the elements in `element.rs` (#1483). The state holds the element it builds (#1320): a field of a BUMP
//! holds the BUMP and a field of a transaction the transaction, and each field's handler
//! takes the element from its state with the decoder's other parts lent beside it ([`Parts`]).
//! Each field is typed by the shape it is read in (a fixed width, a varint, a script), so the
//! reader of a field's bytes and its handler match the same kind and every `match` over the
//! state and its field kinds is exhaustive with no fallback arm: the decoder's two files hold
//! no `unwrap`, `expect` or panic macro outside their tests.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use sha2::{Digest, Sha256};

use crate::primitives::{saturating_usize, Reader};
use crate::transaction::beef_tx::{ATOMIC_BEEF, BEEF_V1, BEEF_V2};

use super::ambiguous_length::element_through_rule;
use super::{
    bump_root, check_transaction, truncated, BeefDecoder, Bump, BumpBuilder, BumpField, BumpFixed,
    BumpVarint, Element, ElementBound, Frame, FrameField, FrameFixed, FrameVarint, Hash32,
    InputRef, Leaf, Node, OutputRef, Phase, Reason, Refusal, St, Step, TxBody, TxBuilder, TxField,
    TxFixed, TxRun, TxVarint,
};

impl BeefDecoder {
    /// A decoder at the start of a stream.
    #[must_use]
    pub fn new() -> Self {
        Self::at(Frame::start())
    }

    pub(super) fn at(frame: Frame) -> Self {
        let st = if frame.phase == Phase::Head {
            St::Frame(FrameField::Fixed(FrameFixed::Word))
        } else {
            St::Boundary
        };
        Self {
            field_at: frame.pos,
            frame,
            st,
            scratch: [0u8; 32],
            have: 0,
            run_len: 0,
            run_left: 0,
            collect: false,
            deferred: None,
            poison: None,
            bound: ElementBound::NONE,
        }
    }

    /// A decoder for the whole-BEEF reader: the frame and each BUMP refused
    /// as the stream refuses them, each transaction yielded whatever its
    /// content (the node's rules, [`check_transaction`]), the refusal of its
    /// content kept for [`take_deferred`](Self::take_deferred).
    pub(crate) fn collecting() -> Self {
        Self {
            collect: true,
            ..Self::new()
        }
    }

    /// The refusal of the content of the transaction just yielded, when collecting.
    pub(crate) fn take_deferred(&mut self) -> Option<Refusal> {
        self.deferred.take()
    }

    /// The offset of the next byte the decoder will read.
    pub fn offset(&self) -> u64 {
        self.frame.pos
    }

    /// The elements yielded so far.
    pub fn elements_read(&self) -> u64 {
        self.frame.k
    }

    /// The version word, once the header is read.
    pub fn version(&self) -> Option<u32> {
        (self.frame.phase != Phase::Head).then_some(self.frame.version)
    }

    /// The atomic subject, when the prefix led, once the header is read.
    pub fn subject(&self) -> Option<Hash32> {
        self.frame.subject
    }

    /// The header is read.
    pub(super) fn header_read(&self) -> bool {
        self.frame.phase != Phase::Head
    }

    /// Reads from `input` until one element is complete, the frame is complete or the input is
    /// used up, and advances `input` past what it read.
    ///
    /// A [`Element::Tx`] of the length that collides with a merkle inner node (CVE-2017-12842)
    /// answers `bump_index: None`, as an entry with no proof does: the ambiguous-length rule is
    /// applied at the element, so a caller that reads the decoded element to decide "proven" is
    /// right with no change of its own. The crate's own verifiers fold the as-written index
    /// through `next_raw`.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] at the earliest invalid byte. Terminal once it refuses: every later `next` or
    /// [`finish`](Self::finish) answers that same refusal and reads no more of `input`.
    pub fn next(&mut self, input: &mut &[u8]) -> Result<Step, Refusal> {
        match self.next_raw(input)? {
            Step::Element(element) => Ok(Step::Element(element_through_rule(element))),
            step => Ok(step),
        }
    }

    /// Reads one element with its bump index exactly as the bytes carry it,
    /// whatever the entry's length — the crate's verifiers judge the claim's
    /// consistency through it before the ambiguous-length rule sets a 64-byte
    /// entry aside. [`next`](Self::next) answers the ambiguous-length entry's
    /// index through the rule.
    pub(crate) fn next_raw(&mut self, input: &mut &[u8]) -> Result<Step, Refusal> {
        self.if_refused()?;
        let (st, mut parts) = self.parts();
        let read = parts.read_step(st, input);
        let step = read.map_err(|r| self.refuse(r))?;
        if matches!(step, Step::Element(_)) {
            self.frame.k = self.frame.k.saturating_add(1);
            self.st = St::Boundary;
        }
        Ok(step)
    }

    /// The stream has ended: `Ok` when the frame is complete. Call it once the source has ended.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the field the bytes ran out in, or an earlier call's. Kept, this call's
    /// own included, a `finish` before the source's end among them: every later call answers it.
    pub fn finish(&mut self) -> Result<(), Refusal> {
        self.if_refused()?;
        loop {
            let reason = match &self.st {
                St::Boundary => {
                    self.leave_boundary();
                    continue;
                }
                St::Done => return Ok(()),
                St::Frame(FrameField::Fixed(field)) => truncated(field.width()),
                St::Bump(BumpField::Fixed(field), _) => truncated(field.width()),
                St::Tx(TxField::Fixed(field), _) => truncated(field.width()),
                St::Frame(FrameField::Varint(_))
                | St::Bump(BumpField::Varint(_), _)
                | St::Tx(TxField::Varint(_), _) => Reason::BadVarint,
                St::Tx(TxField::Run(_), _) => Reason::Truncated {
                    needed: self.run_len,
                },
            };
            return Err(self.refuse(Refusal::new(self.field_at, reason)));
        }
    }

    /// What follows the element just yielded.
    fn leave_boundary(&mut self) {
        self.field_at = self.frame.pos;
        self.st = St::following(&self.frame);
    }

    /// The decoder's parts beside its state, lent to a field's handler.
    fn parts(&mut self) -> (&mut St, Parts<'_>) {
        let Self {
            st,
            frame,
            scratch,
            have,
            field_at,
            run_len,
            run_left,
            collect,
            deferred,
            poison: _,
            bound,
        } = self;
        let parts = Parts {
            frame,
            scratch,
            have,
            field_at,
            run_len,
            run_left,
            collect: *collect,
            deferred,
            bound,
        };
        (st, parts)
    }
}

/// What reading a field of an element came to.
enum Read {
    /// The input is used up before the field is whole.
    NeedMore,
    /// The field is read: the element, when it is the element's last.
    Field(Option<Element>),
}

/// The decoder's parts beside its state: what a field's handler reads and
/// writes while the state, and the element it holds, are borrowed.
struct Parts<'a> {
    frame: &'a mut Frame,
    scratch: &'a mut [u8; 32],
    have: &'a mut usize,
    field_at: &'a mut u64,
    run_len: &'a mut u64,
    run_left: &'a mut u64,
    collect: bool,
    deferred: &'a mut Option<Refusal>,
    bound: &'a mut ElementBound,
}

/// A script has passed.
fn run_done(field: &mut TxField, run: TxRun, tx: &mut TxBuilder) {
    match run {
        TxRun::InScript => *field = TxField::Fixed(TxFixed::InSequence),
        TxRun::OutScript => {
            tx.outputs.push(OutputRef {
                at: tx.out_at,
                satoshis: tx.out_satoshis,
                script: tx.script_start..tx.raw.len(),
            });
            tx.outs_left -= 1;
            *field = if tx.outs_left > 0 {
                TxField::Fixed(TxFixed::OutValue)
            } else {
                TxField::Fixed(TxFixed::LockTime)
            };
        }
    }
}

/// Reading a field's bytes from the input.
impl Parts<'_> {
    /// Reads fields until one element is complete, the frame is complete or
    /// the input is used up: the step to answer.
    fn read_step(&mut self, st: &mut St, input: &mut &[u8]) -> Result<Step, Refusal> {
        loop {
            if let Some(step) = self.read_field(st, input)? {
                return Ok(step);
            }
        }
    }

    /// Reads the field the state names: the step to answer, or `None` while
    /// the frame goes on with no element complete.
    fn read_field(&mut self, st: &mut St, input: &mut &[u8]) -> Result<Option<Step>, Refusal> {
        let element = match st {
            St::Boundary => {
                *self.field_at = self.frame.pos;
                *st = St::following(self.frame);
                return Ok(None);
            }
            St::Done => {
                return if input.is_empty() {
                    Ok(Some(Step::Done))
                } else {
                    Err(Refusal::new(self.frame.pos, Reason::TrailingBytes))
                };
            }
            St::Frame(field) => match *field {
                FrameField::Fixed(field) => {
                    if !self.fixed(input, field.width()) {
                        return Ok(Some(Step::NeedMore));
                    }
                    self.frame_fixed(st, field)?
                }
                FrameField::Varint(field) => {
                    let Some((value, _)) = self.varint(input)? else {
                        return Ok(Some(Step::NeedMore));
                    };
                    self.frame_varint(st, field, value);
                    None
                }
            },
            St::Bump(field, bump) => match self.read_bump(field, bump, input)? {
                Read::Field(element) => element,
                Read::NeedMore => return Ok(Some(Step::NeedMore)),
            },
            St::Tx(field, tx) => match self.read_tx(field, tx, input)? {
                Read::Field(element) => element,
                Read::NeedMore => return Ok(Some(Step::NeedMore)),
            },
        };
        Ok(element.map(Step::Element))
    }

    /// Reads a field of a BUMP.
    fn read_bump(
        &mut self,
        field: &mut BumpField,
        bump: &mut BumpBuilder,
        input: &mut &[u8],
    ) -> Result<Read, Refusal> {
        match *field {
            BumpField::Fixed(kind) => {
                if !self.fixed(input, kind.width())
                    || !self
                        .bound
                        .admits_height(self.frame.k, bump, kind, self.scratch[0])
                {
                    return Ok(Read::NeedMore);
                }
                self.bump_fixed(field, kind, bump).map(Read::Field)
            }
            BumpField::Varint(kind) => {
                let Some((value, _)) = self.varint(input)? else {
                    return Ok(Read::NeedMore);
                };
                if kind == BumpVarint::LeafOffset && !self.bound.admits_leaf(self.frame.k, bump) {
                    return Ok(Read::NeedMore);
                }
                self.bump_varint(field, kind, bump, value).map(Read::Field)
            }
        }
    }

    /// Reads a field of a transaction, its bytes passed into the transaction
    /// where they are part of it.
    fn read_tx(
        &mut self,
        field: &mut TxField,
        tx: &mut TxBuilder,
        input: &mut &[u8],
    ) -> Result<Read, Refusal> {
        match *field {
            TxField::Fixed(kind) => {
                let n = kind.width();
                if !self.fixed(input, n) {
                    return Ok(Read::NeedMore);
                }
                if kind.in_raw_tx() && !self.absorb(tx, n, kind.promises()) {
                    return Ok(Read::NeedMore);
                }
                self.tx_fixed(field, kind, tx).map(Read::Field)
            }
            TxField::Varint(kind) => {
                let Some((value, n)) = self.varint(input)? else {
                    return Ok(Read::NeedMore);
                };
                if kind.in_raw_tx() && !self.absorb(tx, n, kind.promises(value)) {
                    return Ok(Read::NeedMore);
                }
                self.tx_varint(field, kind, tx, value).map(Read::Field)
            }
            TxField::Run(run) => Ok(if self.take_run(field, run, tx, input) {
                Read::Field(None)
            } else {
                Read::NeedMore
            }),
        }
    }

    /// A fixed-width field of `n` bytes from `input`: whether the scratch
    /// holds it whole.
    fn fixed(&mut self, input: &mut &[u8], n: usize) -> bool {
        if !self.fill(input, n) {
            return false;
        }
        *self.have = 0;
        true
    }

    /// A varint from `input`: its value and its length in bytes, once the
    /// scratch holds it whole.
    fn varint(&mut self, input: &mut &[u8]) -> Result<Option<(u64, usize)>, Refusal> {
        if !self.fill(input, 1) {
            return Ok(None);
        }
        let n = match self.scratch[0] {
            0xFD => 3,
            0xFE => 5,
            0xFF => 9,
            _ => 1,
        };
        if !self.fill(input, n) {
            return Ok(None);
        }
        let value = Reader::new(self.scratch.get(..n).unwrap_or_default())
            .read_var_int()
            .map_err(|_| Refusal::new(*self.field_at, Reason::BadVarint))?;
        *self.have = 0;
        Ok(Some((value, n)))
    }

    /// Moves bytes from `input` into the scratch until it holds `n`.
    fn fill(&mut self, input: &mut &[u8], n: usize) -> bool {
        if *self.have == 0 {
            *self.field_at = self.frame.pos;
        }
        // A varint asks for its lead byte and then for its whole: on a
        // second call the lead byte, and more, may already be in hand.
        let have = *self.have;
        let room = self.scratch.get_mut(have..n).unwrap_or_default();
        let take = std::io::Read::read(input, room).unwrap_or(0);
        *self.have += take;
        self.frame.pos = self.frame.pos.saturating_add(take as u64);
        *self.have >= n
    }

    /// The `n` bytes of a raw transaction's field go to its hash and its body: `false`, and
    /// nothing kept, when they and the `ahead` bytes the field promises pass the caller's bound.
    fn absorb(&mut self, tx: &mut TxBuilder, n: usize, ahead: u64) -> bool {
        let field = self.scratch.get(..n).unwrap_or_default();
        self.bound.absorb(self.frame.k, tx, field, ahead)
    }

    /// Passes the bytes of the script in hand from `input` into its
    /// transaction: whether the script has passed.
    fn take_run(
        &mut self,
        field: &mut TxField,
        run: TxRun,
        tx: &mut TxBuilder,
        input: &mut &[u8],
    ) -> bool {
        let take = saturating_usize((*self.run_left).min(input.len() as u64));
        let (chunk, rest) = input.split_at(take);
        *input = rest;
        self.frame.pos = self.frame.pos.saturating_add(take as u64);
        *self.run_left -= take as u64;
        tx.hasher.update(chunk);
        tx.raw.extend_from_slice(chunk);
        if *self.run_left == 0 {
            run_done(field, run, tx);
        }
        *self.run_left == 0
    }
}

/// The field handlers.
impl Parts<'_> {
    fn u32_field(&self) -> u32 {
        u32::from_le_bytes([
            self.scratch[0],
            self.scratch[1],
            self.scratch[2],
            self.scratch[3],
        ])
    }

    fn hash_field(&self) -> Hash32 {
        *self.scratch
    }

    fn check_version(&self, word: u32) -> Result<(), Refusal> {
        if word == BEEF_V1 || word == BEEF_V2 {
            Ok(())
        } else {
            Err(Refusal::new(*self.field_at, Reason::BadVersion { word }))
        }
    }

    /// A transaction's content refused: the error, or, collecting, kept.
    fn judged(&mut self, judged: Result<(), Refusal>) -> Result<(), Refusal> {
        match judged {
            Err(r) if self.collect => {
                *self.deferred = Some(r);
                Ok(())
            }
            judged => judged,
        }
    }

    /// A fixed-width field of the frame is complete.
    fn frame_fixed(&mut self, st: &mut St, field: FrameFixed) -> Result<Option<Element>, Refusal> {
        match field {
            FrameFixed::Word => {
                let word = self.u32_field();
                if word == ATOMIC_BEEF {
                    *st = St::Frame(FrameField::Fixed(FrameFixed::Subject));
                } else {
                    self.check_version(word)?;
                    self.frame.version = word;
                    *st = St::Frame(FrameField::Varint(FrameVarint::NBumps));
                }
            }
            FrameFixed::Subject => {
                self.frame.subject = Some(self.hash_field());
                *st = St::Frame(FrameField::Fixed(FrameFixed::Version));
            }
            FrameFixed::Version => {
                let word = self.u32_field();
                self.check_version(word)?;
                self.frame.version = word;
                *st = St::Frame(FrameField::Varint(FrameVarint::NBumps));
            }
            FrameFixed::V2Format => match self.scratch[0] {
                2 => *st = St::Frame(FrameField::Fixed(FrameFixed::StubTxid)),
                1 => *st = St::Frame(FrameField::Varint(FrameVarint::V2Index)),
                0 => *st = St::begin_tx(self.frame.pos, None),
                byte => return Err(Refusal::new(*self.field_at, Reason::BadFlag { byte })),
            },
            FrameFixed::StubTxid => {
                self.frame.txs_left -= 1;
                return Ok(Some(Element::TxidOnly {
                    offset: *self.field_at,
                    txid: self.hash_field(),
                }));
            }
        }
        Ok(None)
    }

    /// A varint of the frame is complete.
    fn frame_varint(&mut self, st: &mut St, field: FrameVarint, value: u64) {
        match field {
            FrameVarint::NBumps => {
                self.frame.bumps_left = value;
                self.frame.phase = Phase::Bumps;
                *self.field_at = self.frame.pos;
                *st = St::following(self.frame);
            }
            FrameVarint::NTxs => {
                self.frame.txs_left = value;
                self.frame.phase = Phase::Txs;
                *self.field_at = self.frame.pos;
                *st = St::following(self.frame);
            }
            FrameVarint::V2Index => *st = St::begin_tx(self.frame.pos, Some(value)),
        }
    }

    /// A fixed-width field of a BUMP is complete.
    fn bump_fixed(
        &mut self,
        field: &mut BumpField,
        kind: BumpFixed,
        bump: &mut BumpBuilder,
    ) -> Result<Option<Element>, Refusal> {
        match kind {
            BumpFixed::TreeHeight => {
                let height = self.scratch[0];
                if height > 64 {
                    return Err(Refusal::new(
                        *self.field_at,
                        Reason::TreeHeightOver64 { height },
                    ));
                }
                if height == 0 {
                    return Err(Refusal::new(*self.field_at, Reason::TreeHeightZero));
                }
                bump.tree_height = height;
                *field = BumpField::Varint(BumpVarint::NLeaves);
            }
            BumpFixed::LeafFlag => {
                let flag = self.scratch[0];
                // A duplicate at either offset (bsv-rs#167): the walk pairs the
                // working hash with itself where it is the sibling.
                match flag {
                    1 => {
                        let leaf = Leaf {
                            at: bump.leaf_at,
                            offset: bump.leaf_offset,
                            node: Node::Duplicate,
                            client: false,
                        };
                        return self.leaf_done(field, bump, leaf);
                    }
                    0 | 2 => {
                        bump.leaf_client = flag == 2;
                        *field = BumpField::Fixed(BumpFixed::LeafHash);
                    }
                    byte => return Err(Refusal::new(*self.field_at, Reason::BadFlag { byte })),
                }
            }
            BumpFixed::LeafHash => {
                let leaf = Leaf {
                    at: bump.leaf_at,
                    offset: bump.leaf_offset,
                    node: Node::Hash(self.hash_field()),
                    client: bump.leaf_client,
                };
                return self.leaf_done(field, bump, leaf);
            }
        }
        Ok(None)
    }

    /// A varint of a BUMP is complete.
    fn bump_varint(
        &mut self,
        field: &mut BumpField,
        kind: BumpVarint,
        bump: &mut BumpBuilder,
        value: u64,
    ) -> Result<Option<Element>, Refusal> {
        match kind {
            BumpVarint::Height => {
                bump.block_height = value;
                *field = BumpField::Fixed(BumpFixed::TreeHeight);
            }
            BumpVarint::NLeaves => {
                bump.leaves_left = value;
                return self.next_leaf(field, bump);
            }
            BumpVarint::LeafOffset => {
                let at = *self.field_at;
                let level = u8::try_from(bump.levels.len()).unwrap_or(u8::MAX);
                // The level's width is 2 ^ (tree height - level); at 64 no u64 is outside it.
                let (shift, offset) = (bump.tree_height - level, value);
                if shift < 64 && offset >> shift != 0 {
                    let reason = Reason::OffsetOutsideTree { level, offset };
                    return Err(Refusal::new(at, reason));
                }
                // A second leaf at an offset, agreeing or not (`MerklePath.ts:221`).
                if !bump.offsets_seen.insert((level, offset)) {
                    return Err(Refusal::new(at, Reason::DuplicateOffset { level, offset }));
                }
                bump.leaf_at = at;
                bump.leaf_offset = offset;
                *field = BumpField::Fixed(BumpFixed::LeafFlag);
            }
        }
        Ok(None)
    }

    /// A leaf is complete.
    fn leaf_done(
        &mut self,
        field: &mut BumpField,
        bump: &mut BumpBuilder,
        leaf: Leaf,
    ) -> Result<Option<Element>, Refusal> {
        bump.open.push(leaf);
        bump.leaves_left -= 1;
        self.next_leaf(field, bump)
    }

    /// The next leaf, the next level, or the BUMP's end and its root.
    fn next_leaf(
        &mut self,
        field: &mut BumpField,
        bump: &mut BumpBuilder,
    ) -> Result<Option<Element>, Refusal> {
        if bump.leaves_left > 0 {
            *field = BumpField::Varint(BumpVarint::LeafOffset);
            return Ok(None);
        }
        bump.levels.push(std::mem::take(&mut bump.open));
        if bump.levels.len() < bump.tree_height as usize {
            *field = BumpField::Varint(BumpVarint::NLeaves);
            return Ok(None);
        }
        let root = bump_root(bump.offset, &bump.levels, false)?;
        self.frame.bumps_left -= 1;
        Ok(Some(Element::Bump(Bump {
            offset: bump.offset,
            block_height: bump.block_height,
            levels: std::mem::take(&mut bump.levels),
            root,
            wire_len: self.frame.pos - bump.offset,
        })))
    }

    /// A fixed-width field of a transaction is complete.
    fn tx_fixed(
        &mut self,
        field: &mut TxField,
        kind: TxFixed,
        tx: &mut TxBuilder,
    ) -> Result<Option<Element>, Refusal> {
        match kind {
            TxFixed::Version => {
                tx.version = self.u32_field();
                *field = TxField::Varint(TxVarint::NIn);
            }
            TxFixed::InPrev => {
                tx.in_at = *self.field_at;
                tx.in_prev = self.hash_field();
                *field = TxField::Fixed(TxFixed::InVout);
            }
            TxFixed::InVout => {
                tx.in_vout = self.u32_field();
                *field = TxField::Varint(TxVarint::InScriptLen);
            }
            TxFixed::InSequence => {
                let sequence = self.u32_field();
                tx.inputs.push(InputRef {
                    at: tx.in_at,
                    prev: tx.in_prev,
                    vout: tx.in_vout,
                    script: tx.script_start..tx.raw.len() - 4,
                    sequence,
                });
                tx.ins_left -= 1;
                *field = if tx.ins_left > 0 {
                    TxField::Fixed(TxFixed::InPrev)
                } else {
                    TxField::Varint(TxVarint::NOut)
                };
            }
            TxFixed::OutValue => {
                tx.out_at = *self.field_at;
                let mut le = [0u8; 8];
                le.copy_from_slice(&self.scratch[..8]);
                tx.out_satoshis = u64::from_le_bytes(le);
                *field = TxField::Varint(TxVarint::OutScriptLen);
            }
            TxFixed::LockTime => return self.lock_time_done(field, tx),
            TxFixed::V1Has => match self.scratch[0] {
                0 => return self.tx_done(tx).map(Some),
                1 => *field = TxField::Varint(TxVarint::V1Index),
                byte => return Err(Refusal::new(*self.field_at, Reason::BadFlag { byte })),
            },
        }
        Ok(None)
    }

    /// The lock time is read: the transaction's id, then, in a V1 frame,
    /// its has-BUMP byte, else its end.
    fn lock_time_done(
        &mut self,
        field: &mut TxField,
        tx: &mut TxBuilder,
    ) -> Result<Option<Element>, Refusal> {
        tx.lock_time = self.u32_field();
        let once: [u8; 32] = tx.hasher.finalize_reset().into();
        tx.txid = Sha256::digest(once).into();
        if self.frame.version == BEEF_V1 {
            *field = TxField::Fixed(TxFixed::V1Has);
            Ok(None)
        } else {
            self.tx_done(tx).map(Some)
        }
    }

    /// A varint of a transaction is complete.
    fn tx_varint(
        &mut self,
        field: &mut TxField,
        kind: TxVarint,
        tx: &mut TxBuilder,
        value: u64,
    ) -> Result<Option<Element>, Refusal> {
        match kind {
            TxVarint::NIn => {
                tx.ins_left = value;
                *field = if value > 0 {
                    TxField::Fixed(TxFixed::InPrev)
                } else {
                    TxField::Varint(TxVarint::NOut)
                };
            }
            TxVarint::InScriptLen => self.script_len(field, TxRun::InScript, tx, value),
            TxVarint::OutScriptLen => self.script_len(field, TxRun::OutScript, tx, value),
            TxVarint::NOut => {
                tx.outs_left = value;
                *field = if value > 0 {
                    TxField::Fixed(TxFixed::OutValue)
                } else {
                    TxField::Fixed(TxFixed::LockTime)
                };
            }
            TxVarint::V1Index => {
                tx.bump_index = Some(value);
                return self.tx_done(tx).map(Some);
            }
        }
        Ok(None)
    }

    /// A script's length is read: its bytes are the field read next.
    fn script_len(&mut self, field: &mut TxField, run: TxRun, tx: &mut TxBuilder, value: u64) {
        tx.script_start = tx.raw.len();
        *self.run_len = value;
        *self.run_left = value;
        *self.field_at = self.frame.pos;
        *field = TxField::Run(run);
        if value == 0 {
            run_done(field, run, tx);
        }
    }

    /// A transaction and its frame bytes are complete. The mining byte
    /// checks run in the Lean's parseElement order, naming the transaction,
    /// output value field or input's previous txid.
    fn tx_done(&mut self, tx: &mut TxBuilder) -> Result<Element, Refusal> {
        let judged = check_transaction(tx.offset, &tx.inputs, &tx.outputs, tx.bump_index);
        self.judged(judged)?;
        self.frame.txs_left -= 1;
        Ok(Element::Tx {
            offset: tx.offset,
            txid: tx.txid,
            bump_index: tx.bump_index,
            body: TxBody {
                raw: std::mem::take(&mut tx.raw),
                version: tx.version,
                inputs: std::mem::take(&mut tx.inputs),
                outputs: std::mem::take(&mut tx.outputs),
                lock_time: tx.lock_time,
            },
        })
    }
}

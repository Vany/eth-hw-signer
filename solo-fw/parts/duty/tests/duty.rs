//! The duty rules against `testdata/duty.txt` (made with the official SSZ library) and against upstream `lean_vrf`;
//! the fork schedule's rules and its hash.
use solo_api::records::{ForkEntry, Network, Schedule};
use solo_api::seams::{Claim, Duty, DutyKind, Duties};
use solo_api::{Message, Refusal, VrfProof, VrfValue, MAX_FORKS, wire};
use solo_duty::IzarDuties;

struct Vector {
    kind: u8,
    epoch: u64,
    body: Vec<u8>,
    vrf_root: Option<VrfValue>,
    reveal: Option<VrfProof>,
    message: Message,
}

struct Envelope {
    epoch: u64,
    body: Vec<u8>,
    block_message: Message,
    message: Message,
}

struct Data {
    gvr: [u8; 32],
    seed: [u8; 32],
    schedule: Schedule,
    epochs: Vec<(u64, u64)>,
    duties: Vec<Vector>,
    envelopes: Vec<Envelope>,
}

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
}

fn array<const L: usize>(s: &str) -> [u8; L] {
    hex(s).try_into().unwrap()
}

fn proof(s: &str) -> VrfProof {
    let values: Vec<_> = hex(s).chunks(40).map(|c| c.try_into().unwrap()).collect();
    values.try_into().unwrap()
}

fn num(s: &str) -> u64 {
    s.parse().unwrap()
}

/// An entry of version `[0, 0, 0, v]`: a version is never in a legal schedule twice (§5.1).
fn fork(epoch: u64, v: u8, slot_ms: u32, slots_per_epoch: u32, pq: bool) -> ForkEntry {
    ForkEntry { epoch, version: [0, 0, 0, v], slot_ms, slots_per_epoch, pq }
}

fn schedule(entries: &[Option<ForkEntry>]) -> Schedule {
    let mut s = Schedule { entries: [None; MAX_FORKS] };
    s.entries[..entries.len()].copy_from_slice(entries);
    s
}

/// The data file: `GVR`, `VRF_SEED`, `FORK epoch version slot_ms slots_per_epoch pq`, `EPOCH slot epoch`, `DUTY kind
/// epoch body vrf_root reveal message`, `-` for none.
fn data() -> Data {
    let mut d = Data {
        gvr: [0; 32],
        seed: [0; 32],
        schedule: Schedule { entries: [None; MAX_FORKS] },
        epochs: vec![],
        duties: vec![],
        envelopes: vec![],
    };
    for line in include_str!("../testdata/duty.txt").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "GVR" => d.gvr = array(f[1]),
            "VRF_SEED" => d.seed = array(f[1]),
            "FORK" => {
                let i = d.schedule.entries.iter().flatten().count();
                let e = ForkEntry {
                    epoch: num(f[1]),
                    version: array(f[2]),
                    slot_ms: num(f[3]) as u32,
                    slots_per_epoch: num(f[4]) as u32,
                    pq: f[5] == "1",
                };
                d.schedule.entries[i] = Some(e);
            }
            "EPOCH" => d.epochs.push((num(f[1]), num(f[2]))),
            "ENVELOPE" => d.envelopes.push(Envelope {
                epoch: num(f[1]),
                body: hex(f[2]),
                block_message: array(f[3]),
                message: array(f[4]),
            }),
            "DUTY" => d.duties.push(Vector {
                kind: num(f[1]) as u8,
                epoch: num(f[2]),
                body: hex(f[3]),
                vrf_root: (f[4] != "-").then(|| array(f[4])),
                reveal: (f[5] != "-").then(|| proof(f[5])),
                message: array(f[6]),
            }),
            other => panic!("unknown line {other}"),
        }
    }
    d
}

fn network(d: &Data) -> Network {
    Network { genesis_validators_root: d.gvr, chain_id: 1, genesis_time: 0 }
}

const UPPER_AT: usize = 8 + 8 + 32 + 32 + 6 * 32;
const NODES_AT: usize = UPPER_AT + 22 * 40;

fn put(body: &mut [u8], at: usize, bytes: &[u8]) {
    body[at..at + bytes.len()].copy_from_slice(bytes);
}

fn attestation(source: u64, target: u64) -> Vec<u8> {
    let mut b = vec![0; wire::ATTESTATION_BODY];
    put(&mut b, 48, &source.to_le_bytes());
    put(&mut b, 88, &target.to_le_bytes());
    b
}

fn preferences(slot: u64) -> Vec<u8> {
    let mut b = vec![0; wire::PREFERENCES_BODY];
    put(&mut b, 32, &slot.to_le_bytes());
    b
}

fn envelope(slot: u64) -> Vec<u8> {
    let mut b = vec![0; wire::ENVELOPE_BODY];
    put(&mut b, 0, &slot.to_le_bytes());
    b
}

fn payload(slot: u64, present: u8, available: u8) -> Vec<u8> {
    let mut b = vec![0; wire::PAYLOAD_ATTESTATION_BODY];
    put(&mut b, 32, &slot.to_le_bytes());
    b[40] = present;
    b[41] = available;
    b
}

fn block(slot: u64, upper: &[VrfValue; 22]) -> Vec<u8> {
    let mut b = vec![0; wire::BLOCK_BODY];
    put(&mut b, 0, &slot.to_le_bytes());
    for (i, v) in upper.iter().enumerate() {
        put(&mut b, UPPER_AT + 40 * i, v);
    }
    b
}

/// Every DUTY line under `schedule`: `parse` gives the epoch and the claim read from the body bytes here, a block's
/// reveal and every message equal the file. Gives the count per kind.
fn sign_all(d: &Data, schedule: &Schedule) -> [usize; 4] {
    let (iz, network) = (IzarDuties, network(d));
    let mut per_kind = [0; 4];
    for v in &d.duties {
        per_kind[v.kind as usize] += 1;
        let duty = iz.parse(v.kind, &v.body, schedule).unwrap();
        assert_eq!(duty.kind as u8, v.kind);
        assert_eq!(duty.epoch, v.epoch, "kind {} at epoch {}", v.kind, v.epoch);
        let slot = |at: usize| u64::from_le_bytes(v.body[at..at + 8].try_into().unwrap());
        let claim = match v.kind {
            0 => Claim::Attestation { source: slot(48), target: slot(88) },
            1 => Claim::Block { slot: slot(0) },
            // The fee recipient: the body's bytes 48..68, as they are.
            2 => Claim::ProposerPreferences { slot: slot(32), fee_recipient: v.body[48..68].try_into().unwrap() },
            3 => Claim::PayloadAttestation { slot: slot(32) },
            _ => unreachable!(),
        };
        assert_eq!(duty.claim, claim);
        assert_eq!(duty.body, &v.body[..]);
        let mut out = [[0; 40]; 33];
        let reveal = if v.kind == 1 {
            assert!(iz.reveal(&d.seed, &duty, v.vrf_root.as_ref().unwrap(), &mut out));
            assert_eq!(Some(&out), v.reveal.as_ref());
            Some(&out)
        } else {
            None
        };
        assert_eq!(iz.message(&duty, reveal, &network, schedule), v.message);
    }
    per_kind
}

#[test]
fn every_duty_line_parses_reveals_and_signs_as_the_file_says() {
    let d = data();
    // Attestations, blocks, preferences, payload attestations: an empty or short file can't pass.
    assert_eq!(sign_all(&d, &d.schedule), [6, 8, 6, 12]);
}

/// Every ENVELOPE line: epoch, claim, block message, `M`. The block message equals the `M` of the `DUTY 1` line
/// with the same slot.
#[test]
fn every_envelope_line_parses_and_signs_as_the_file_says() {
    let d = data();
    let (iz, network) = (IzarDuties, network(&d));
    assert_eq!(d.envelopes.len(), 8);
    for e in &d.envelopes {
        let duty = iz.parse(4, &e.body, &d.schedule).unwrap();
        assert_eq!(duty.epoch, e.epoch);
        let slot = u64::from_le_bytes(e.body[..8].try_into().unwrap());
        let fee_recipient = e.body[112..132].try_into().unwrap();
        assert_eq!(duty.claim, Claim::PayloadEnvelope { slot, fee_recipient });
        assert_eq!(iz.envelope_block_message(&duty, &network, &d.schedule), Some(e.block_message));
        assert_eq!(iz.message(&duty, None, &network, &d.schedule), e.message);
        let block = d.duties.iter().find(|v| v.kind == 1 && u64::from_le_bytes(v.body[..8].try_into().unwrap()) == slot).expect("DUTY 1 of that slot");
        assert_eq!(e.block_message, block.message);
    }
}

/// One changed bit in each of the eleven fields of the body changes `M`.
#[test]
fn one_changed_bit_in_each_part_of_an_envelope_body_changes_m() {
    let d = data();
    let e = &d.envelopes[0];
    let (iz, network) = (IzarDuties, network(&d));
    // slot, proposer, parent, state, body root, fee, four nodes, requests root.
    let parts = [0, 8, 16, 48, 80, 112, 132, 164, 196, 228, 260];
    for at in parts {
        let mut body = e.body.clone();
        body[at] ^= 1;
        let duty = iz.parse(4, &body, &d.schedule).unwrap();
        assert_ne!(iz.message(&duty, None, &network, &d.schedule), e.message, "byte {at}");
    }
}

/// A fifth entry dated so that its first slot is 2^32, above every slot a block can name, changes no epoch and no
/// message: the file holds under it as under its own schedule.
#[test]
fn a_further_fork_dated_above_every_slot_changes_no_epoch_or_message() {
    let mut d = data();
    d.schedule.entries[4] = Some(fork(89_478_492, 5, 12_000, 32, false));
    assert!(IzarDuties.schedule_ok(&d.schedule));
    assert_eq!(sign_all(&d, &d.schedule), [6, 8, 6, 12]);
    // `pq` at genesis, so that the first EPOCH lines parse too.
    for e in d.schedule.entries.iter_mut().flatten() {
        e.pq = false;
    }
    d.schedule.entries[0].as_mut().unwrap().pq = true;
    for (slot, epoch) in &d.epochs {
        assert_eq!(IzarDuties.parse(2, &preferences(*slot), &d.schedule).unwrap().epoch, *epoch, "slot {slot}");
    }
    // The entry's lengths hold from the first slot of its epoch on: 640 + (89 478 492 - 20) x 48 = 2^32.
    assert_eq!(IzarDuties.parse(2, &preferences(u64::from(u32::MAX)), &d.schedule).unwrap().epoch, 89_478_491);
    assert_eq!(IzarDuties.parse(2, &preferences(1 << 32), &d.schedule).unwrap().epoch, 89_478_492);
}

#[test]
fn the_epoch_lines_hold_through_a_preferences_body_with_pq_at_genesis() {
    let mut d = data();
    for e in d.schedule.entries.iter_mut().flatten() {
        e.pq = false;
    }
    d.schedule.entries[0].as_mut().unwrap().pq = true;
    for (slot, epoch) in &d.epochs {
        let body = preferences(*slot);
        let duty = IzarDuties.parse(2, &body, &d.schedule).unwrap();
        assert_eq!(duty.epoch, *epoch, "slot {slot}");
    }
    assert_eq!(d.epochs.len(), 11);
}

/// A block duty built without the schedule: `reveal` reads the kind and the body only.
fn block_duty(body: &[u8], slot: u64) -> Duty<'_> {
    Duty { kind: DutyKind::Block, claim: Claim::Block { slot }, epoch: 0, body }
}

#[test]
fn reveals_equal_upstream_lean_vrf_proofs() {
    let d = data();
    // Slots 0 and 4095 bound four whole batches, so the key's lowest 10 levels are the standard ones.
    let key = lean_vrf::VrfKey::pruned(d.seed, 0..=4095).unwrap();
    let root = key.root();
    for slot in [0u32, 1023, 1024, 4095] {
        let proof = key.proof(slot).unwrap();
        let upper: &[VrfValue; 22] = proof[11..].try_into().unwrap();
        let body = block(u64::from(slot), upper);
        let mut out = [[0; 40]; 33];
        let duty = block_duty(&body, u64::from(slot));
        assert!(IzarDuties.reveal(&d.seed, &duty, &root, &mut out), "slot {slot}");
        assert_eq!(out, proof, "slot {slot}");
    }
}

#[test]
fn one_changed_bit_in_a_sibling_the_seed_or_the_root_gives_false_and_a_zeroed_proof() {
    let d = data();
    let v = d.duties.iter().find(|v| v.kind == 1).unwrap();
    let (iz, root) = (IzarDuties, v.vrf_root.as_ref().unwrap());
    let duty = iz.parse(1, &v.body, &d.schedule).unwrap();
    let mut body = v.body.clone();
    body[UPPER_AT + 40 * 21] ^= 1;
    let sibling = iz.parse(1, &body, &d.schedule).unwrap();
    let mut seed = d.seed;
    seed[31] ^= 0x80;
    let mut other_root = *root;
    other_root[39] ^= 1;
    let mut out = [[0xaa; 40]; 33];
    assert!(!iz.reveal(&d.seed, &sibling, root, &mut out));
    assert_eq!(out, [[0; 40]; 33]);
    out.fill([0xaa; 40]);
    assert!(!iz.reveal(&seed, &duty, root, &mut out));
    assert_eq!(out, [[0; 40]; 33]);
    out.fill([0xaa; 40]);
    assert!(!iz.reveal(&d.seed, &duty, &other_root, &mut out));
    assert_eq!(out, [[0; 40]; 33]);
    out.fill([0xaa; 40]);
    assert!(iz.reveal(&d.seed, &duty, root, &mut out));
    assert_eq!(Some(&out), v.reveal.as_ref());
}

#[test]
fn a_reveal_for_another_kind_or_a_body_of_another_length_is_false_and_a_zeroed_proof() {
    let d = data();
    let v = d.duties.iter().find(|v| v.kind == 1).unwrap();
    let (iz, root) = (IzarDuties, v.vrf_root.as_ref().unwrap());
    let duty = iz.parse(1, &v.body, &d.schedule).unwrap();
    let mut long = v.body.clone();
    long.push(0);
    // The block's own body and slot each time, so that nothing but the guard can refuse.
    for wrong in [
        Duty { kind: DutyKind::ProposerPreferences, ..duty },
        Duty { body: &long, ..duty },
        Duty { body: &v.body[..v.body.len() - 1], ..duty },
    ] {
        let mut out = [[0xaa; 40]; 33];
        assert!(!iz.reveal(&d.seed, &wrong, root, &mut out));
        assert_eq!(out, [[0; 40]; 33]);
    }
}

fn parse<'a>(kind: u8, body: &'a [u8], schedule: &Schedule) -> Result<Duty<'a>, Refusal> {
    IzarDuties.parse(kind, body, schedule)
}

#[test]
fn a_body_one_byte_short_or_long_is_a_bad_request_and_the_exact_length_passes() {
    let d = data();
    let upper = [[7; 40]; 22];
    // The kind, a well-formed body, and the epoch the file's EPOCH lines give its slot.
    let cases: [(u8, Vec<u8>, u64); 5] =
        [(0, attestation(9, 10), 10), (1, block(320, &upper), 10), (2, preferences(640), 20), (3, payload(640, 0, 1), 20), (4, envelope(320), 10)];
    for (kind, body, epoch) in cases {
        for len in [body.len() - 1, body.len() + 1] {
            let mut wrong = vec![0; len];
            let keep = len.min(body.len());
            wrong[..keep].copy_from_slice(&body[..keep]);
            assert_eq!(parse(kind, &wrong, &d.schedule), Err(Refusal::BadRequest), "kind {kind}, {len} bytes");
        }
        assert_eq!(parse(kind, &body, &d.schedule).unwrap().epoch, epoch);
    }
    assert_eq!(parse(1, &[0; 1152], &d.schedule), Err(Refusal::BadRequest), "the old 1152-byte block body");
}

#[test]
fn a_payload_flag_other_than_0_or_1_is_a_bad_request_and_0_or_1_passes() {
    let d = data();
    for (present, available) in [(2, 0), (0, 2), (255, 1)] {
        assert_eq!(parse(3, &payload(640, present, available), &d.schedule), Err(Refusal::BadRequest));
    }
    for (present, available) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        assert_eq!(parse(3, &payload(640, present, available), &d.schedule).unwrap().epoch, 20);
    }
}

#[test]
fn a_block_slot_above_u32_max_is_a_bad_request_and_u32_max_passes() {
    let d = data();
    let upper = [[7; 40]; 22];
    let body = block(u64::from(u32::MAX), &upper);
    let duty = IzarDuties.parse(1, &body, &d.schedule).unwrap();
    assert_eq!((duty.claim, duty.epoch), (Claim::Block { slot: u64::from(u32::MAX) }, 89_478_491));
    let body = block(u64::from(u32::MAX) + 1, &upper);
    assert_eq!(parse(1, &body, &d.schedule), Err(Refusal::BadRequest));
    let body = envelope(u64::from(u32::MAX));
    assert_eq!(IzarDuties.parse(4, &body, &d.schedule).unwrap().epoch, 89_478_491);
    assert_eq!(parse(4, &envelope(u64::from(u32::MAX) + 1), &d.schedule), Err(Refusal::BadRequest));
}

#[test]
fn a_source_above_the_target_is_a_bad_request_and_equal_passes() {
    let d = data();
    assert_eq!(parse(0, &attestation(11, 10), &d.schedule), Err(Refusal::BadRequest));
    let body = attestation(10, 10);
    let duty = IzarDuties.parse(0, &body, &d.schedule).unwrap();
    assert_eq!((duty.claim, duty.epoch), (Claim::Attestation { source: 10, target: 10 }, 10));
}

/// The claim carries the body's bytes 48..68 and nothing around them: twenty bytes, all different, so that a read
/// shifted by one shows; the file's first preference line gives its own address.
#[test]
fn the_preferences_claim_carries_bytes_48_to_68_as_they_are() {
    let d = data();
    let address = core::array::from_fn(|i| 0x07 + 11 * i as u8);
    let mut body = preferences(640);
    put(&mut body, 48, &address);
    let duty = IzarDuties.parse(2, &body, &d.schedule).unwrap();
    assert_eq!(duty.claim, Claim::ProposerPreferences { slot: 640, fee_recipient: address });
    // `DUTY 2 10 ...` of the file: after the slot and the validator index, before the gas limit.
    let first = &d.duties.iter().find(|v| v.kind == 2).unwrap().body;
    let fee_recipient = array("ac967e92164c9bafbdeb1e2f425df8fe079408fe");
    assert_eq!(IzarDuties.parse(2, first, &d.schedule).unwrap().claim, Claim::ProposerPreferences { slot: 0x147, fee_recipient });
}

#[test]
fn preferences_at_slot_u64_max_pass_under_the_file_s_schedule() {
    let d = data();
    let body = preferences(u64::MAX);
    let duty = IzarDuties.parse(2, &body, &d.schedule).unwrap();
    assert_eq!(duty.epoch, 384_307_168_202_282_331);
    assert_eq!(duty.claim, Claim::ProposerPreferences { slot: u64::MAX, fee_recipient: [0; 20] }, "a body of zeros pays the zero address");
    // One epoch per slot from epoch 1 on: the last slot's epoch doesn't fit in a u64, the one before does.
    let each = schedule(&[Some(fork(1, 1, 96_000, 1, true))]);
    assert_eq!(parse(2, &body, &each), Err(Refusal::BadRequest));
    assert_eq!(parse(2, &preferences(u64::MAX - 1), &each).unwrap().epoch, u64::MAX);
}

#[test]
fn the_epoch_before_pq_or_no_pq_entry_is_before_fork() {
    let d = data();
    let upper = [[7; 40]; 22];
    // The epoch just before the pq entry (epoch 10) and the pq epoch itself.
    assert_eq!(parse(0, &attestation(9, 9), &d.schedule), Err(Refusal::BeforeFork));
    assert_eq!(parse(0, &attestation(9, 10), &d.schedule).unwrap().epoch, 10);
    // No pq entry, whatever else the schedule holds; an empty schedule.
    let mut no_pq = d.schedule;
    for e in no_pq.entries.iter_mut().flatten() {
        e.pq = false;
    }
    let empty = schedule(&[]);
    for s in [&no_pq, &empty] {
        assert_eq!(parse(0, &attestation(9, 10), s), Err(Refusal::BeforeFork));
        assert_eq!(parse(1, &block(320, &upper), s), Err(Refusal::BeforeFork));
        assert_eq!(parse(2, &preferences(320), s), Err(Refusal::BeforeFork));
        assert_eq!(parse(3, &payload(320, 0, 1), s), Err(Refusal::BeforeFork));
        assert_eq!(parse(4, &envelope(320), s), Err(Refusal::BeforeFork));
    }
    // The highest epoch a duty can name passes under the file's schedule.
    assert_eq!(parse(0, &attestation(0, u64::MAX), &d.schedule).unwrap().epoch, u64::MAX);
    // A schedule of dated entries only, with no pq entry among them.
    let mut dated_no_pq = schedule(&[Some(fork(0, 1, 12_000, 32, false)), Some(fork(10, 2, 12_000, 32, false))]);
    for e in dated_no_pq.entries.iter_mut().flatten() {
        e.pq = false;
    }
    for s in [&dated_no_pq, &empty] {
        assert_eq!(parse(1, &block(320, &upper), s), Err(Refusal::BeforeFork));
    }
}

#[test]
fn two_faults_show_the_order_kind_length_values_fork() {
    let d = data();
    // A wrong value under an empty schedule: the value comes first.
    assert_eq!(parse(3, &payload(640, 2, 0), &schedule(&[])), Err(Refusal::BadRequest));
    // An unknown kind with a wrong length: the kind comes first.
    for kind in [5, 255] {
        assert_eq!(parse(kind, &[0; 5], &d.schedule), Err(Refusal::UnknownDuty));
        assert_eq!(parse(kind, &[0; wire::BLOCK_BODY], &schedule(&[])), Err(Refusal::UnknownDuty));
    }
}

#[test]
fn broken_inputs_give_a_zero_message() {
    let d = data();
    let (iz, network) = (IzarDuties, network(&d));
    let v = d.duties.iter().find(|v| v.kind == 1).unwrap();
    let block = iz.parse(1, &v.body, &d.schedule).unwrap();
    // A block without a reveal.
    assert_eq!(iz.message(&block, None, &network, &d.schedule), [0; 40]);
    let body = attestation(9, 10);
    let att = iz.parse(0, &body, &d.schedule).unwrap();
    let proof = [[0xaa; 40]; 33];
    // A reveal with another kind.
    assert_eq!(iz.message(&att, Some(&proof), &network, &d.schedule), [0; 40]);
    // A body of another length, with and without a reveal.
    for len in [wire::ATTESTATION_BODY - 1, wire::ATTESTATION_BODY + 1] {
        let mut body = attestation(9, 10);
        body.resize(len, 0);
        let duty = Duty { kind: DutyKind::Attestation, claim: att.claim, epoch: att.epoch, body: &body };
        assert_eq!(iz.message(&duty, None, &network, &d.schedule), [0; 40]);
    }
    for len in [wire::BLOCK_BODY - 1, wire::BLOCK_BODY + 1] {
        let mut body = v.body.clone();
        body.resize(len, 0);
        let duty = Duty { kind: DutyKind::Block, claim: block.claim, epoch: block.epoch, body: &body };
        assert_eq!(iz.message(&duty, v.reveal.as_ref(), &network, &d.schedule), [0; 40]);
    }
    // The same block with its reveal and body is the file's message.
    assert_eq!(iz.message(&block, v.reveal.as_ref(), &network, &d.schedule), v.message);
}

#[test]
fn e_min_ms_is_the_shortest_epoch_and_the_floor_for_none() {
    let d = data();
    let iz = IzarDuties;
    assert_eq!(iz.e_min_ms(&d.schedule), 384_000); // 12 000 * 32, under 10 000 * 48
    let mut shorter = d.schedule;
    shorter.entries[4] = Some(fork(30, 5, 1_000, 100, false));
    assert_eq!(iz.e_min_ms(&shorter), 100_000);
    assert_eq!(iz.e_min_ms(&schedule(&[])), 96_000);
}

#[test]
fn schedule_ok_takes_the_file_s_schedule_and_refuses_what_is_no_legal_table() {
    let (d, iz) = (data(), IzarDuties);
    let genesis = |slot_ms, spe| schedule(&[Some(fork(0, 1, slot_ms, spe, true))]);
    assert!(iz.schedule_ok(&d.schedule));
    // Empty; a first epoch other than 0; a `Some` after a `None`.
    assert!(!iz.schedule_ok(&schedule(&[])));
    assert!(!iz.schedule_ok(&schedule(&[Some(fork(1, 1, 12_000, 32, true))])));
    let mut hole = d.schedule;
    hole.entries[1] = None;
    assert!(!iz.schedule_ok(&hole));
    // Entry 0 with `slot_ms` 0, with `slots_per_epoch` 0, or with an epoch of 95 999 ms; 96 000 passes.
    for (slot_ms, spe) in [(0, 32), (12_000, 0), (95_999, 1)] {
        assert!(!iz.schedule_ok(&genesis(slot_ms, spe)), "slot_ms {slot_ms}, slots_per_epoch {spe}");
    }
    assert!(iz.schedule_ok(&genesis(96_000, 1)));
    // A second entry that is no legal append: an epoch not above, a length under the floor, a zero length, a second
    // `pq`, the genesis's version, the epoch `u64::MAX`, which no duty could name. The highest epoch below it passes.
    let second = |pq: bool, e: ForkEntry| schedule(&[Some(fork(0, 1, 12_000, 32, pq)), Some(e)]);
    assert!(!iz.schedule_ok(&second(false, fork(0, 2, 12_000, 32, true))));
    assert!(!iz.schedule_ok(&second(false, fork(10, 2, 95_999, 1, true))));
    assert!(!iz.schedule_ok(&second(false, fork(10, 2, 0, 32, true))));
    assert!(!iz.schedule_ok(&second(true, fork(10, 2, 12_000, 32, true))));
    assert!(!iz.schedule_ok(&second(false, fork(10, 1, 12_000, 32, true))));
    assert!(!iz.schedule_ok(&second(false, fork(u64::MAX, 2, 12_000, 32, true))));
    assert!(iz.schedule_ok(&second(false, fork(u64::MAX - 1, 2, 12_000, 32, true))));
    // Three entries: legal; not with the middle one's version again, nor with an epoch that falls.
    let third = |e: ForkEntry| schedule(&[Some(fork(0, 1, 12_000, 32, false)), Some(fork(10, 2, 12_000, 32, true)), Some(e)]);
    assert!(iz.schedule_ok(&third(fork(30, 3, 12_000, 32, false))));
    assert!(!iz.schedule_ok(&third(fork(30, 2, 12_000, 32, false))));
    assert!(!iz.schedule_ok(&third(fork(9, 3, 12_000, 32, false))));
}

#[test]
fn one_legal_append_is_a_step() {
    let (d, iz) = (data(), IzarDuties);
    let mut appended = d.schedule;
    appended.entries[4] = Some(fork(30, 5, 12_000, 32, false));
    assert!(iz.schedule_step_ok(&d.schedule, &appended));
    // 96 000 ms passes.
    let mut long = d.schedule;
    long.entries[4] = Some(fork(30, 5, 1_000, 96, false));
    assert!(iz.schedule_step_ok(&d.schedule, &long));
    // The highest epoch a duty can name.
    let mut last = d.schedule;
    last.entries[4] = Some(fork(u64::MAX - 1, 5, 12_000, 32, false));
    assert!(iz.schedule_step_ok(&d.schedule, &last));
}

#[test]
fn anything_else_is_no_step() {
    let (d, iz) = (data(), IzarDuties);
    let now = &d.schedule;
    // No change.
    assert!(!iz.schedule_step_ok(now, now));
    // Two appends at once.
    let mut two = d.schedule;
    two.entries[4] = Some(fork(30, 5, 12_000, 32, false));
    two.entries[5] = Some(fork(40, 6, 12_000, 32, false));
    let mut cases = vec![two];
    let mut changed = d.schedule;
    changed.entries[2].as_mut().unwrap().version = [9, 9, 9, 1]; // a changed version
    cases.push(changed);
    let mut mixed = d.schedule;
    mixed.entries[4] = Some(fork(30, 5, 12_000, 32, false)); // a legal append beside a changed entry
    mixed.entries[1].as_mut().unwrap().version = [9, 9, 9, 1];
    cases.push(mixed);
    let mut removed = d.schedule;
    removed.entries[3] = None; // a removed entry
    cases.push(removed);
    let mut second_pq = d.schedule;
    second_pq.entries[4] = Some(fork(30, 5, 12_000, 32, true)); // a second `pq`
    cases.push(second_pq);
    let mut below = d.schedule;
    below.entries[4] = Some(fork(20, 5, 12_000, 32, false)); // an epoch not above the last
    cases.push(below);
    let mut short = d.schedule;
    short.entries[4] = Some(fork(30, 5, 95_999, 1, false)); // an epoch of 95 999 ms
    cases.push(short);
    let mut twice = d.schedule;
    twice.entries[4] = Some(fork(30, 1, 12_000, 32, false)); // a version the schedule has: entry 0's
    cases.push(twice);
    let mut middle = d.schedule;
    middle.entries[4] = Some(ForkEntry { version: [9, 0, 0, 1], ..fork(30, 5, 12_000, 32, false) }); // the pq entry's version
    cases.push(middle);
    let mut undated = d.schedule;
    undated.entries[4] = Some(fork(u64::MAX, 5, 12_000, 32, false)); // the epoch `u64::MAX`
    cases.push(undated);
    for next in &cases {
        assert!(!iz.schedule_step_ok(now, next), "{next:?}");
    }
    // A full table of 16 can't be extended: not by leaving it, nor by changing its last entry.
    let mut full = schedule(&[Some(fork(0, 1, 12_000, 32, true))]);
    for (i, e) in full.entries.iter_mut().enumerate().skip(1) {
        *e = Some(fork(i as u64, (i + 1) as u8, 12_000, 32, false));
    }
    assert!(iz.schedule_ok(&full));
    assert!(!iz.schedule_step_ok(&full, &full));
    let mut changed = full;
    changed.entries[15] = Some(fork(16, 16, 12_000, 32, false));
    assert!(!iz.schedule_step_ok(&full, &changed));
}

/// `schedule_hash` is SHAKE256 over the entries as `wire::write_fork` writes them: three entries and their 21 bytes
/// written out here, for `n` = 0 to 3. A field of an entry below `n` changes it; an entry at `n` or above doesn't.
#[test]
fn schedule_hash_is_shake256_over_the_entries_as_written() {
    let entries = [
        ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true },
        ForkEntry { epoch: 50, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 64, pq: false },
        ForkEntry { epoch: 100, version: [7, 0, 0, 3], slot_ms: 96_000, slots_per_epoch: 1, pq: false },
    ];
    // Each as `epoch BE 8 | version 4 | slot_ms BE 4 | slots_per_epoch BE 4 | pq 1`.
    let bytes: [[u8; 21]; 3] = [
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0x2e, 0xe0, 0, 0, 0, 32, 1],
        [0, 0, 0, 0, 0, 0, 0, 50, 0, 0, 0, 2, 0, 0, 0x2e, 0xe0, 0, 0, 0, 64, 0],
        [0, 0, 0, 0, 0, 0, 0, 100, 7, 0, 0, 3, 0, 1, 0x77, 0, 0, 0, 0, 1, 0],
    ];
    let mut s = Schedule { entries: [None; MAX_FORKS] };
    s.entries[..3].copy_from_slice(entries.map(Some).as_slice());
    assert!(IzarDuties.schedule_ok(&s));
    let expected: Vec<[u8; 32]> = (0..=3)
        .map(|n| {
            let mut out = [0u8; 32];
            keccak256::shake256(&bytes[..n].iter().map(|b| &b[..]).collect::<Vec<_>>(), &mut out);
            out
        })
        .collect();
    for (n, hash) in expected.iter().enumerate() {
        assert_eq!(IzarDuties.schedule_hash(&s, n), *hash, "n {n}");
        if n < 3 {
            // An entry at `n` or above isn't hashed.
            let mut other = s;
            other.entries[n].as_mut().unwrap().slot_ms ^= 1;
            assert_eq!(IzarDuties.schedule_hash(&other, n), *hash, "n {n}: a change at or above it");
        }
    }
    assert_ne!(expected[0], expected[1]);
    assert_ne!(expected[1], expected[2]);
    assert_ne!(expected[2], expected[3]);
    // Every field of every entry below `n` = 3.
    for i in 0..3 {
        for field in 0..5 {
            let mut other = s;
            let e = other.entries[i].as_mut().unwrap();
            match field {
                0 => e.epoch += 1,
                1 => e.version[3] ^= 1,
                2 => e.slot_ms ^= 1,
                3 => e.slots_per_epoch ^= 1,
                _ => e.pq = !e.pq,
            }
            assert_ne!(IzarDuties.schedule_hash(&other, 3), expected[3], "entry {i}, field {field}");
        }
    }
}

/// Every line of `testdata/pop_vectors.txt`: `M`, and the leaf with none, one and two used.
#[test]
fn pop_vectors_give_m_and_the_occasional_leaf() {
    let text = include_str!("../testdata/pop_vectors.txt");
    let iz = IzarDuties;
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let w: Vec<&str> = line.split_whitespace().collect();
        let chain_id: u64 = w[0].parse().unwrap();
        let bls: [u8; 48] = array(w[1]);
        let pk_bytes: [u8; 40] = array(w[2]);
        let pubkey = solo_api::PublicKey { p: pk_bytes[..20].try_into().unwrap(), root: pk_bytes[20..].try_into().unwrap() };
        let want_m: Message = array(w[3]);
        let (none, one, two): (u32, u32, u32) = (w[4].parse().unwrap(), w[5].parse().unwrap(), w[6].parse().unwrap());
        let m = iz.pop_message(chain_id, &bls, &pubkey);
        assert_eq!(m, want_m, "{line}");
        assert_eq!(iz.occasional_leaf(&m, &[]), Some(none), "{line}");
        assert_eq!(iz.occasional_leaf(&m, &[none]), Some(one), "{line}");
        assert_eq!(iz.occasional_leaf(&m, &[none, one]), Some(two), "{line}");
    }
}

fn net(genesis_time: u64) -> Network {
    Network { genesis_validators_root: [0; 32], chain_id: 1, genesis_time }
}

/// `before_pq`: no `pq` entry; one second before the start; at the start; two epoch lengths before the fork.
#[test]
fn before_pq_holds_until_the_start_of_the_pq_epoch() {
    let iz = IzarDuties;
    let genesis = ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: false };
    let mut none = Schedule { entries: [None; MAX_FORKS] };
    none.entries[0] = Some(genesis);
    assert!(iz.before_pq(u64::MAX, &net(0), &none), "no pq entry");
    let mut one = none;
    one.entries[1] = Some(ForkEntry { epoch: 1, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 32, pq: true });
    // start(1) = 0 + 1 * 384 s = 384.
    assert!(iz.before_pq(383, &net(0), &one), "one second before the start");
    assert!(!iz.before_pq(384, &net(0), &one), "at the start");
    // genesis_time 1000: start(1) = 1000 + 384 = 1384.
    assert!(iz.before_pq(1383, &net(1000), &one), "one second before the start, genesis not 0");
    assert!(!iz.before_pq(1384, &net(1000), &one), "at the start, genesis not 0");
    let mut two = none;
    two.entries[1] = Some(ForkEntry { epoch: 2, version: [0, 0, 0, 2], slot_ms: 6_000, slots_per_epoch: 32, pq: false });
    two.entries[2] = Some(ForkEntry { epoch: 4, version: [0, 0, 0, 3], slot_ms: 12_000, slots_per_epoch: 32, pq: true });
    // start(4) = 2 * 384 + 2 * 192 = 768 + 384 = 1152.
    assert!(iz.before_pq(1151, &net(0), &two));
    assert!(!iz.before_pq(1152, &net(0), &two));
}

struct BlockState {
    name: String,
    body: Vec<u8>,
    reveal: VrfProof,
    state: [u8; 32],
    body_root: [u8; 32],
    block: [u8; 32],
    zero_state: [u8; 32],
}

/// A `block_state.txt` line: 1072-byte prefix without VRF siblings, then reveal and three roots. The test puts 880
/// zero bytes between the roots and the nodes.
fn block_states() -> Vec<BlockState> {
    let mut out = Vec::new();
    for line in include_str!("../testdata/block_state.txt").lines().filter(|l| l.starts_with("BLOCKSTATE ")) {
        let f: Vec<&str> = line.split(' ').collect();
        let part = hex(f[2]);
        assert_eq!(part.len(), 1072, "{}", f[1]);
        let mut body = vec![0u8; wire::BLOCK_BODY];
        body[..UPPER_AT].copy_from_slice(&part[..UPPER_AT]);
        body[NODES_AT..].copy_from_slice(&part[UPPER_AT..]);
        out.push(BlockState {
            name: f[1].into(),
            body,
            reveal: proof(f[3]),
            state: array(f[4]),
            body_root: array(f[5]),
            block: array(f[6]),
            zero_state: array(f[7]),
        });
    }
    out
}

fn slot_of(body: &[u8]) -> u64 {
    u64::from_le_bytes(body[..8].try_into().unwrap())
}

/// SSZ root of the 112-byte header.
fn header_root(header: &[u8; 112]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let hash = |a: &[u8; 32], b: &[u8; 32]| {
        let mut h = Sha256::new();
        h.update(a);
        h.update(b);
        h.finalize().into()
    };
    let chunk8 = |at: usize| {
        let mut c = [0u8; 32];
        c[..8].copy_from_slice(&header[at..at + 8]);
        c
    };
    let leaves = [
        chunk8(0),
        chunk8(8),
        header[16..48].try_into().unwrap(),
        header[48..80].try_into().unwrap(),
        header[80..].try_into().unwrap(),
        [0; 32],
        [0; 32],
        [0; 32],
    ];
    let n0 = hash(&leaves[0], &leaves[1]);
    let n1 = hash(&leaves[2], &leaves[3]);
    let n2 = hash(&leaves[4], &leaves[5]);
    let n3 = hash(&leaves[6], &leaves[7]);
    hash(&hash(&n0, &n1), &hash(&n2, &n3))
}

#[test]
fn every_block_state_line_gives_the_roots() {
    let lines = block_states();
    assert_eq!(lines.len(), 8);
    for line in &lines {
        let epoch = slot_of(&line.body) / 32;
        let header = solo_duty::block_header(&line.body, &line.reveal, epoch).expect("a header");
        assert_eq!(&header[48..80], &line.state, "{}", line.name);
        assert_eq!(&header[80..], &line.body_root, "{}", line.name);
        assert_eq!(header_root(&header), line.block, "{}", line.name);
    }
}

/// One changed bit in the old mix or in each of the 25 nodes changes the state root. The eight `block_state.txt`
/// lines hold `reveal[0]`: with `block_header` alone a change of `reveal[0]` also changes the body root.
#[test]
fn one_changed_bit_in_the_mix_or_a_node_changes_the_state_root() {
    let line = &block_states()[0];
    let epoch = slot_of(&line.body) / 32;
    let root = |body: &[u8], reveal: &VrfProof| {
        let header = solo_duty::block_header(body, reveal, epoch).unwrap();
        <[u8; 32]>::try_from(&header[48..80]).unwrap()
    };
    let base = root(&line.body, &line.reveal);
    let mut body = line.body.clone();
    body[48] ^= 1;
    assert_ne!(root(&body, &line.reveal), base, "old mix");
    for k in 0..25 {
        let mut body = line.body.clone();
        body[NODES_AT + 32 * k] ^= 1;
        assert_ne!(root(&body, &line.reveal), base, "node {k}");
    }
}

#[test]
fn nodes_1_and_2_swapped_give_another_state_root() {
    let line = &block_states()[0];
    let epoch = slot_of(&line.body) / 32;
    let header = solo_duty::block_header(&line.body, &line.reveal, epoch).unwrap();
    let base: [u8; 32] = header[48..80].try_into().unwrap();
    let mut body = line.body.clone();
    let (a, b) = (NODES_AT, NODES_AT + 32);
    let (left, right) = (body[a..a + 32].to_vec(), body[b..b + 32].to_vec());
    body[a..a + 32].copy_from_slice(&right);
    body[b..b + 32].copy_from_slice(&left);
    let swapped = solo_duty::block_header(&body, &line.reveal, epoch).unwrap();
    assert_ne!(&swapped[48..80], &base);
}

/// For all eight lines, `block_header` with 33 zero values gives the last column in bytes 48..80.
#[test]
fn a_zero_reveal_header_matches_the_zero_state_root() {
    let zero = [[0u8; 40]; 33];
    let lines = block_states();
    assert_eq!(lines.len(), 8);
    for line in &lines {
        let epoch = slot_of(&line.body) / 32;
        let header = solo_duty::block_header(&line.body, &zero, epoch).expect("a header");
        assert_eq!(&header[48..80], &line.zero_state, "{}", line.name);
    }
}

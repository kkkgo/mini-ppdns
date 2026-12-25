// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Remote control: the pplog server reads and changes the config file through
//! the port this device reports to. <https://github.com/kkkgo/pplog_spec>
//! defines the protocol.
//!
//! The device opens no port and always speaks first. It sends STATUS, and the
//! server's COMMANDs come back over the same connected socket. A COMMAND has
//! to name the session it is meant for, whose id was drawn at random when the
//! configuration was started, so one recorded earlier is worth nothing later
//! and neither side needs a clock for it.
//!
//! This module checks a change and stages it; running it, on trial until the
//! server has been heard from under it, is up to the [`Supervisor`].
//!
//! [`Supervisor`]: super::Supervisor

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::{Plan, Source};
use crate::conffile::{self, rev_of, Block, Document, Rev, Staged};
use crate::pplog::{room_in, Peer};
use crate::settings::{Pplog, RemoteConfig};
use crate::{ini, log, sysinfo};

const PROTOCOL: u8 = 1;

/// Frame types.
const STATUS: u8 = 30;
const COMMAND: u8 = 31;
const REPLY: u8 = 32;

const OP_ACK: u8 = 0;
const OP_OUTLINE: u8 = 1;
const OP_READ: u8 = 2;
const OP_FIND: u8 = 3;
const OP_PUT: u8 = 4;
const OP_APPLY: u8 = 5;

const DONE: u8 = 0;
/// The body is shorter than the operation takes.
const BAD_REQUEST: u8 = 1;
/// An operation this version does not have.
const UNSUPPORTED: u8 = 2;
/// The config file cannot be read.
const FILE_ERROR: u8 = 3;
/// The file is not at the revision the request was made for.
const CHANGED: u8 = 4;
/// A later transaction has taken this one's place.
const STALE: u8 = 5;
/// An earlier transaction has not been decided yet.
const BUSY: u8 = 6;
/// The upload is not the script the request describes.
const INCOMPLETE: u8 = 7;
const TOO_LARGE: u8 = 8;

/// Largest body of a frame sent from here: what a packet of 1232 bytes holds.
/// That size gets through any tunnel in one piece, and a request whose answer
/// never arrives is worse than one more request.
const MAX_BODY: usize = room_in(1232);
/// Room for the result in a REPLY, after its request id, operation and code.
const REPLY_ROOM: usize = MAX_BODY - 6;
/// Largest config file this works on, and largest edit script it takes. While
/// a change is prepared the old text, the script and the new text are all in
/// memory, on devices that may have 64 MB of it.
const MAX_CONFIG: usize = 4 << 20;
/// Longest transaction message, and longest name of a host or version, sent:
/// a STATUS has to fit a packet whatever it is about.
const MAX_MESSAGE: usize = 512;
const MAX_NAME: usize = 100;

/// Time between STATUS packets, unless the server asks for another.
const POLL_EVERY: Duration = Duration::from_secs(20);
const POLL_EVERY_MAX: u16 = 300;
/// While the server does not answer, STATUS is repeated after one second and
/// then at twice the wait each time, up to this.
const RETRY_MAX: Duration = Duration::from_secs(60);
/// The same limit while a transaction is undecided: its trial is running out.
const RETRY_MAX_PENDING: Duration = Duration::from_secs(5);
/// Unanswered STATUS packets before the server's name is looked up again and
/// a fresh socket takes over: its address may have moved, or a NAT on the way
/// may have forgotten this one.
const REDIAL_AFTER: u32 = 4;

/// How long a new configuration may run without word from the server, unless
/// the transaction says otherwise, and the limits to what it can say.
const TRIAL: u16 = 90;
const TRIAL_MIN: u16 = 5;
const TRIAL_MAX: u16 = 600;

/// Where the latest transaction stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    /// There has been none since the process started.
    #[default]
    Idle = 0,
    /// Accepted; the new configuration is being brought up.
    Applying = 1,
    /// The new configuration runs, unsaved, until the server is heard from.
    Trial = 2,
    /// The new configuration runs and is in the file.
    Saved = 3,
    /// Refused; nothing was changed.
    Rejected = 4,
    /// The new configuration ran but was given up; the previous one is back.
    Reverted = 5,
}

#[derive(Clone, Debug, Default)]
pub struct Txn {
    pub id: u32,
    pub state: State,
    /// The revision this transaction makes of the file; zero if it was refused
    /// before there was one.
    pub rev: Rev,
    /// Why it was refused or given up; until then, what the new configuration
    /// was warned about.
    pub message: String,
}

impl Txn {
    fn undecided(&self) -> bool {
        matches!(self.state, State::Applying | State::Trial)
    }
}

/// What a control channel reports to whoever runs the configuration.
pub enum Event<S: Source> {
    /// The server answered the control channel of this configuration, by its
    /// [`Control::id`].
    Contact(u32),
    /// Run this instead. The transaction is already marked `Applying`.
    Apply(Box<Change<S>>),
}

/// A configuration the server asked for, checked and ready to run.
pub struct Change<S: Source> {
    pub plan: Plan<S::Own>,
    pub doc: Arc<Document>,
    /// The file to put in place once the change is confirmed. `None` when it
    /// already reads like this.
    pub staged: Option<Staged>,
    pub trial: Duration,
}

/// The control channel of one running configuration.
pub struct Control<S: Source> {
    /// Which configuration this speaks for.
    pub id: u32,
    pub source: Arc<S>,
    /// The text the configuration was made from.
    pub running: Arc<Document>,
    pub access: RemoteConfig,
    pub peer: Arc<Peer>,
    pub txn: Arc<watch::Sender<Txn>>,
    pub events: mpsc::UnboundedSender<Event<S>>,
    /// When the process started.
    pub started: std::time::Instant,
}

impl<S: Source> Control<S> {
    /// Serve until `stop` flips, which it does before anything about the
    /// configuration that takes over is put on record.
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        let Some(path) = self.source.path().map(Path::to_path_buf) else {
            return;
        };
        let session = Session::new(self, path).serve(stop.clone());
        tokio::select! {
            biased;
            _ = stop.wait_for(|stop| *stop) => {}
            _ = session => {}
        }
    }
}

/// Why a request was turned down: a code, and words for a person.
type Refusal = (u8, String);

fn refuse<T>(code: u8, why: impl Into<String>) -> Result<T, Refusal> {
    Err((code, why.into()))
}

/// Takes a request's body apart from the front.
struct Body<'a>(&'a [u8]);

impl<'a> Body<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Refusal> {
        let Some((head, rest)) = self.0.split_first_chunk::<N>() else {
            return refuse(BAD_REQUEST, "request cut short");
        };
        self.0 = rest;
        Ok(*head)
    }

    fn u16(&mut self) -> Result<u16, Refusal> {
        self.take().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32, Refusal> {
        self.take().map(u32::from_be_bytes)
    }

    fn offset(&mut self) -> Result<usize, Refusal> {
        Ok(self.u32()? as usize)
    }
}

/// Append a string behind its length, cut to `max` (at most 255) bytes.
fn put_str(b: &mut Vec<u8>, s: &str, max: usize) {
    let s = cut(s, max);
    b.push(s.len() as u8);
    b.extend_from_slice(s.as_bytes());
}

fn put_len(b: &mut Vec<u8>, n: usize) {
    b.extend_from_slice(&(n as u32).to_be_bytes());
}

/// `txn(4) state(1) rev(8) size(2) message(size)`.
fn put_txn(b: &mut Vec<u8>, txn: &Txn) {
    b.extend_from_slice(&txn.id.to_be_bytes());
    b.push(txn.state as u8);
    b.extend_from_slice(&txn.rev);
    let message = cut(&txn.message, MAX_MESSAGE);
    b.extend_from_slice(&(message.len() as u16).to_be_bytes());
    b.extend_from_slice(message.as_bytes());
}

/// The longest start of `s` that is at most `max` bytes.
fn cut(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The config file as last read, and what it looked like from outside then.
struct Snapshot {
    doc: Arc<Document>,
    blocks: Vec<Block>,
    stamp: Option<Stamp>,
}

type Stamp = (u64, u64, i64, i64, i64, i64);

/// The edit script of the transaction being uploaded.
#[derive(Default)]
struct Upload {
    txn: u32,
    script: Vec<u8>,
}

struct Session<S: Source> {
    ctl: Control<S>,
    path: PathBuf,
    device: [u8; 8],
    file: Snapshot,
    upload: Upload,
    /// What an APPLY has come to, until its reply is out.
    verdict: Option<(Txn, Option<Change<S>>)>,
    /// `None` until dialed, and again once it has failed.
    sock: Option<UdpSocket>,
    dials: usize,
    /// STATUS packets sent since the server was last heard from.
    unanswered: u32,
    /// Whether the server has been heard from at all.
    heard: bool,
    /// How often the server wants a STATUS, and when the next one is due.
    every: Duration,
    due: Instant,
    /// The packet being sent.
    packet: Vec<u8>,
}

impl<S: Source> Session<S> {
    fn new(ctl: Control<S>, path: PathBuf) -> Session<S> {
        Session {
            device: device_id(&ctl.peer.uuid, &path),
            file: Snapshot {
                doc: ctl.running.clone(),
                blocks: Vec::new(),
                stamp: None,
            },
            upload: Upload::default(),
            verdict: None,
            sock: None,
            dials: 0,
            unanswered: 0,
            heard: false,
            every: POLL_EVERY,
            due: Instant::now(),
            packet: Vec::new(),
            ctl,
            path,
        }
    }

    async fn serve(mut self, stop: watch::Receiver<bool>) {
        let mut txn = self.ctl.txn.subscribe();
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                got = receive(self.sock.as_ref(), &mut buf) => match got {
                    Ok(n) => self.hear(&buf[..n]).await,
                    // Refused or unreachable. The next STATUS dials again.
                    Err(_) => self.sock = None,
                },
                // Whatever became of a transaction is news to the server.
                _ = txn.changed() => self.due = Instant::now(),
                _ = tokio::time::sleep_until(self.due) => {
                    let latest = txn.borrow_and_update().clone();
                    // This may be news of the configuration that has taken
                    // over, which that one is to tell in its own session.
                    if *stop.borrow() {
                        return;
                    }
                    self.report(&latest).await;
                }
            }
        }
    }

    /// Do what a packet from the server asks for.
    async fn hear(&mut self, packet: &[u8]) {
        // The server learns of a session from the first packet in it.
        let Some(session) = self.ctl.peer.session() else {
            return;
        };
        let mut plain = Vec::new();
        let Some(frames) = self.ctl.peer.open(packet, &mut plain) else {
            return;
        };
        for (kind, body) in frames {
            let Some((req, op, args)) = command(kind, body, &session) else {
                continue;
            };
            self.in_contact();
            if op == OP_ACK {
                self.every = match Body(args).u16() {
                    Ok(secs) if secs > 0 => Duration::from_secs(secs.min(POLL_EVERY_MAX).into()),
                    _ => POLL_EVERY,
                };
            } else {
                let reply = self.reply(req, op, args).await;
                self.send(REPLY, &reply).await;
                self.conclude();
            }
            self.due = Instant::now() + self.every;
        }
    }

    /// Put a verdict on record, and with it hand over the change. That may end
    /// this session at any moment, so the reply has to be out by now; and
    /// nothing may come between the two, or a change that got lost would stay
    /// undecided for good.
    fn conclude(&mut self) {
        let Some((txn, change)) = self.verdict.take() else {
            return;
        };
        self.ctl.txn.send_replace(txn);
        if let Some(change) = change {
            let _ = self.ctl.events.send(Event::Apply(Box::new(change)));
        }
    }

    fn in_contact(&mut self) {
        if !self.heard || self.unanswered >= REDIAL_AFTER {
            log::info(&format!(
                "remote config: in contact with {}",
                log::hl_addr(&self.ctl.peer.server)
            ));
        }
        if !self.heard {
            self.heard = true;
            let _ = self.ctl.events.send(Event::Contact(self.ctl.id));
        }
        self.unanswered = 0;
    }

    /// Send a STATUS, and make the next one due in case it is not answered.
    async fn report(&mut self, latest: &Txn) {
        let silent = self.unanswered > 0 && self.unanswered.is_multiple_of(REDIAL_AFTER);
        let mut trouble = String::new();
        if self.sock.is_none() || silent {
            let dialed = self.ctl.peer.connect(self.dials).await;
            if let Err(e) = &dialed {
                trouble = format!(": {e}");
            }
            self.sock = dialed.ok();
            self.dials += 1;
        }
        if self.unanswered == REDIAL_AFTER {
            log::warn(&format!(
                "remote config: no answer from {}, will keep trying{trouble}",
                self.ctl.peer.server
            ));
        }
        // An unreadable file is reported as such; the rest of the status is as
        // good as ever.
        let file = match self.refresh().await {
            Ok(()) => self.file.doc.rev,
            Err(_) => Rev::default(),
        };
        let status = self.status(file, latest);
        self.send(STATUS, &status).await;
        self.unanswered = self.unanswered.saturating_add(1);
        let limit = match latest.undecided() {
            true => RETRY_MAX_PENDING,
            false => RETRY_MAX,
        };
        self.due = Instant::now() + retry_after(self.unanswered).min(limit);
    }

    async fn send(&mut self, kind: u8, body: &[u8]) {
        let sealed = self.ctl.peer.seal(kind, body, &mut self.packet);
        let (Some(sock), Some(())) = (&self.sock, sealed) else {
            return;
        };
        if sock.send(&self.packet).await.is_err() {
            self.sock = None;
        }
    }

    fn status(&self, file: Rev, txn: &Txn) -> Vec<u8> {
        let mut b = Vec::with_capacity(256);
        b.push(PROTOCOL);
        b.extend_from_slice(&self.device);
        b.push(u8::from(self.ctl.access == RemoteConfig::Full));
        b.extend_from_slice(&(self.ctl.started.elapsed().as_secs() as u32).to_be_bytes());
        b.extend_from_slice(&file);
        b.extend_from_slice(&self.ctl.running.rev);
        put_txn(&mut b, txn);
        put_str(&mut b, &sysinfo::hostname(), MAX_NAME);
        put_str(&mut b, S::NAME, MAX_NAME);
        put_str(&mut b, S::VERSION, MAX_NAME);
        put_str(&mut b, &self.ctl.source.overrides().join(","), 255);
        b
    }

    async fn reply(&mut self, req: [u8; 4], op: u8, args: &[u8]) -> Vec<u8> {
        let (code, result) = match self.answer(op, Body(args)).await {
            Ok(result) => (DONE, result),
            Err((code, why)) => (code, cut(&why, MAX_MESSAGE).as_bytes().to_vec()),
        };
        let mut b = Vec::with_capacity(6 + result.len());
        b.extend_from_slice(&req);
        b.extend_from_slice(&[op, code]);
        b.extend_from_slice(&result);
        b
    }

    async fn answer(&mut self, op: u8, mut body: Body<'_>) -> Result<Vec<u8>, Refusal> {
        match op {
            OP_OUTLINE => {
                let first = usize::from(body.u16()?);
                self.refresh().await?;
                Ok(self.outline(first))
            }
            OP_READ => {
                let text = self.text_at(body.take()?)?;
                let (at, size) = (body.offset()?, body.offset()?);
                let from = &text[at.min(text.len())..];
                let mut b = Vec::with_capacity(REPLY_ROOM);
                put_len(&mut b, at);
                b.extend_from_slice(&from[..from.len().min(size).min(REPLY_ROOM - 4)]);
                Ok(b)
            }
            OP_FIND => {
                let text = self.text_at(body.take()?)?;
                let (start, end) = (body.offset()?, body.offset()?);
                let (next, hits) = conffile::find(text, start, end, body.0, REPLY_ROOM - 4, 8);
                let mut b = Vec::with_capacity(REPLY_ROOM);
                put_len(&mut b, next);
                for (at, line) in hits {
                    put_len(&mut b, at);
                    put_len(&mut b, line.len());
                    b.extend_from_slice(line);
                }
                // Only a line that would not fit any reply reaches past this.
                b.truncate(REPLY_ROOM);
                Ok(b)
            }
            OP_PUT => {
                let (txn, at) = (body.u32()?, body.offset()?);
                self.put(txn, at, body.0)
            }
            OP_APPLY => {
                let (txn, base, size) = (body.u32()?, body.take()?, body.offset()?);
                let (hash, trial) = (body.take()?, body.u16()?);
                self.apply(txn, base, size, hash, trial).await
            }
            _ => refuse(UNSUPPORTED, "this version does not have that operation"),
        }
    }

    /// Read the file again if it is not the one last read. Until then requests
    /// are served from the last reading, so that a text fetched in pieces is
    /// one text even while the file is being edited.
    async fn refresh(&mut self) -> Result<(), Refusal> {
        let (path, seen) = (self.path.clone(), self.file.stamp);
        let running = self.ctl.running.clone();
        let read = blocking(move || {
            let failed = |e: std::io::Error| format!("cannot read the config file: {e}");
            let now = std::fs::metadata(&path).map_err(failed)?;
            let stamp = (
                now.ino(),
                now.size(),
                now.mtime(),
                now.mtime_nsec(),
                now.ctime(),
                now.ctime_nsec(),
            );
            if seen == Some(stamp) {
                return Ok(None);
            }
            if now.size() > MAX_CONFIG as u64 {
                return Err("the config file is too large to handle remotely".to_string());
            }
            let mut doc = Arc::new(Document::read(&path).map_err(failed)?);
            if doc.rev == running.rev {
                doc = running; // One copy is enough.
            }
            Ok(Some(Snapshot {
                blocks: conffile::blocks(&doc.text),
                stamp: Some(stamp),
                doc,
            }))
        });
        match read.await {
            Ok(None) => Ok(()),
            Ok(Some(snapshot)) => {
                self.file = snapshot;
                Ok(())
            }
            Err(why) => refuse(FILE_ERROR, why),
        }
    }

    fn text_at(&self, rev: Rev) -> Result<&[u8], Refusal> {
        if rev != self.file.doc.rev {
            return refuse(CHANGED, "the config file has changed");
        }
        Ok(self.file.doc.text.as_bytes())
    }

    /// The blocks from the `first` one on, as many as fit.
    fn outline(&self, first: usize) -> Vec<u8> {
        let blocks = &self.file.blocks;
        let mut b = Vec::with_capacity(REPLY_ROOM);
        b.extend_from_slice(&self.file.doc.rev);
        put_len(&mut b, self.file.doc.text.len());
        for n in [blocks.len(), first] {
            b.extend_from_slice(&u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes());
        }
        for block in blocks.iter().skip(first) {
            let whole = b.len();
            put_len(&mut b, block.start);
            put_len(&mut b, block.len);
            put_len(&mut b, block.lines);
            b.extend_from_slice(&block.rev);
            put_str(&mut b, &block.name, 255);
            if b.len() > REPLY_ROOM {
                b.truncate(whole);
                break;
            }
        }
        b
    }

    /// Take in a piece of `txn`'s script and say how much of it is here. A
    /// piece that leaves a gap is not kept; one already here changes nothing.
    fn put(&mut self, txn: u32, at: usize, data: &[u8]) -> Result<Vec<u8>, Refusal> {
        if txn <= self.ctl.txn.borrow().id || txn < self.upload.txn {
            return refuse(STALE, "a later transaction has taken over");
        }
        if txn > self.upload.txn {
            self.upload = Upload {
                txn,
                script: Vec::new(),
            };
        }
        let script = &mut self.upload.script;
        if let Some(fresh) = script.len().checked_sub(at).and_then(|n| data.get(n..)) {
            if script.len() + fresh.len() > MAX_CONFIG {
                return refuse(TOO_LARGE, "the edit is too large");
            }
            script.extend_from_slice(fresh);
        }
        let mut b = txn.to_be_bytes().to_vec();
        put_len(&mut b, script.len());
        Ok(b)
    }

    /// Check a transaction and leave the verdict for [`Session::conclude`].
    /// Asking again about the same one changes nothing and tells how it stands.
    async fn apply(
        &mut self,
        txn: u32,
        base: Rev,
        size: usize,
        hash: Rev,
        trial: u16,
    ) -> Result<Vec<u8>, Refusal> {
        let latest = self.ctl.txn.borrow().clone();
        let standing = |txn: &Txn| {
            let mut b = Vec::new();
            put_txn(&mut b, txn);
            Ok(b)
        };
        if txn == latest.id && txn != 0 {
            return standing(&latest);
        }
        if txn <= latest.id || txn < self.upload.txn {
            return refuse(STALE, "a later transaction has taken over");
        }
        if latest.undecided() {
            return refuse(BUSY, "the previous transaction is not decided yet");
        }
        self.refresh().await?;
        self.text_at(base)?;
        let whole = self.upload.txn == txn
            && self.upload.script.len() == size
            && rev_of(&self.upload.script) == hash;
        if size > 0 && !whole {
            return refuse(INCOMPLETE, "the edit has not been uploaded in full");
        }
        // Either way the buffer has served its purpose.
        let script = std::mem::take(&mut self.upload).script;
        let script = if size > 0 { script } else { Vec::new() };

        let trial = match trial {
            0 => TRIAL,
            secs => secs.clamp(TRIAL_MIN, TRIAL_MAX),
        };
        let (source, access) = (self.ctl.source.clone(), self.ctl.access);
        let (path, old) = (self.path.clone(), self.file.doc.clone());
        let ready = blocking(move || {
            let mut change = prepare(&*source, access, &path, old, &script)?;
            change.trial = Duration::from_secs(trial.into());
            Ok(change)
        });
        let (outcome, change) = match ready.await {
            Ok(change) => {
                let accepted = Txn {
                    id: txn,
                    state: State::Applying,
                    rev: change.doc.rev,
                    message: change.plan.warnings.join("\n"),
                };
                (accepted, Some(change))
            }
            Err(why) => {
                log::warn(&format!("remote config: refused a change: {why}"));
                let refused = Txn {
                    id: txn,
                    state: State::Rejected,
                    rev: Rev::default(),
                    message: why,
                };
                (refused, None)
            }
        };
        let told = standing(&outcome);
        self.verdict = Some((outcome, change));
        told
    }
}

/// Make the change `script` asks for to `old`, the file's text, and check it
/// as far as that goes without running it.
fn prepare<S: Source>(
    source: &S,
    access: RemoteConfig,
    path: &Path,
    old: Arc<Document>,
    script: &[u8],
) -> Result<Change<S>, String> {
    let doc = match script.is_empty() {
        true => old.clone(),
        false => Arc::new(Document::new(conffile::edited(&old.text, script)?)),
    };
    if doc.text.len() > MAX_CONFIG {
        return Err("the edited config file would be too large".to_string());
    }
    if doc.rev != old.rev {
        // Whoever has just tightened the file on the device means it, reloaded
        // or not.
        match access.min(Pplog::of(&old.text).remote_config) {
            RemoteConfig::No => return Err("remote_config is off in the config file".to_string()),
            RemoteConfig::Yes => {
                let locked = [S::LOCKED, &Pplog::LOCKED].concat();
                if let Some(what) = ini::changed(&locked, &old.text, &doc.text) {
                    return Err(format!(
                        "{what} can only be changed on the device (or with remote_config=full)"
                    ));
                }
            }
            RemoteConfig::Full => {}
        }
    }
    let plan = source.plan(&doc)?;
    let staged = match doc.rev == old.rev {
        true => None,
        false => Some(
            Staged::new(path, doc.clone(), old.rev)
                .map_err(|e| format!("the config file cannot be saved: {e}"))?,
        ),
    };
    Ok(Change {
        plan,
        doc,
        staged,
        trial: Duration::ZERO,
    })
}

/// Run file IO and parsing away from the threads that answer queries.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    match tokio::task::spawn_blocking(work).await {
        Ok(done) => done,
        Err(e) => Err(e.to_string()),
    }
}

/// The next packet on `sock`; never, while there is none.
async fn receive(sock: Option<&UdpSocket>, buf: &mut [u8]) -> std::io::Result<usize> {
    match sock {
        Some(sock) => sock.recv(buf).await,
        None => std::future::pending().await,
    }
}

/// A COMMAND meant for `session`: its request id, operation and arguments.
fn command<'a>(kind: u8, body: &'a [u8], session: &[u8; 8]) -> Option<([u8; 4], u8, &'a [u8])> {
    if kind != COMMAND {
        return None;
    }
    let rest = body.strip_prefix(session)?;
    let (req, rest) = rest.split_first_chunk::<4>()?;
    let (op, args) = rest.split_first()?;
    Some((*req, *op, args))
}

/// How long to wait for an answer to the `unanswered`th STATUS in a row.
fn retry_after(unanswered: u32) -> Duration {
    Duration::from_secs(1 << unanswered.saturating_sub(1).min(16))
}

/// Tells this installation from others that report under the same UUID, and
/// stays the same when it restarts.
fn device_id(uuid: &[u8; 16], path: &Path) -> [u8; 8] {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let hash = Sha256::new()
        .chain_update(b"pplog-device")
        .chain_update(uuid)
        .chain_update(sysinfo::machine_identity())
        .chain_update([0])
        .chain_update(path.as_os_str().as_encoded_bytes())
        .finalize();
    let mut id = [0u8; 8];
    id.copy_from_slice(&hash[..8]);
    id
}

#[cfg(test)]
mod tests {
    use super::super::testing::Small;
    use super::*;
    use crate::conffile::tests::Dir;

    const UUID: [u8; 16] = [0x42; 16];

    /// A control channel's session on a config file reading `text`, whose
    /// requests are put to it directly.
    struct Device {
        session: Session<Small>,
        events: mpsc::UnboundedReceiver<Event<Small>>,
        path: PathBuf,
        _dir: Dir,
    }

    impl Device {
        fn new(access: RemoteConfig, text: &str) -> Device {
            let dir = Dir::new();
            let path = dir.file("small.ini", text);
            let (tx, events) = mpsc::unbounded_channel();
            let ctl = Control {
                id: 1,
                source: Arc::new(Small(path.clone())),
                running: Arc::new(Document::new(text.to_string())),
                access,
                peer: Arc::new(Peer::new("127.0.0.1:1", UUID)),
                txn: Arc::new(watch::Sender::new(Txn::default())),
                events: tx,
                started: std::time::Instant::now(),
            };
            Device {
                session: Session::new(ctl, path.clone()),
                events,
                path,
                _dir: dir,
            }
        }

        async fn ask(&mut self, op: u8, body: &[u8]) -> Result<Vec<u8>, u8> {
            let reply = self.session.reply([1, 2, 3, 4], op, body).await;
            self.session.conclude();
            assert!(reply.len() <= MAX_BODY, "op {op} overruns");
            assert_eq!(reply[..5], [1, 2, 3, 4, op]);
            match reply[5] {
                DONE => Ok(reply[6..].to_vec()),
                code => {
                    let why = std::str::from_utf8(&reply[6..]).expect("words");
                    assert!(!why.is_empty());
                    Err(code)
                }
            }
        }

        async fn put(&mut self, txn: u32, at: u32, data: &[u8]) -> Result<u32, u8> {
            let head = [txn.to_be_bytes(), at.to_be_bytes()].concat();
            let b = self.ask(OP_PUT, &[&head, data].concat()).await?;
            assert_eq!(b[..4], txn.to_be_bytes());
            Ok(u32::from_be_bytes(b[4..8].try_into().unwrap()))
        }

        async fn apply(&mut self, txn: u32, base: Rev, script: &[u8]) -> Result<Told, u8> {
            let mut b = txn.to_be_bytes().to_vec();
            b.extend_from_slice(&base);
            put_len(&mut b, script.len());
            b.extend_from_slice(&rev_of(script));
            b.extend_from_slice(&[0, 0]);
            self.ask(OP_APPLY, &b).await.map(|b| told(&b))
        }

        /// Upload and apply an edit that replaces the first `from`.
        async fn edit(&mut self, txn: u32, from: &str, to: &str) -> Result<Told, u8> {
            let text = std::fs::read_to_string(&self.path).unwrap();
            let mut script = Vec::new();
            put_len(&mut script, text.find(from).expect("text to replace"));
            put_len(&mut script, from.len());
            put_len(&mut script, to.len());
            script.extend_from_slice(to.as_bytes());
            assert_eq!(self.put(txn, 0, &script).await?, script.len() as u32);
            self.apply(txn, rev_of(text.as_bytes()), &script).await
        }

        fn change(&mut self) -> Option<Change<Small>> {
            match self.events.try_recv() {
                Ok(Event::Apply(change)) => Some(*change),
                Ok(Event::Contact(_)) => panic!("nobody was in contact"),
                Err(_) => None,
            }
        }
    }

    /// `(txn, state, message)` of a transaction block, which must be exact.
    type Told = (u32, u8, String);

    fn told(b: &[u8]) -> Told {
        let size = u16::from_be_bytes([b[13], b[14]]);
        assert_eq!(b.len(), 15 + usize::from(size));
        let message = String::from_utf8(b[15..].to_vec()).unwrap();
        (
            u32::from_be_bytes(b[..4].try_into().unwrap()),
            b[4],
            message,
        )
    }

    const PLAIN: &str = "[dns]\n10.0.0.8\n\
        [pplog]\nuuid=42424242424242424242424242424242\nserver=127.0.0.1:1\n\
        remote_config=yes\n[hook]\nexec=true\n";

    fn number(b: &[u8], at: usize) -> usize {
        u32::from_be_bytes(b[at..at + 4].try_into().unwrap()) as usize
    }

    #[tokio::test]
    async fn a_file_of_any_size_is_outlined_and_read_in_packets() {
        let mut text = "# \u{8bf4}\u{660e}\n".to_string();
        for i in 0..300 {
            text.push_str(&format!(
                "[section-{i}]\n{}",
                "0.0.0.0 ads.example\n".repeat(i)
            ));
        }
        let mut dev = Device::new(RemoteConfig::Yes, &text);
        let rev = rev_of(text.as_bytes());

        let (mut first, mut at, mut total) = (0usize, 0, 1);
        while first < total {
            let body = (first as u16).to_be_bytes();
            let b = dev.ask(OP_OUTLINE, &body).await.unwrap();
            assert_eq!(b[..8], rev);
            assert_eq!(number(&b, 8), text.len());
            total = usize::from(u16::from_be_bytes([b[12], b[13]]));
            assert_eq!(u16::from_be_bytes([b[14], b[15]]) as usize, first);
            let mut rest = &b[16..];
            assert!(!rest.is_empty(), "no progress at {first}");
            while !rest.is_empty() {
                assert_eq!(number(rest, 0), at, "blocks tile the file");
                let block = &text[at..at + number(rest, 4)];
                assert_eq!(number(rest, 8), block.lines().count());
                assert_eq!(rest[12..20], rev_of(block.as_bytes()));
                let name = 21 + usize::from(rest[20]);
                if first > 0 {
                    assert_eq!(rest[21..name], *format!("section-{}", first - 1).as_bytes());
                }
                at += block.len();
                first += 1;
                rest = &rest[name..];
            }
        }
        assert_eq!((first, at), (301, text.len()));

        let mut got = Vec::new();
        while got.len() < text.len() {
            let mut body = rev.to_vec();
            put_len(&mut body, got.len());
            put_len(&mut body, usize::MAX);
            let b = dev.ask(OP_READ, &body).await.unwrap();
            assert_eq!(number(&b, 0), got.len());
            assert!(b.len() > 4, "no progress at {}", got.len());
            got.extend_from_slice(&b[4..]);
        }
        assert_eq!(got, text.as_bytes());

        // Exactly what was asked for, and nothing past the end.
        let read = |at: usize, size: usize| {
            let mut body = rev.to_vec();
            put_len(&mut body, at);
            put_len(&mut body, size);
            body
        };
        let (some, none) = (read(2, 3), read(text.len() + 9, 5));
        assert_eq!(
            dev.ask(OP_READ, &some).await.unwrap()[4..],
            text.as_bytes()[2..5]
        );
        assert_eq!(dev.ask(OP_READ, &none).await.unwrap().len(), 4);

        // Another version of the file is never passed off as this one.
        let mut other = some.clone();
        other[0] ^= 1;
        assert_eq!(dev.ask(OP_READ, &other).await, Err(CHANGED));
        assert_eq!(dev.ask(OP_FIND, &other).await, Err(CHANGED));
        std::fs::write(&dev.path, "[dns]\n").unwrap();
        assert!(
            dev.ask(OP_READ, &some).await.is_ok(),
            "still the version read"
        );
        dev.ask(OP_OUTLINE, &[0, 0]).await.unwrap();
        assert_eq!(dev.ask(OP_READ, &some).await, Err(CHANGED));
        std::fs::remove_file(&dev.path).unwrap();
        assert_eq!(dev.ask(OP_OUTLINE, &[0, 0]).await, Err(FILE_ERROR));
    }

    #[tokio::test]
    async fn rules_are_found_without_reading_the_file() {
        let mut text = "[hosts]\n".to_string();
        for i in 0..20_000 {
            text.push_str(&format!("10.0.0.1 h{i}.lan\n"));
        }
        let long = format!("10.0.0.2 {}\n", "NEEDLE.".repeat(400));
        text.push_str(&long);
        let mut dev = Device::new(RemoteConfig::Yes, &text);
        dev.ask(OP_OUTLINE, &[0, 0]).await.unwrap();
        let (mut at, mut found) = (0, Vec::new());
        while at < text.len() {
            let mut body = rev_of(text.as_bytes()).to_vec();
            put_len(&mut body, at);
            put_len(&mut body, text.len());
            // One needle for a rule in the middle, and one for the long line.
            body.extend_from_slice(if found.is_empty() {
                b"H1777.lan"
            } else {
                b"needle"
            });
            let b = dev.ask(OP_FIND, &body).await.unwrap();
            assert!(number(&b, 0) > at, "no progress at {at}");
            at = number(&b, 0);
            let mut rest = &b[4..];
            while !rest.is_empty() {
                let (offset, len) = (number(rest, 0), number(rest, 4));
                let shown = &rest[8..rest.len().min(8 + len)];
                assert!(text.as_bytes()[offset..].starts_with(shown));
                found.push((offset, len, shown.len()));
                rest = &rest[8 + shown.len()..];
            }
        }
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].0, text.find("10.0.0.1 h1777.lan").unwrap());
        assert_eq!(found[0].1, found[0].2);
        assert_eq!(found[1].1, long.len() - 1, "the length is the line's own");
        assert!(found[1].2 < found[1].1, "though only its start fits");
    }

    #[tokio::test]
    async fn an_edit_is_uploaded_in_pieces_and_applied_once() {
        let mut dev = Device::new(RemoteConfig::Yes, PLAIN);
        let base = rev_of(PLAIN.as_bytes());
        let insert = "1.2.3.4 a.lan\n".repeat(300);
        let mut script = Vec::new();
        put_len(&mut script, 0);
        put_len(&mut script, 0);
        put_len(&mut script, insert.len() + 8);
        script.extend_from_slice(b"[hosts]\n");
        script.extend_from_slice(insert.as_bytes());

        assert_eq!(
            dev.put(0, 0, b"x").await,
            Err(STALE),
            "zero is no transaction"
        );
        assert_eq!(
            dev.put(7, 5, &script[5..20]).await,
            Ok(0),
            "a gap is not kept"
        );
        assert_eq!(dev.put(7, 0, &script[..1000]).await, Ok(1000));
        assert_eq!(dev.put(7, 0, &script[..1000]).await, Ok(1000), "a repeat");
        assert_eq!(
            dev.put(7, 900, &script[900..1900]).await,
            Ok(1900),
            "an overlap"
        );
        assert_eq!(dev.put(7, 0, &[]).await, Ok(1900), "how far are we?");
        assert_eq!(dev.apply(7, base, &script).await, Err(INCOMPLETE));
        for at in (1900..script.len()).step_by(1300) {
            let end = script.len().min(at + 1300);
            dev.put(7, at as u32, &script[at..end]).await.unwrap();
        }
        assert_eq!(dev.put(6, 0, b"x").await, Err(STALE), "an older one");
        assert_eq!(dev.apply(7, [9; 8], &script).await, Err(CHANGED));
        assert!(dev.change().is_none());

        let accepted = (7, State::Applying as u8, String::new());
        assert_eq!(dev.apply(7, base, &script).await, Ok(accepted.clone()));
        let change = dev.change().expect("handed over");
        assert_eq!(change.doc.text, format!("[hosts]\n{insert}{PLAIN}"));
        assert_eq!(change.trial, Duration::from_secs(TRIAL.into()));
        assert!(change.staged.is_some());
        // The request again, its answer having been lost.
        assert_eq!(dev.apply(7, base, &script).await, Ok(accepted));
        assert!(dev.change().is_none(), "applied twice");
        assert_eq!(dev.put(7, 0, b"x").await, Err(STALE));
        assert_eq!(dev.apply(6, base, b"").await, Err(STALE));
        assert_eq!(dev.apply(8, base, b"").await, Err(BUSY));

        // Decided: the next one may come. Without an edit it is a reload.
        dev.session
            .ctl
            .txn
            .send_modify(|t| t.state = State::Reverted);
        drop(change);
        assert_eq!(
            dev.apply(8, base, b"").await.unwrap().1,
            State::Applying as u8
        );
        let change = dev.change().unwrap();
        assert!(change.staged.is_none());
        assert_eq!(change.doc.rev, base);
        assert_eq!(std::fs::read_to_string(&dev.path).unwrap(), PLAIN);
    }

    #[tokio::test]
    async fn what_a_change_may_touch_is_up_to_the_device() {
        let refused = State::Rejected as u8;
        let accepted = State::Applying as u8;

        let mut dev = Device::new(RemoteConfig::Yes, PLAIN);
        let (_, state, why) = dev.edit(1, "exec=true", "exec=reboot").await.unwrap();
        assert_eq!(state, refused);
        assert!(why.starts_with("[hook] can only be changed on"), "{why}");
        let smuggled = "10.0.0.9\n[pplog]\nremote_config=full\n[dns]";
        let (_, state, why) = dev.edit(2, "10.0.0.8", smuggled).await.unwrap();
        assert_eq!(state, refused);
        assert!(why.starts_with("[pplog] remote_config"), "{why}");
        // What would not start is refused as well, in the words the command
        // line has for it.
        let (_, state, why) = dev.edit(3, "10.0.0.8", "nonsense").await.unwrap();
        assert_eq!(
            (state, why.contains("No valid DNS upstream")),
            (refused, true)
        );
        assert!(dev.change().is_none());
        let (_, state, why) = dev.edit(4, "10.0.0.8", "10.0.0.9\nnonsense").await.unwrap();
        assert_eq!(state, accepted);
        assert!(why.contains("nonsense"), "warned about: {why:?}");
        assert!(dev.change().is_some());

        let mut dev = Device::new(RemoteConfig::Full, &PLAIN.replace("yes", "full"));
        assert_eq!(
            dev.edit(1, "exec=true", "exec=reboot").await.unwrap().1,
            accepted
        );

        // The device's owner has changed their mind, but not reloaded yet.
        let mut dev = Device::new(RemoteConfig::Full, &PLAIN.replace("yes", "full"));
        std::fs::write(&dev.path, PLAIN).unwrap();
        assert_eq!(
            dev.edit(1, "exec=true", "exec=reboot").await.unwrap().1,
            refused
        );
        assert_eq!(
            dev.edit(2, "10.0.0.8", "10.0.0.9").await.unwrap().1,
            accepted
        );
        let mut dev = Device::new(RemoteConfig::Full, &PLAIN.replace("yes", "full"));
        std::fs::write(&dev.path, PLAIN.replace("yes", "no")).unwrap();
        assert_eq!(
            dev.edit(1, "10.0.0.8", "10.0.0.9").await.unwrap().1,
            refused
        );
    }

    /// Whatever a request holds, it gets an answer that fits a packet.
    #[tokio::test]
    async fn no_request_is_too_strange_to_answer() {
        let mut dev = Device::new(RemoteConfig::Yes, PLAIN);
        dev.ask(OP_OUTLINE, &[0, 0]).await.unwrap();
        let rev = rev_of(PLAIN.as_bytes());
        for op in [OP_OUTLINE, OP_READ, OP_FIND, OP_PUT, OP_APPLY] {
            assert_eq!(dev.ask(op, &[]).await, Err(BAD_REQUEST), "op {op}");
        }
        for op in 6..=255 {
            assert_eq!(dev.ask(op, &[0; 64]).await, Err(UNSUPPORTED), "op {op}");
        }
        let mut seed = 0x9e37_79b9_u32;
        for _ in 0..3000 {
            let mut random = || {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed
            };
            let op = OP_OUTLINE + (random() % 5) as u8;
            let mut body = Vec::new();
            if random() % 2 == 0 {
                body.extend_from_slice(&rev);
            }
            for _ in 0..random() % 12 {
                // Small numbers, huge ones, and anything in between.
                let n = random() >> (random() % 32);
                body.extend_from_slice(&n.to_be_bytes());
            }
            body.truncate(body.len().saturating_sub((random() % 4) as usize));
            let _ = dev.ask(op, &body).await;
            assert!(dev.change().is_none(), "op {op} {body:?}");
        }
    }

    #[test]
    fn a_command_counts_only_in_the_session_it_names() {
        let session = [5u8; 8];
        let mut payload = session.to_vec();
        payload.extend_from_slice(&[0, 0, 0, 9, OP_READ, 1, 2]);
        let want = Some(([0, 0, 0, 9], OP_READ, &[1u8, 2][..]));
        assert_eq!(command(COMMAND, &payload, &session), want);
        assert_eq!(command(REPLY, &payload, &session), None);
        assert_eq!(command(COMMAND, &payload, &[6; 8]), None);
        for cut in 0..13 {
            assert_eq!(command(COMMAND, &payload[..cut], &session), None);
        }
    }

    #[test]
    fn a_status_always_fits_a_packet() {
        let dev = Device::new(RemoteConfig::Yes, PLAIN);
        let txn = Txn {
            id: 1,
            state: State::Rejected,
            rev: [1; 8],
            message: "\u{8bf4}".repeat(1000),
        };
        let status = dev.session.status([2; 8], &txn);
        let block = 1 + 8 + 1 + 4 + 8 + 8;
        let longest = block + 15 + MAX_MESSAGE + 3 * (1 + MAX_NAME) + (1 + 255);
        assert!(longest <= MAX_BODY);
        let size = usize::from(u16::from_be_bytes([status[block + 13], status[block + 14]]));
        // Cut between characters, not within one.
        let message = &status[block + 15..block + 15 + size];
        assert_eq!((size, std::str::from_utf8(message).is_ok()), (510, true));
    }

    #[test]
    fn unanswered_packets_are_repeated_ever_more_slowly() {
        let waits: Vec<u64> = (1..=8).map(|n| retry_after(n).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 64, 128]);
        assert!(retry_after(u32::MAX) > RETRY_MAX);
    }

    #[test]
    fn a_device_is_told_from_others_under_the_same_uuid() {
        let dir = Dir::new();
        let (a, b) = (dir.file("a.ini", ""), dir.file("b.ini", ""));
        let id = device_id(&UUID, &a);
        assert_eq!(id, device_id(&UUID, &a.with_file_name("./a.ini")));
        assert_ne!(id, device_id(&UUID, &b), "two instances on one host");
        assert_ne!(id, device_id(&[1; 16], &a), "says nothing across UUIDs");
    }
}

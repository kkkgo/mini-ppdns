// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! The life of a program: a configuration is read from a file, put to work,
//! and replaced by another one while queries keep coming in.
//!
//! A reload, or a change made by the pplog server, starts another configuration
//! beside the one at work, on the same sockets, and only then stops the old. So
//! one that cannot start changes nothing, and one that can is taken up without
//! missing a query. The [`Supervisor`] decides which one runs.
//!
//! What sets one program apart from another it says as a [`Source`], which
//! knows how to read its configuration, and a [`Program`], which knows what to
//! do with it.

mod remote;
mod signals;
mod status;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};

use crate::cache::Store;
use crate::conffile::{Document, Staged};
use crate::descriptors;
use crate::handler::Handler;
use crate::listen::{Bound, Sockets};
use crate::log;
use crate::pplog::Peer;
use crate::route::Group;
use crate::server::{serve_tcp, serve_udp, Intake, Limits};
use crate::settings::RemoteConfig;

use remote::{Change, Control, Event, State, Txn};
use signals::{Request, Signals};

/// How long the queries under way get when the process is asked to stop.
const DRAIN: Duration = Duration::from_secs(5);
/// How long to wait before trying again to go back to a configuration that
/// used to run but does not start.
const GO_BACK_RETRY: Duration = Duration::from_secs(10);

/// Where the configuration of a program comes from, and what it makes of it.
pub trait Source: Send + Sync + 'static {
    /// The part of a configuration only the program itself understands.
    type Own: Send + 'static;

    /// What the pplog server lists the program as.
    const NAME: &'static str;
    const VERSION: &'static str;

    /// Settings that [`RemoteConfig::Yes`] keeps in local hands, as section
    /// and key, no key meaning the whole section: whatever runs a command or
    /// names a file for this process to open. [`Pplog::LOCKED`] are so anyway.
    ///
    /// [`Pplog::LOCKED`]: crate::settings::Pplog::LOCKED
    const LOCKED: &'static [(&'static str, &'static str)];

    /// The config file, if there is one.
    fn path(&self) -> Option<&Path>;

    /// The settings that do not come from the file. They win over it, or add
    /// to it, so editing the file may not have the effect it seems to.
    fn overrides(&self) -> Vec<&'static str> {
        Vec::new()
    }

    /// Check what `doc` says as far as that goes without running it. The same
    /// path serves startup, a reload and a change the pplog server asks for,
    /// so whatever is refused at startup is refused, with the same words,
    /// before a running configuration is touched.
    fn plan(&self, doc: &Document) -> Result<Plan<Self::Own>, String>;

    /// The config file as it is now; empty when there is none.
    fn read(&self) -> Result<Document, String> {
        match self.path() {
            Some(path) => Document::read(path).map_err(|e| format!("Error reading config: {e}")),
            None => Ok(Document::default()),
        }
    }
}

/// A configuration that passed every check that does not need to run it.
pub struct Plan<T> {
    /// The addresses to listen on. A query's [`Origin`] says at which of them
    /// it came in.
    ///
    /// [`Origin`]: crate::route::Origin
    pub listen: Vec<String>,
    /// Whether somebody asked for them, so that each has to be available. Of
    /// those found out by the program itself, some will do.
    pub listen_all: bool,
    /// The pplog server, if there is one, and what it may do.
    pub peer: Option<Arc<Peer>>,
    pub remote_config: RemoteConfig,
    /// Entries that were skipped or replaced by a default, for whoever wrote
    /// them to see.
    pub warnings: Vec<String>,
    pub own: T,
}

/// Puts configurations to work.
pub trait Program {
    type Source: Source;
    type Cache: Store;
    /// What one configuration at work can hand on to the next, such as its
    /// caches.
    type State;

    /// Build what answers queries the way `own` has it. `peer` is the pplog
    /// server, and `old` belongs to the configuration to be replaced, which
    /// goes on undisturbed.
    ///
    /// Everything that can fail has to come before anything is started, so
    /// that an error leaves nothing behind. What is started has to end once
    /// `stopped` turns true.
    fn start(
        &mut self,
        own: <Self::Source as Source>::Own,
        peer: Option<Arc<Peer>>,
        old: Option<&Self::State>,
        stopped: &watch::Receiver<bool>,
    ) -> impl Future<Output = Result<Works<Self::Cache, Self::State>, String>>;
}

/// What a [`Program`] has built.
pub struct Works<C, T> {
    pub handler: Handler<C>,
    /// How much it can take on (see [`descriptors::share_out`]).
    pub limits: Limits,
    /// All the groups its routes are made of.
    pub groups: Groups<C>,
    pub state: T,
}

/// Groups by the names the log has for them.
pub type Groups<C> = Vec<(&'static str, Arc<Group<C>>)>;

/// Decides which configuration runs. It belongs on the main thread, outside the
/// runtime's workers, so the file reading and parsing a change of configuration
/// takes keeps no query waiting.
pub struct Supervisor<P: Program> {
    host: Host<P>,
    current: Generation<P>,
    trial: Option<Trial>,
    events: mpsc::UnboundedReceiver<Event<P::Source>>,
    signals: Signals,
}

/// What outlives any one configuration.
struct Host<P: Program> {
    program: P,
    source: Arc<P::Source>,
    sockets: Sockets,
    /// How the latest change made by the pplog server stands.
    txn: Arc<watch::Sender<Txn>>,
    events: mpsc::UnboundedSender<Event<P::Source>>,
    started: Instant,
    generations: u32,
}

/// One configuration at work. Dropping it stops everything that runs for it;
/// queries it has already taken in are still answered.
struct Generation<P: Program> {
    id: u32,
    /// The text it was made from, for as long as the pplog server may change
    /// it; without a control channel nothing needs it, and it may be large.
    doc: Option<Arc<Document>>,
    listen: Vec<SocketAddr>,
    groups: Groups<P::Cache>,
    state: P::State,
    intake: Arc<Intake<P::Cache>>,
    /// Its control channel, until that is opened.
    control: Option<Control<P::Source>>,
    stop: Stop,
}

/// Tells everything that runs for a configuration to end when it is dropped.
struct Stop(watch::Sender<bool>);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

/// A change that runs but is not final: until the pplog server has been heard
/// from under it, it may be the change that cuts the device off.
struct Trial {
    /// The configuration to go back to, and the addresses it serves.
    previous: Arc<Document>,
    listen: Vec<SocketAddr>,
    /// The file that makes the change permanent.
    staged: Option<Staged>,
    deadline: tokio::time::Instant,
    /// Why the change is lost, once it is.
    lost: Option<String>,
}

type PlanOf<P> = Plan<<<P as Program>::Source as Source>::Own>;

impl<P: Program> Host<P> {
    /// Put `plan`, made from `doc`, to work. `old` is the configuration it is
    /// to replace, which goes on undisturbed.
    async fn start(
        &mut self,
        plan: PlanOf<P>,
        doc: Arc<Document>,
        old: Option<&Generation<P>>,
    ) -> Result<Generation<P>, String> {
        let fronts = self.sockets.bind(&plan.listen, plan.listen_all).await?;
        let (stop, stopped) = watch::channel(false);
        let stop = Stop(stop);
        let peer = plan.peer;
        let Works {
            handler,
            limits,
            groups,
            state,
        } = self
            .program
            .start(plan.own, peer.clone(), old.map(|o| &o.state), &stopped)
            .await?;

        let intake = Intake::new(Arc::new(handler), limits);
        tokio::spawn(status::keep_house(
            groups.clone(),
            intake.clone(),
            stopped.clone(),
        ));
        log::info(&format!(
            "concurrency udp {} tcp {} tcp-conns {} (fd limit {})",
            log::hl_value(limits.udp),
            log::hl_value(limits.tcp),
            log::hl_value(limits.tcp_conns),
            log::hl_value(match descriptors::limit() {
                Some(n) => n.to_string(),
                None => "unlimited".to_string(),
            })
        ));
        let mut listen = Vec::with_capacity(fronts.len());
        for front in fronts {
            let (at, Bound { tcp, udp }) = (front.listener, front.sockets);
            for sock in udp {
                tokio::spawn(serve_udp(sock, at, intake.clone(), stopped.clone()));
            }
            tokio::spawn(serve_tcp(tcp, at, intake.clone(), stopped.clone()));
            log::info(&format!("listen: {}", log::hl_addr(front.addr)));
            listen.push(front.addr);
        }

        self.generations += 1;
        let id = self.generations;
        let access = plan.remote_config;
        let peer = peer.filter(|_| access != RemoteConfig::No);
        let control = peer.map(|peer| {
            log::info(&format!(
                "remote config enabled server {} access {}",
                log::hl_addr(&peer.server),
                log::hl_value(format!("{access:?}").to_lowercase())
            ));
            Control {
                id,
                source: self.source.clone(),
                running: doc.clone(),
                access,
                peer,
                txn: self.txn.clone(),
                events: self.events.clone(),
                started: self.started,
            }
        });
        Ok(Generation {
            id,
            doc: control.is_some().then_some(doc),
            listen,
            groups,
            state,
            intake,
            control,
            stop,
        })
    }

    /// Record what has become of the latest change, for its server to see.
    fn report(&self, state: State, why: Option<String>) {
        self.txn.send_modify(|txn| {
            txn.state = state;
            if let Some(why) = why {
                txn.message = why;
            }
        });
    }
}

impl<P: Program> Generation<P> {
    /// Open the control channel, if there is one and it is not open yet. The
    /// first thing it says is how the latest change stands, so that has to be
    /// on record by now.
    fn open_control(&mut self) {
        if let Some(control) = self.control.take() {
            tokio::spawn(control.run(self.stop.0.subscribe()));
        }
    }
}

impl<P: Program> Supervisor<P> {
    /// Put the first configuration to work: `plan`, which `source` made from
    /// `doc`. It is serving once this returns.
    pub async fn start(
        program: P,
        source: P::Source,
        doc: Document,
        plan: PlanOf<P>,
    ) -> Result<Supervisor<P>, String> {
        if let Some((before, after)) = descriptors::raise_limit() {
            log::info(&format!(
                "fd limit raised from {before} to {}",
                log::hl_value(after)
            ));
        }
        // Before anything is served: a signal sent as soon as there are answers
        // must not find its default effect still in place.
        let signals = Signals::new(source.path().is_some());
        let (sender, events) = mpsc::unbounded_channel();
        let mut host = Host {
            program,
            source: Arc::new(source),
            sockets: Sockets::default(),
            txn: Arc::new(watch::Sender::new(Txn::default())),
            events: sender,
            started: Instant::now(),
            generations: 0,
        };
        let current = host.start(plan, Arc::new(doc), None).await?;
        Ok(Supervisor {
            signals,
            host,
            current,
            trial: None,
            events,
        })
    }

    /// Run until the process is asked to stop by SIGINT or SIGTERM and the
    /// queries under way are answered. Returns what the last configuration
    /// leaves.
    pub async fn run(mut self) -> P::State {
        self.watch().await;
        log::info(&format!(
            "signal received, shutting down (drain up to {}s)",
            DRAIN.as_secs()
        ));
        let Generation {
            state,
            intake,
            stop,
            ..
        } = self.current;
        drop(stop);
        let _ = tokio::time::timeout(DRAIN, intake.drained()).await;
        state
    }

    async fn watch(&mut self) {
        loop {
            self.current.open_control();
            let deadline = self.trial.as_ref().map(|t| t.deadline);
            tokio::select! {
                request = self.signals.next() => match request {
                    Request::Stop => return,
                    Request::Reload => self.reload().await,
                    Request::Status => {
                        status::report(&self.current.groups, &self.current.intake);
                    }
                },
                Some(event) = self.events.recv() => match event {
                    Event::Contact(id) if id == self.current.id => self.confirm().await,
                    Event::Contact(_) => {}
                    Event::Apply(change) => self.apply(*change).await,
                },
                _ = until(deadline) => {
                    self.go_back("the server was not heard from under the new configuration")
                        .await;
                }
            }
        }
    }

    /// Replace the running configuration by the one `doc` holds. On an error
    /// nothing has changed.
    async fn switch(&mut self, plan: PlanOf<P>, doc: Arc<Document>) -> Result<(), String> {
        for w in &plan.warnings {
            log::warn(w);
        }
        self.current = self.host.start(plan, doc, Some(&self.current)).await?;
        Ok(())
    }

    /// Reload the config file because someone on the device asked for it.
    async fn reload(&mut self) {
        log::info("reloading the configuration");
        let read = self.host.source.read();
        let planned = read.and_then(|doc| Ok((self.host.source.plan(&doc)?, Arc::new(doc))));
        let done = match planned {
            Ok((plan, doc)) => self.switch(plan, doc).await,
            Err(e) => Err(e),
        };
        match done {
            Ok(()) => {
                if self.trial.take().is_some() {
                    let why = "the configuration was reloaded on the device";
                    self.host.report(State::Reverted, Some(why.to_string()));
                }
                log::info("configuration reloaded");
            }
            Err(e) => log::error(&format!("still running the previous configuration: {e}")),
        }
        self.prune();
    }

    /// Run a change the server made, on trial.
    async fn apply(&mut self, change: Change<P::Source>) {
        let Some(previous) = self.current.doc.clone() else {
            let why = "remote_config has been turned off on the device";
            self.host.report(State::Rejected, Some(why.to_string()));
            return;
        };
        log::info("remote config: applying a change");
        let listen = self.current.listen.clone();
        let new = change.doc.rev != previous.rev;
        if let Err(why) = self.switch(change.plan, change.doc).await {
            log::warn(&format!("remote config: the change does not start: {why}"));
            self.host.report(State::Rejected, Some(why));
            self.prune();
            return;
        }
        self.trial = Some(Trial {
            previous,
            listen,
            staged: change.staged,
            deadline: tokio::time::Instant::now() + change.trial,
            lost: None,
        });
        if new && self.current.doc.is_some() {
            self.host.report(State::Trial, None);
        } else {
            // Nothing to try out, or nobody left to hear from.
            self.confirm().await;
        }
    }

    /// Make the change on trial, if there is one, final.
    async fn confirm(&mut self) {
        let Some(trial) = &mut self.trial else { return };
        if trial.lost.is_some() {
            return;
        }
        if let Some(Err(e)) = trial.staged.take().map(Staged::commit) {
            // What runs has to be what a restart brings back.
            self.go_back(&format!("the config file could not be saved: {e}"))
                .await;
            return;
        }
        self.trial = None;
        self.prune();
        log::info("remote config: change confirmed and saved");
        self.host.report(State::Saved, None);
    }

    /// Give up the change on trial for the configuration before it.
    async fn go_back(&mut self, why: &str) {
        let Some(trial) = &mut self.trial else { return };
        let why = trial.lost.get_or_insert_with(|| why.to_string()).clone();
        let previous = trial.previous.clone();
        log::warn(&format!(
            "remote config: going back to the previous configuration: {why}"
        ));
        let back = match self.host.source.plan(&previous) {
            Ok(plan) => self.switch(plan, previous).await,
            Err(e) => Err(e),
        };
        match (back, &mut self.trial) {
            (Err(e), Some(trial)) => {
                log::error(&format!("the previous configuration does not start: {e}"));
                trial.deadline = tokio::time::Instant::now() + GO_BACK_RETRY;
            }
            _ => {
                self.trial = None;
                self.host.report(State::Reverted, Some(why));
            }
        }
        self.prune();
    }

    /// Close the listen sockets that neither the running configuration uses
    /// nor the one it may have to give way to: going back must not depend on
    /// getting a port again.
    fn prune(&mut self) {
        let mut used = self.current.listen.clone();
        used.extend(self.trial.iter().flat_map(|t| &t.listen));
        self.host.sockets.keep_only(&used);
    }
}

/// Sleep until `deadline`; forever if there is none.
async fn until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

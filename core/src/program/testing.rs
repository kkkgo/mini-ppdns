// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! A program as small as they come, for the tests to run.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use super::signals::on_hangup;
use super::{Plan, Program, Source, Works};
use crate::cache::Cache;
use crate::conffile::Document;
use crate::handler::testing::{group, handler, step};
use crate::ini::entries;
use crate::pplog::{Peer, ROUTE_LOCAL};
use crate::server::Limits;
use crate::settings::Pplog;
use crate::upstream::Do53;
use crate::util::format_upstream_addr;

/// A config file with the sections `[listen]`, `[dns]`, `[pplog]` and `[hook]`,
/// the last of which is locked. A line of `[dns]` that is not an address is
/// skipped, and there has to be another one.
pub struct Small(pub PathBuf);

impl Source for Small {
    /// The URLs of the upstreams.
    type Own = Vec<String>;

    const NAME: &'static str = "small";
    const VERSION: &'static str = "1.0";
    const LOCKED: &'static [(&'static str, &'static str)] = &[("hook", "")];

    fn path(&self) -> Option<&Path> {
        Some(&self.0)
    }

    fn plan(&self, doc: &Document) -> Result<Plan<Vec<String>>, String> {
        let (mut listen, mut own, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
        let mut pplog = Pplog::default();
        for (section, line) in entries(&doc.text) {
            match section {
                "listen" => listen.push(line.to_string()),
                "dns" => {
                    let url = format_upstream_addr(line);
                    match Do53::parse(&url) {
                        Ok(_) => own.push(url),
                        Err(e) => warnings.push(e),
                    }
                }
                "pplog" => pplog.parse(line, &mut warnings),
                _ => {}
            }
        }
        if own.is_empty() {
            return Err("No valid DNS upstream".to_string());
        }
        Ok(Plan {
            listen,
            listen_all: true,
            peer: pplog.peer(&mut warnings),
            remote_config: pplog.remote_config,
            warnings,
            own,
        })
    }
}

/// Runs what [`Small`] says, unless the first upstream is 192.0.2.1, which it
/// finds out only after it has started a task. The state is how many
/// configurations came before.
pub struct Runner {
    /// Held by everything that runs.
    pub running: Arc<()>,
    /// Set for nothing to start any more.
    pub broken: Arc<AtomicBool>,
}

impl Program for Runner {
    type Source = Small;
    type Cache = Cache;
    type State = usize;

    async fn start(
        &mut self,
        own: Vec<String>,
        _: Option<Arc<Peer>>,
        old: Option<&usize>,
        stopped: &watch::Receiver<bool>,
    ) -> Result<Works<Cache, usize>, String> {
        // It is serving as soon as this returns, and may be told to reload.
        assert_ne!(on_hangup(), Some(libc::SIG_DFL), "SIGHUP is not caught yet");
        let (running, mut stopped) = (self.running.clone(), stopped.clone());
        tokio::spawn(async move {
            let _ = stopped.wait_for(|stop| *stop).await;
            drop(running);
        });
        if own[0] == "udp://192.0.2.1:53" || self.broken.load(Ordering::Relaxed) {
            return Err("this one never starts".to_string());
        }
        let group = Arc::new(group(own, Duration::from_secs(1), "cache"));
        Ok(Works {
            handler: handler([step(&group, "local", ROUTE_LOCAL, false)]),
            limits: Limits {
                udp: 8,
                tcp: 8,
                tcp_conns: 8,
            },
            groups: vec![("dns", group)],
            state: old.map_or(0, |before| before + 1),
        })
    }
}

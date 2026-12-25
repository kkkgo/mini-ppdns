// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! What the ppdns programs have in common: taking in DNS queries and answering
//! them from local tables, from a cache or by asking others.
//!
//! A query comes in through [`server`] and is worked off by a [`handler`]. What
//! it cannot answer itself it puts to groups of upstreams, in the order a
//! [`route`] says; [`upstream`] is how one group is asked. All of this is built
//! from a configuration, and [`program`] sees to it that the right one runs:
//! from the config file at startup, after a reload, or as the pplog server has
//! changed it.
//!
//! A program brings along what is its own:
//!
//! * [`program::Source`], which reads its configuration. The sections all
//!   programs have are in [`settings`].
//! * [`program::Program`], which builds the groups and all else that runs for a
//!   configuration.
//! * [`route::Router`], which decides which groups a query is put to. A step of
//!   a route can have a [condition](field@route::Step::condition) for what counts as
//!   an answer, and [remember](field@route::Step::passed) whom to go past.
//! * [`upstream::Upstream`], for places to ask other than plain DNS servers.
//! * [`cache::Store`], for a cache other than [`cache::Cache`].
//!
//! One of these programs has to fit into the flash of small routers, some of
//! them 32-bit MIPS. So only what more than one of them needs belongs in here,
//! and what one alone needs stays with it, behind these traits. Code in here
//! has to be frugal, and may not rely on 64-bit atomics. How it is compiled is
//! up to the program: one may put size first and end on a panic, and another
//! put speed first and go on after one.

pub mod cache;
pub mod conffile;
pub mod counter;
pub mod descriptors;
pub mod dns;
pub mod handler;
pub mod ini;
pub mod listen;
pub mod local_resolver;
pub mod log;
pub mod pplog;
pub mod program;
pub mod ranges;
pub mod recent;
pub mod rng;
pub mod route;
pub mod server;
pub mod settings;
pub mod sync;
pub mod sysinfo;
pub mod upstream;
pub mod util;
pub mod zone;

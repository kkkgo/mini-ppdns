use super::testing::{Runner, Small};
use super::*;
use crate::conffile::rev_of;
use crate::conffile::tests::Dir;
use crate::listen::tests::free;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

/// A program at work on a file of its own.
struct Rig {
    supervisor: Supervisor<Runner>,
    path: PathBuf,
    listen: String,
    running: Arc<()>,
    broken: Arc<AtomicBool>,
    _dir: Dir,
}

/// A config file; `[pplog]` allows remote changes.
fn text(listen: &str, dns: &str) -> String {
    format!(
        "[listen]\n{listen}\n[dns]\n{dns}\n[pplog]\nremote_config=yes\nserver=127.0.0.1:1\n\
         uuid=42424242424242424242424242424242\n"
    )
}

impl Rig {
    async fn new() -> Rig {
        let (dir, listen, running) = (Dir::new(), free(), Arc::new(()));
        let broken = Arc::new(AtomicBool::new(false));
        let path = dir.file("small.ini", &text(&listen, "10.0.0.8"));
        let (source, runner) = (
            Small(path.clone()),
            Runner {
                running: running.clone(),
                broken: broken.clone(),
            },
        );
        let doc = source.read().unwrap();
        let plan = source.plan(&doc).unwrap();
        let supervisor = Supervisor::start(runner, source, doc, plan).await;
        Rig {
            supervisor: supervisor.unwrap_or_else(|e| panic!("{e}")),
            path,
            listen,
            running,
            broken,
            _dir: dir,
        }
    }

    fn write(&self, listen: &str, dns: &str) {
        std::fs::write(&self.path, text(listen, dns)).unwrap();
    }

    fn read(&self) -> String {
        std::fs::read_to_string(&self.path).unwrap()
    }

    /// How many configurations came before the one that runs.
    fn before(&self) -> usize {
        self.supervisor.current.state
    }

    /// Wait for everything to end that runs for any but the current
    /// configuration.
    async fn settled(&self) {
        // The runner holds one, the test holds one, and one is the task's.
        for _ in 0..500 {
            if Arc::strong_count(&self.running) == 3 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} still run", Arc::strong_count(&self.running) - 2);
    }

    /// Have the server ask for the file to become `new`.
    async fn change(&mut self, new: String) {
        let source = self.supervisor.host.source.clone();
        let doc = Arc::new(Document::new(new));
        let base = rev_of(self.read().as_bytes());
        let change = Change {
            plan: source.plan(&doc).unwrap_or_else(|e| panic!("{e}")),
            staged: Some(Staged::new(&self.path, doc.clone(), base).unwrap()),
            doc,
            trial: Duration::from_secs(60),
        };
        self.supervisor.apply(change).await;
    }

    fn outcome(&self) -> (State, String) {
        let txn = self.supervisor.host.txn.borrow();
        (txn.state, txn.message.clone())
    }
}

fn open(addr: &str) -> bool {
    std::net::TcpStream::connect(addr).is_ok()
}

#[tokio::test]
async fn a_reload_replaces_the_configuration_or_changes_nothing() {
    let mut rig = Rig::new().await;
    assert!(open(&rig.listen));
    assert_eq!(rig.before(), 0);

    let other = free();
    rig.write(&other, "10.0.0.9");
    rig.supervisor.reload().await;
    assert_eq!(rig.before(), 1, "it was shown the one before it");
    rig.settled().await;
    assert!(open(&other));
    for _ in 0..500 {
        if !open(&rig.listen) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!open(&rig.listen), "nobody listens there any more");

    // One that makes no sense, and one that turns out not to start after some
    // of it already runs.
    for bad in ["nonsense", "192.0.2.1"] {
        rig.write(&free(), bad);
        rig.supervisor.reload().await;
        assert_eq!(rig.before(), 1, "{bad}");
        assert!(open(&other), "{bad}");
        rig.settled().await;
    }
}

#[tokio::test]
async fn a_change_is_saved_only_when_it_has_proved_itself() {
    let mut rig = Rig::new().await;
    let first = rig.read();

    // The server is never heard from under it.
    let other = free();
    rig.change(text(&other, "10.0.0.9")).await;
    assert_eq!((rig.before(), rig.outcome().0), (1, State::Trial));
    assert!(open(&other));
    rig.settled().await;
    assert_eq!(rig.read(), first);
    std::fs::write(&rig.path, "nonsense").unwrap();
    rig.supervisor.reload().await;
    assert_eq!(rig.outcome().0, State::Trial, "nothing has changed");
    assert!(open(&rig.listen), "kept, in case it has to go back there");
    std::fs::write(&rig.path, &first).unwrap();
    rig.supervisor.go_back("silence").await;
    assert_eq!(rig.outcome(), (State::Reverted, "silence".to_string()));
    assert!(open(&rig.listen), "back where it was");
    assert_eq!(rig.read(), first);
    rig.supervisor.confirm().await;
    assert_eq!(rig.outcome().0, State::Reverted, "too late");
    rig.settled().await;

    // One that does not even start.
    let other = free();
    rig.change(text(&other, "192.0.2.1")).await;
    let why = "this one never starts".to_string();
    assert_eq!(rig.outcome(), (State::Rejected, why));
    assert_eq!(rig.before(), 2);
    assert!(!open(&other));

    let second = text(&rig.listen, "10.0.0.10");
    rig.change(second.clone()).await;
    rig.supervisor.confirm().await;
    assert_eq!(rig.outcome().0, State::Saved);
    assert_eq!(rig.read(), second);

    // On the device they know better.
    rig.change(text(&rig.listen, "10.0.0.11")).await;
    rig.supervisor.reload().await;
    assert_eq!(rig.outcome().0, State::Reverted);
    assert_eq!(rig.read(), second);
    assert!(rig.supervisor.trial.is_none());
    rig.settled().await;
}

/// Once a change is given up it stays so, also if the configuration before it
/// does not start again at the first attempt.
#[tokio::test]
async fn a_lost_change_is_not_kept_after_all() {
    let mut rig = Rig::new().await;
    let first = rig.read();
    rig.change(text(&rig.listen, "10.0.0.9")).await;
    rig.broken.store(true, Ordering::Relaxed);
    rig.supervisor.go_back("silence").await;
    assert_eq!(rig.before(), 1, "better than nothing");
    let next = rig.supervisor.trial.as_ref().expect("to be tried again");
    let wait = next.deadline - tokio::time::Instant::now();
    assert!(Duration::ZERO < wait && wait <= GO_BACK_RETRY, "{wait:?}");
    rig.supervisor.confirm().await;
    assert_eq!(rig.read(), first);
    rig.broken.store(false, Ordering::Relaxed);
    rig.supervisor.go_back("another reason").await;
    assert_eq!(rig.before(), 2);
    assert_eq!(rig.outcome(), (State::Reverted, "silence".to_string()));
    assert!(rig.supervisor.trial.is_none());
}

/// The change turns out to have been made to a file that is not there any more.
#[tokio::test]
async fn a_change_that_cannot_be_saved_is_taken_back() {
    let mut rig = Rig::new().await;
    rig.change(text(&rig.listen, "10.0.0.9")).await;
    let edited = text(&rig.listen, "10.0.0.12");
    std::fs::write(&rig.path, &edited).unwrap();
    rig.supervisor.confirm().await;
    let (state, why) = rig.outcome();
    assert_eq!(state, State::Reverted);
    assert!(why.contains("could not be saved"), "{why}");
    assert_eq!(rig.read(), edited);
}

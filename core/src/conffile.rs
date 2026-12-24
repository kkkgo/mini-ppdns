// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! The config file as text: what remote control reads, searches, edits and
//! writes back (see `remote`).
//!
//! Everything works on the file's exact bytes, so comments, ordering and line
//! endings survive an edit untouched, and an offset means the same thing on
//! both ends of the wire.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::ini::section_name;

/// Names one exact content: the first eight bytes of its SHA-256.
pub type Rev = [u8; 8];

pub fn rev_of(bytes: &[u8]) -> Rev {
    let mut rev = Rev::default();
    rev.copy_from_slice(&Sha256::digest(bytes)[..8]);
    rev
}

/// One version of the config file.
#[derive(Default)]
pub struct Document {
    pub text: String,
    pub rev: Rev,
}

impl Document {
    pub fn new(text: String) -> Document {
        let rev = rev_of(text.as_bytes());
        Document { text, rev }
    }

    /// A file that is not UTF-8 is refused rather than repaired: it may be
    /// written back, and a repair would put other bytes in it.
    pub fn read(path: &Path) -> std::io::Result<Document> {
        let text = std::fs::read_to_string(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::InvalidData => {
                std::io::Error::new(e.kind(), "it is not UTF-8 text; save it as UTF-8")
            }
            _ => e,
        })?;
        Ok(Document::new(text))
    }
}

/// A stretch of the file from one section header to the next, the header line
/// included. Blocks tile the file: a section written twice is two blocks, and
/// whatever precedes the first header is a block with an empty name.
#[derive(Debug, PartialEq, Eq)]
pub struct Block {
    pub name: String,
    pub start: usize,
    pub len: usize,
    pub lines: usize,
    pub rev: Rev,
}

pub fn blocks(text: &str) -> Vec<Block> {
    // (name, start, lines); the lengths follow from where the next one starts.
    let mut heads: Vec<(&str, usize, usize)> = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        // A byte order mark is part of the first line but not of its header.
        let bare = match at {
            0 => line.strip_prefix('\u{feff}').unwrap_or(line),
            _ => line,
        };
        match (section_name(bare), heads.last_mut()) {
            (None, Some(head)) => head.2 += 1,
            (name, _) => heads.push((name.unwrap_or(""), at, 1)),
        }
        at += line.len();
    }
    let ends = heads.iter().skip(1).map(|h| h.1).chain([text.len()]);
    heads
        .iter()
        .zip(ends)
        .map(|(&(name, start, lines), end)| Block {
            name: name.to_string(),
            start,
            len: end - start,
            lines,
            rev: rev_of(&text.as_bytes()[start..end]),
        })
        .collect()
}

/// How much text one [`find`] looks through, which bounds the time a single
/// request can take from the DNS service on a one-core router.
const FIND_STEP: usize = 64 * 1024;

/// Lines of `text[start..end]` containing `needle` (ASCII case ignored), as
/// `(offset, line)` with the line feed left out, for as long as their text
/// fits `room` at `overhead` bytes apiece. Also returns the offset the search
/// got to: past the last line examined, `end` or beyond once it is complete.
///
/// `start` is taken for the beginning of a line. A line too long for `room`
/// is reported only when nothing else is, and stands whole for the caller to
/// cut.
pub fn find<'a>(
    text: &'a [u8],
    start: usize,
    end: usize,
    needle: &[u8],
    room: usize,
    overhead: usize,
) -> (usize, Vec<(usize, &'a [u8])>) {
    let end = end.min(text.len());
    let stop = end.min(start.saturating_add(FIND_STEP));
    let (mut at, mut left) = (start, room);
    let mut hits = Vec::new();
    while at < stop {
        let rest = &text[at..];
        let len = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
        let line = &rest[..len];
        if contains(line, needle) {
            let cost = overhead + len;
            if cost > left && !hits.is_empty() {
                break;
            }
            hits.push((at, line));
            left = left.saturating_sub(cost);
        }
        at += len + 1;
    }
    (at, hits)
}

fn contains(line: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || line
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Apply an edit script to `base`: `offset(4) delete(4) size(4) insert(size)`
/// repeated, big-endian. Offsets count from the start of `base` and may not
/// reach back into an earlier edit.
pub fn edited(base: &str, mut script: &[u8]) -> Result<String, &'static str> {
    let base = base.as_bytes();
    let mut out = Vec::with_capacity(base.len() + script.len());
    let mut done = 0;
    while !script.is_empty() {
        let (head, rest) = script.split_at_checked(12).ok_or("edit script cut short")?;
        let field = |i: usize| {
            u32::from_be_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]) as usize
        };
        let (at, delete, size) = (field(0), field(4), field(8));
        let (insert, rest) = rest.split_at_checked(size).ok_or("edit script cut short")?;
        let end = at.checked_add(delete).filter(|end| *end <= base.len());
        let Some(end) = end.filter(|_| at >= done) else {
            return Err("edit is out of order or past the end of the file");
        };
        out.extend_from_slice(&base[done..at]);
        out.extend_from_slice(insert);
        done = end;
        script = rest;
    }
    out.extend_from_slice(&base[done..]);
    String::from_utf8(out).map_err(|_| "the edited file is not valid UTF-8")
}

/// A new version of the config file, written beside the old one and waiting to
/// take its place. Dropping it leaves the file as it was.
pub struct Staged {
    path: PathBuf,
    /// `None` when the directory takes no new files and the config file itself
    /// can still be written.
    temp: Option<PathBuf>,
    doc: Arc<Document>,
    base: Rev,
}

impl Staged {
    /// Stage `doc` to replace the version `base` of the file at `path`. Every
    /// reason not to be able to save it that can be found out now is.
    pub fn new(path: &Path, doc: Arc<Document>, base: Rev) -> std::io::Result<Staged> {
        // Replace the file a symlink points at, not the link.
        let path = std::fs::canonicalize(path)?;
        // Opening for writing changes nothing and fails on a read-only file.
        let now = OpenOptions::new().write(true).open(&path)?.metadata()?;
        let temp = beside(&path);
        // Gone first, so that creating it cannot follow a link left there.
        let _ = std::fs::remove_file(&temp);
        let mut staged = Staged {
            path,
            temp: None,
            doc,
            base,
        };
        let opened = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp);
        match opened {
            Ok(mut file) => {
                staged.temp = Some(temp);
                file.write_all(staged.doc.text.as_bytes())?;
                // The file may hold secrets: hand it over only once it is
                // complete, to whoever could read the one it replaces.
                let _ = fchown(&file, Some(now.uid()), Some(now.gid()));
                file.set_permissions(std::fs::Permissions::from_mode(now.mode() & 0o7777))?;
                file.sync_all()?;
            }
            Err(e) if !directory_refuses(&e) => return Err(e),
            Err(_) => {}
        }
        Ok(staged)
    }

    /// Put the new version in place, unless the file is no longer the version
    /// the edit was made from: whoever changed it on the device wins.
    pub fn commit(self) -> Result<(), String> {
        let old = std::fs::read(&self.path).map_err(|e| format!("cannot read it: {e}"))?;
        if rev_of(&old) != self.base {
            return Err("it was changed on the device meanwhile".to_string());
        }
        if let Some(temp) = &self.temp {
            if std::fs::rename(temp, &self.path).is_ok() {
                // Best effort: the rename itself already happened.
                if let Some(dir) = self.path.parent() {
                    let _ = File::open(dir).and_then(|d| d.sync_all());
                }
                return Ok(());
            }
        }
        // A file mounted into a container cannot be renamed over, only
        // rewritten; put the old text back rather than leave half of the new.
        overwrite(&self.path, self.doc.text.as_bytes()).map_err(|e| {
            let _ = overwrite(&self.path, &old);
            format!("cannot write it: {e}")
        })
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if let Some(temp) = &self.temp {
            let _ = std::fs::remove_file(temp);
        }
    }
}

/// Where the new version of `path` waits.
fn beside(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(".pplog-new");
    path.with_file_name(name)
}

/// Whether creating a file failed because of where it was to go, which says
/// nothing about writing to the config file. Running out of space does.
fn directory_refuses(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EACCES | libc::EPERM | libc::EROFS)
    )
}

fn overwrite(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).truncate(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// `(name, text, lines)` of every block, which must tile the text.
    fn outline(text: &str) -> Vec<(String, &str, usize)> {
        let mut at = 0;
        let shown = blocks(text)
            .into_iter()
            .map(|b| {
                assert_eq!(b.start, at, "blocks leave a gap or overlap");
                at += b.len;
                let body = &text[b.start..b.start + b.len];
                assert_eq!(b.rev, rev_of(body.as_bytes()));
                (b.name, body, b.lines)
            })
            .collect();
        assert_eq!(at, text.len(), "blocks stop short of the end");
        shown
    }

    #[test]
    fn blocks_tile_the_file_from_header_to_header() {
        let b = |n: &str, t, l| (n.to_string(), t, l);
        assert_eq!(outline(""), []);
        assert_eq!(outline("# only\n"), [b("", "# only\n", 1)]);
        assert_eq!(
            outline("# top\n\n[dns]\n1.1.1.1\n  [hosts]  \r\n[dns]\nlast"),
            [
                b("", "# top\n\n", 2),
                b("dns", "[dns]\n1.1.1.1\n", 2),
                b("hosts", "  [hosts]  \r\n", 1),
                b("dns", "[dns]\nlast", 2),
            ]
        );
        // What the parser takes for a header is one here, and nothing else.
        assert_eq!(
            outline("[a]\n#[b]\n[c\n[d] x\n"),
            [b("a", "[a]\n#[b]\n[c\n[d] x\n", 4)]
        );
        assert_eq!(
            outline("\u{feff}[dns]\n1.1.1.1\n"),
            [b("dns", "\u{feff}[dns]\n1.1.1.1\n", 2)],
            "the parser skips a byte order mark, so the outline must"
        );
    }

    /// The edit the protocol document works through. Its revisions come from
    /// another implementation.
    #[test]
    fn revisions_are_the_ones_in_the_document() {
        let old = "[dns]\n10.0.0.8\n";
        let script = [&[0, 0, 0, 6, 0, 0, 0, 8, 0, 0, 0, 8], &b"10.0.0.9"[..]].concat();
        let new = edited(old, &script).unwrap();
        assert_eq!(new, "[dns]\n10.0.0.9\n");
        for (bytes, rev) in [
            (old.as_bytes(), 0x7668561a909d4a1c_u64),
            (&script, 0xf9bde164136b7d83),
            (new.as_bytes(), 0xf6682e272a2e50b2),
        ] {
            assert_eq!(rev_of(bytes), rev.to_be_bytes());
        }
    }

    #[test]
    fn find_returns_whole_matching_lines_and_where_to_go_on() {
        let text = b"[hosts]\n1.1.1.1 Ads.Example\n2.2.2.2 b.lan\n3.3.3.3 ads.c";
        let all = |start, end, needle: &str, room| {
            let (next, hits) = find(text, start, end, needle.as_bytes(), room, 8);
            let hits: Vec<(usize, String)> = hits
                .into_iter()
                .map(|(o, l)| (o, String::from_utf8(l.to_vec()).unwrap()))
                .collect();
            (next, hits)
        };
        let (next, hits) = all(0, usize::MAX, "ADS", 1000);
        assert!(next >= text.len(), "the whole text was examined");
        assert_eq!(
            hits,
            [
                (8, "1.1.1.1 Ads.Example".to_string()),
                (42, "3.3.3.3 ads.c".to_string())
            ]
        );
        // No room for the second hit: resume exactly there.
        let (next, hits) = all(0, usize::MAX, "ads", 30);
        assert_eq!((next, hits.len()), (42, 1));
        assert_eq!(all(next, usize::MAX, "ads", 30).1[0].0, 42);
        // A single over-long line is still reported, or it could never be found.
        assert_eq!(all(8, 28, "ads", 3).1.len(), 1);
        // An empty needle lists the lines of a range.
        assert_eq!(all(28, 42, "", 1000).1, [(28, "2.2.2.2 b.lan".into())]);
        assert_eq!(all(500, 600, "x", 10), (500, vec![]));
    }

    #[test]
    fn find_gives_up_its_turn_on_a_long_text() {
        let text = "0.0.0.0 blocked.example\n".repeat(20_000);
        let (mut at, mut calls) = (0, 0);
        while at < text.len() {
            let (next, hits) = find(text.as_bytes(), at, text.len(), b"nowhere", 1000, 8);
            assert!(hits.is_empty());
            assert!(next > at, "no progress");
            assert!(next - at <= FIND_STEP + 64, "one call looked at too much");
            at = next;
            calls += 1;
        }
        assert!(calls > 5);
    }

    fn script(edits: &[(u32, u32, &str)]) -> Vec<u8> {
        let mut s = Vec::new();
        for (at, delete, insert) in edits {
            s.extend_from_slice(&at.to_be_bytes());
            s.extend_from_slice(&delete.to_be_bytes());
            s.extend_from_slice(&(insert.len() as u32).to_be_bytes());
            s.extend_from_slice(insert.as_bytes());
        }
        s
    }

    #[test]
    fn edits_apply_in_order_against_the_base_text() {
        let base = "0123456789";
        let run = |e: &[(u32, u32, &str)]| edited(base, &script(e));
        assert_eq!(run(&[]).unwrap(), base, "no edits, no change");
        assert_eq!(run(&[(0, 0, "a"), (0, 0, "b")]).unwrap(), "ab0123456789");
        assert_eq!(run(&[(2, 3, "xy"), (5, 0, "z")]).unwrap(), "01xyz56789");
        assert_eq!(run(&[(10, 0, "end")]).unwrap(), "0123456789end");
        assert_eq!(run(&[(0, 10, "")]).unwrap(), "");

        assert!(run(&[(5, 0, "a"), (4, 0, "b")]).is_err(), "backwards");
        assert!(run(&[(2, 3, ""), (4, 0, "b")]).is_err(), "overlapping");
        assert!(run(&[(11, 0, "a")]).is_err(), "past the end");
        assert!(run(&[(9, 2, "")]).is_err(), "deletes past the end");
        assert!(run(&[(1, u32::MAX, "")]).is_err(), "overflowing");
        let whole = script(&[(1, 1, "abc")]);
        for cut in 1..whole.len() {
            assert!(edited(base, &whole[..cut]).is_err(), "cut at {cut}");
        }
        assert!(
            edited("é", &script(&[(0, 1, "")])).is_err(),
            "half a character"
        );
    }

    /// A directory of its own for a test, gone when dropped.
    pub struct Dir(PathBuf);

    impl Dir {
        #[allow(clippy::new_without_default)]
        pub fn new() -> Dir {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "ppdns-core-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Dir(path)
        }

        pub fn file(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, text).unwrap();
            path
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn doc(text: &str) -> Arc<Document> {
        Arc::new(Document::new(text.to_string()))
    }

    #[test]
    fn a_file_that_is_not_utf8_is_refused_with_a_way_out() {
        let dir = Dir::new();
        let path = dir.file("a.ini", "");
        std::fs::write(&path, b"# \xd6\xf7 DNS\n[dns]\n10.0.0.1\n").unwrap();
        let error = Document::read(&path).err().expect("refused").to_string();
        assert!(error.contains("save it as UTF-8"), "{error}");
    }

    #[test]
    fn a_staged_version_takes_effect_only_when_committed() {
        let dir = Dir::new();
        let path = dir.file("a.ini", "old");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let text = || std::fs::read_to_string(&path).unwrap();

        drop(Staged::new(&path, doc("new"), rev_of(b"old")).unwrap());
        assert_eq!(text(), "old");
        assert_eq!(dir.names(), ["a.ini"], "nothing is left behind");

        let staged = Staged::new(&path, doc("new"), rev_of(b"old")).unwrap();
        assert_eq!(text(), "old");
        staged.commit().unwrap();
        assert_eq!(text(), "new");
        assert_eq!(dir.names(), ["a.ini"]);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640, "the mode carries over");
    }

    #[test]
    fn a_file_edited_on_the_device_meanwhile_is_not_overwritten() {
        let dir = Dir::new();
        let path = dir.file("a.ini", "old");
        let staged = Staged::new(&path, doc("new"), rev_of(b"old")).unwrap();
        std::fs::write(&path, "local edit").unwrap();
        assert!(staged.commit().is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "local edit");
        assert_eq!(dir.names(), ["a.ini"]);
    }

    #[test]
    fn a_symlinked_config_stays_a_symlink() {
        let dir = Dir::new();
        let real = dir.file("real.ini", "old");
        let link = dir.0.join("link.ini");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let staged = Staged::new(&link, doc("new"), rev_of(b"old")).unwrap();
        staged.commit().unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "new");
    }

    /// A link planted under the temporary name must not redirect the write.
    #[test]
    fn staging_does_not_write_through_a_planted_link() {
        let dir = Dir::new();
        let path = dir.file("a.ini", "old");
        let victim = dir.file("victim", "untouched");
        std::os::unix::fs::symlink(&victim, beside(&path)).unwrap();
        let staged = Staged::new(&path, doc("new"), rev_of(b"old")).unwrap();
        staged.commit().unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
    }

    /// The file is rewritten in place where it cannot be renamed over.
    #[test]
    fn a_file_without_a_staged_copy_is_rewritten_in_place() {
        let dir = Dir::new();
        let path = dir.file("a.ini", "a longer old text");
        let inode = |p: &Path| std::fs::metadata(p).unwrap().ino();
        let before = inode(&path);
        let mut staged = Staged::new(&path, doc("new"), rev_of(b"a longer old text")).unwrap();
        let temp = staged.temp.take().unwrap();
        staged.commit().unwrap();
        std::fs::remove_file(temp).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(inode(&path), before, "the same file, not a new one");
    }

    #[test]
    fn a_missing_file_cannot_be_staged() {
        let dir = Dir::new();
        assert!(Staged::new(&dir.0.join("no.ini"), doc("new"), Rev::default()).is_err());
        assert!(dir.names().is_empty());
    }
}

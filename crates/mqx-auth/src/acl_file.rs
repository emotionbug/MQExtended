//! Mosquitto `acl_file` support.
//!
//! Parsing mirrors `plugins/acl-file/acl_parse.c` and checking mirrors
//! `plugins/acl-file/acl_check.c` from Mosquitto 2.1.4.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use mqx_topic::{matches, matches_with_pattern, validate_topic_filter};
use thiserror::Error;

use crate::ctext::{Fgets, Strtok, trim_blanks, trim_end};

const ACL_READ: u8 = 0x01;
const ACL_WRITE: u8 = 0x02;
/// `MOSQ_ACL_NONE`, written as `deny` in the file.
const ACL_DENY: u8 = 0x00;

/// The operation being authorised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// A message is about to be delivered to a subscriber.
    Read,
    /// A client published a message (also checked for will messages).
    Write,
    /// A SUBSCRIBE request. Mosquitto's acl_file always allows it and enforces
    /// `read` access per delivered message instead.
    Subscribe,
    /// An UNSUBSCRIBE request; always allowed, like Mosquitto.
    Unsubscribe,
}

#[derive(Debug, Clone)]
struct Entry {
    topic: Box<str>,
    prefix_len: usize,
    access: u8,
}

impl Entry {
    fn prefix(&self) -> &str {
        &self.topic[..self.prefix_len]
    }
}

#[derive(Debug, Clone, Default)]
struct TopicRules {
    exact: HashMap<Box<str>, u8>,
    wildcards: Vec<Entry>,
    // Contiguous ranges of filters with the same literal prefix length.
    groups: Vec<std::ops::Range<usize>>,
}

impl TopicRules {
    fn add(&mut self, topic: &str, access: u8) {
        if let Some(wildcard) = topic.find(['+', '#']) {
            // A validated wildcard occupies a whole level. Omit its preceding
            // slash so the parent topic itself is a candidate for `a/#`.
            self.wildcards.push(Entry {
                topic: topic.into(),
                prefix_len: wildcard.saturating_sub(1),
                access,
            });
        } else if let Some(previous) = self.exact.get_mut(topic) {
            *previous = if access == ACL_DENY || *previous == ACL_DENY {
                ACL_DENY
            } else {
                *previous | access
            };
        } else {
            self.exact.insert(topic.into(), access);
        }
    }

    fn index(&mut self) {
        // For a few filters, scanning in deny-first order is cheaper than
        // allocating and searching an index for each user.
        if self.wildcards.len() <= 8 {
            self.wildcards.sort_unstable_by_key(|entry| entry.access);
            return;
        }
        // Keep each filter once. A binary search selects the matching range
        // without allocating a map and a list for each distinct prefix.
        self.wildcards.sort_unstable_by(|a, b| {
            (a.prefix_len, a.prefix(), a.access).cmp(&(b.prefix_len, b.prefix(), b.access))
        });
        let mut start = 0;
        for group in self.wildcards.chunk_by(|a, b| a.prefix_len == b.prefix_len) {
            let end = start + group.len();
            self.groups.push(start..end);
            start = end;
        }
    }

    fn check(&self, topic: &str, wanted: u8) -> Option<bool> {
        let topic = if self.exact.is_empty() && self.groups.is_empty() {
            topic // The Mosquitto matcher stops at NUL itself.
        } else {
            topic.split_once('\0').map_or(topic, |(prefix, _)| prefix)
        };
        let mut allowed = match self.exact.get(topic) {
            Some(&ACL_DENY) => return Some(false),
            Some(access) => access & wanted != 0,
            None => false,
        };
        let decision = |entry: &Entry| {
            let deny = entry.access == ACL_DENY;
            ((deny || entry.access & wanted != 0) && matches(&entry.topic, topic).unwrap_or(false))
                .then_some(!deny)
        };
        if self.groups.is_empty() {
            return self
                .wildcards
                .iter()
                .find_map(decision)
                .or(allowed.then_some(true));
        }

        // acl_parse.c: acl__add_to_user puts all denies before all grants,
        // including across repeated user sections. Check every matching
        // prefix for denies even if a different prefix already granted access.
        for range in &self.groups {
            let group = &self.wildcards[range.clone()];
            let len = group[0].prefix_len;
            if len > topic.len() {
                break;
            }
            if len != 0 && len != topic.len() && topic.as_bytes()[len] != b'/' {
                continue;
            }
            let prefix = &topic[..len];
            let start = group.partition_point(|e| e.prefix() < prefix);
            let mut candidates = group[start..].iter().take_while(|e| e.prefix() == prefix);
            match candidates.find_map(decision) {
                Some(false) => return Some(false),
                Some(true) => allowed = true,
                None => {}
            }
        }
        allowed.then_some(true)
    }
}

#[derive(Debug, Clone)]
struct PatternEntry {
    topic: String,
    access: u8,
    /// Number of `%u` occurrences (`ucount`); such patterns are skipped for
    /// clients without a username.
    username_refs: usize,
}

/// Non-fatal findings Mosquitto logs as warnings while loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclWarning {
    /// A `pattern` line without `%c` or `%u`.
    PatternWithoutSubstitution { line: usize, topic: String },
}

/// Why an ACL file was rejected (Mosquitto refuses to start).
#[derive(Debug, Error)]
pub enum AclFileError {
    #[error("unable to open acl_file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("line {line}: empty topic")]
    EmptyTopic { line: usize },
    #[error("line {line}: invalid topic access type")]
    InvalidAccess { line: usize },
    #[error("line {line}: invalid ACL topic")]
    InvalidTopic { line: usize },
    #[error("line {line}: missing username")]
    MissingUsername { line: usize },
    #[error("line {line}: invalid line")]
    InvalidLine { line: usize },
}

/// A loaded Mosquitto ACL file.
#[derive(Debug, Clone, Default)]
pub struct AclFile {
    /// Topic lines before the first `user` line; they apply to clients
    /// without a username only.
    anonymous: TopicRules,
    /// Keyed by raw bytes: Mosquitto does not require the file to be UTF-8.
    users: HashMap<Vec<u8>, TopicRules>,
    patterns: VecDeque<PatternEntry>,
    warnings: Vec<AclWarning>,
}

impl AclFile {
    /// Reads and parses `path`.
    pub fn load(path: &Path) -> Result<Self, AclFileError> {
        let text = std::fs::read(path).map_err(|source| AclFileError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text)
    }

    /// Port of `acl_file__parse`.
    pub fn parse(text: &[u8]) -> Result<Self, AclFileError> {
        let mut acl = Self::default();
        // `None` until the first `user` line: entries go to `anonymous`.
        let mut user: Option<&[u8]> = None;

        // `while(mosquitto_fgets(..))`: a NULL ends the file, even before EOF.
        for (index, raw) in Fgets::new(text).map_while(|line| line).enumerate() {
            let line_no = index + 1;
            let line = trim_end(raw);
            if line.first() == Some(&b'#') {
                continue;
            }
            // Mosquitto tokenises on ' ' only; tabs are part of tokens.
            let mut tokens = Strtok::new(line, b' ');
            let Some(keyword) = tokens.next() else {
                continue;
            };
            match keyword {
                b"topic" | b"pattern" => {
                    let access_word = tokens
                        .next()
                        .ok_or(AclFileError::EmptyTopic { line: line_no })?;
                    let (access, topic) = match tokens.rest() {
                        Some(rest) => {
                            let access = parse_access(access_word)
                                .ok_or(AclFileError::InvalidAccess { line: line_no })?;
                            (access, trim_blanks(rest))
                        }
                        None => (ACL_READ | ACL_WRITE, access_word),
                    };
                    let topic = match std::str::from_utf8(topic) {
                        Ok(topic) => {
                            validate_topic_filter(topic)
                                .map_err(|_| AclFileError::InvalidTopic { line: line_no })?;
                            topic
                        }
                        Err(_) => {
                            // The C check only looks at the ASCII `+`, `#` and `/`.
                            // One ASCII byte per input byte preserves the length.
                            let ascii: String = topic
                                .iter()
                                .map(|&b| if b.is_ascii() { char::from(b) } else { '?' })
                                .collect();
                            validate_topic_filter(&ascii)
                                .map_err(|_| AclFileError::InvalidTopic { line: line_no })?;
                            // This topic cannot match valid UTF-8.
                            continue;
                        }
                    };
                    if keyword == b"topic" {
                        if let Some(name) = user {
                            if let Some(entries) = acl.users.get_mut(name) {
                                entries.add(topic, access);
                            } else {
                                let mut entries = TopicRules::default();
                                entries.add(topic, access);
                                acl.users.insert(name.to_vec(), entries);
                            }
                        } else {
                            acl.anonymous.add(topic, access);
                        }
                    } else {
                        let username_refs = count(topic, "%u");
                        if username_refs == 0 && count(topic, "%c") == 0 {
                            acl.warnings.push(AclWarning::PatternWithoutSubstitution {
                                line: line_no,
                                topic: topic.to_owned(),
                            });
                        }
                        let entry = PatternEntry {
                            topic: topic.to_owned(),
                            access,
                            username_refs,
                        };
                        // acl_parse.c: acl__add_pattern prepends denies.
                        if access == ACL_DENY {
                            acl.patterns.push_front(entry);
                        } else {
                            acl.patterns.push_back(entry);
                        }
                    }
                }
                b"user" => {
                    let name = tokens
                        .rest()
                        .map(trim_blanks)
                        .ok_or(AclFileError::MissingUsername { line: line_no })?;
                    user = Some(name);
                }
                _ => return Err(AclFileError::InvalidLine { line: line_no }),
            }
        }
        acl.anonymous.index();
        for rules in acl.users.values_mut() {
            rules.index();
        }
        Ok(acl)
    }

    /// Warnings collected while parsing.
    pub fn warnings(&self) -> &[AclWarning] {
        &self.warnings
    }

    /// Port of `acl_file__check`: may `client_id`/`username` perform `access`
    /// on `topic`? `None` is the anonymous principal. The caller maps a
    /// zero-length CONNECT username to `None` (Mosquitto reads it as absent); a
    /// present empty username (certificate CN) is a named user, as in
    /// `acl_check.c`, and never gets the anonymous entries.
    pub fn check(
        &self,
        client_id: &str,
        username: Option<&str>,
        topic: &str,
        access: Access,
    ) -> bool {
        let wanted = match access {
            Access::Subscribe | Access::Unsubscribe => return true,
            Access::Read => ACL_READ,
            Access::Write => ACL_WRITE,
        };

        let user_entries = match username {
            Some(name) => self.users.get(name.as_bytes()),
            None => Some(&self.anonymous),
        };
        if let Some(allowed) = user_entries.and_then(|rules| rules.check(topic, wanted)) {
            return allowed;
        }

        if !self.patterns.is_empty() {
            // A username or client id containing a wildcard could otherwise
            // widen a pattern to other clients' topics.
            let dangerous = |s: &str| s.contains(['+', '#']);
            if username.is_some_and(dangerous) || dangerous(client_id) {
                return false;
            }
        }

        for pattern in &self.patterns {
            if pattern.username_refs > 0 && username.is_none() {
                continue;
            }
            match matches_with_pattern(&pattern.topic, topic, Some(client_id), username) {
                Err(_) => return false,
                Ok(true) => {
                    if pattern.access == ACL_DENY {
                        return false;
                    }
                    if pattern.access & wanted != 0 {
                        return true;
                    }
                }
                Ok(false) => {}
            }
        }
        false
    }
}

fn parse_access(word: &[u8]) -> Option<u8> {
    match word {
        b"read" => Some(ACL_READ),
        b"write" => Some(ACL_WRITE),
        b"readwrite" => Some(ACL_READ | ACL_WRITE),
        b"deny" => Some(ACL_DENY),
        _ => None,
    }
}

/// Non-overlapping occurrences, like the `strstr` loops in `acl__add_pattern`.
fn count(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Access::{Read, Subscribe, Unsubscribe, Write};

    fn acl(text: &str) -> AclFile {
        AclFile::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn anonymous_entries_only_apply_without_username() {
        let a = acl("topic read public/#\nuser alice\ntopic alice/#\n");
        assert!(a.check("c1", None, "public/x", Read));
        assert!(!a.check("c1", None, "public/x", Write));
        assert!(!a.check("c1", Some("alice"), "public/x", Read));
        assert!(a.check("c1", Some("alice"), "alice/x", Write));
        assert!(!a.check("c1", None, "alice/x", Read));
        // Unknown users with no patterns are denied outright.
        assert!(!a.check("c1", Some("mallory"), "alice/x", Read));
        // A present empty username (e.g. a certificate CN) is a named user
        // without a section: no anonymous entries (acl_check.c: username != NULL).
        assert!(!a.check("c1", Some(""), "public/x", Read));
    }

    #[test]
    fn subscribe_and_unsubscribe_are_always_allowed() {
        let a = acl("");
        assert!(a.check("c", None, "anything/#", Subscribe));
        assert!(a.check("c", Some("u"), "x", Unsubscribe));
        assert!(!a.check("c", None, "x", Read));
        assert!(!a.check("c", None, "x", Write));
    }

    #[test]
    fn deny_wins_regardless_of_position() {
        let a = acl("user bob\ntopic readwrite a/#\ntopic deny a/secret\n");
        assert!(a.check("c", Some("bob"), "a/open", Read));
        assert!(!a.check("c", Some("bob"), "a/secret", Read));
        assert!(!a.check("c", Some("bob"), "a/secret", Write));
    }

    #[test]
    fn acl_file_keeps_prepend_and_append_order_across_user_sections() {
        let a = acl(concat!(
            "topic anon\n",
            "topic deny anon/first\n",
            "topic deny anon/second\n",
            "user   john doe \n",
            "topic read one\n",
            "topic deny first\n",
            "pattern read p/%u/#\n",
            "pattern deny p/%u/first\n",
            "user other\n",
            "topic other\n",
            "user john doe\n",
            "topic write one\n",
            "topic deny second\n",
            "pattern deny p/%u/second\n",
            "pattern write p/%u/#\n",
        ));
        assert!(a.check("c", Some("john doe"), "one", Read));
        assert!(!a.check("c", Some("john doe"), "first", Read));
        assert!(!a.check("c", Some("john doe"), "second", Write));
        assert_eq!(
            a.patterns
                .iter()
                .map(|entry| entry.topic.as_str())
                .collect::<Vec<_>>(),
            ["p/%u/second", "p/%u/first", "p/%u/#", "p/%u/#"]
        );
        assert!(a.check("c", Some("john doe"), "one", Write));
        assert!(a.check("c", Some("john doe"), "p/john doe/other", Write));
        assert!(!a.check("c", Some("john doe"), "p/john doe/first", Read));
    }

    #[test]
    fn acl_literal_index_agrees_with_linear_mosquitto_order() {
        let a = acl(concat!(
            "topic read a/exact\n",
            "topic deny a/blocked\n",
            "topic write a/#\n",
            "topic a/blocked\n",
            "topic deny a/private/#\n",
            "topic read a/private/info\n",
            "topic write a/exact\n",
            "topic read $SYS/ok\n",
        ));
        let linear = [
            ("a/private/#", ACL_DENY),
            ("a/blocked", ACL_DENY),
            ("a/exact", ACL_READ),
            ("a/#", ACL_WRITE),
            ("a/blocked", ACL_READ | ACL_WRITE),
            ("a/private/info", ACL_READ),
            ("a/exact", ACL_WRITE),
            ("$SYS/ok", ACL_READ),
        ];
        for topic in [
            "a/exact",
            "a/exact\0/other",
            "a/blocked",
            "a/private/info",
            "a",
            "/a",
            "a/+",
            "$SYS/ok",
            "$SYS/no",
            "",
        ] {
            for (access, wanted) in [(Read, ACL_READ), (Write, ACL_WRITE)] {
                let expected = linear
                    .iter()
                    .find_map(|&(filter, grant)| {
                        if (grant == ACL_DENY || grant & wanted != 0)
                            && matches(filter, topic).unwrap_or(false)
                        {
                            Some(grant != ACL_DENY)
                        } else {
                            None
                        }
                    })
                    .unwrap_or(false);
                assert_eq!(
                    a.check("c", None, topic, access),
                    expected,
                    "{topic:?} {access:?}"
                );
            }
        }
    }

    #[test]
    fn wildcard_buckets_preserve_denies_and_pattern_fallback() {
        let a = acl(concat!(
            "user u\ntopic read tenants/#\ntopic write tenants/+/data\n",
            "topic deny tenants//private/#\ntopic read tenants//private/status\n",
            "topic write tenants/é/#\ntopic deny +/é/locked\n",
            "topic write /+/#\ntopic read $SYS/node/#\n",
            "user u\ntopic deny tenants/é/+/blocked\ntopic tenants/é/locked\n",
            "topic deny isolated\ntopic isolated\ntopic blocked\ntopic deny blocked\n",
            "topic read devices/a/#\ntopic deny devices/b/#\ntopic write devices/+/#\n",
            "topic read devices/c/#\ntopic deny devices/+/off\n",
            "pattern write tenants/%u/#\n",
        ));
        for (topic, read, write) in [
            ("tenants", true, false),
            ("isolated", false, false),
            ("blocked", false, false),
            ("devices/a", true, true),
            ("devices/b", false, false),
            ("devices/c/off", false, false),
            ("devices/d", false, true),
            ("tenants//data", true, true),
            ("tenants//private", false, false),
            ("tenants//private/status", false, false),
            ("tenants/é", true, true),
            ("tenants/é/locked", false, false),
            ("tenants/é/x/blocked\0suffix", false, false),
            ("tenants/u/own", true, true),
            ("tenants/u2/own", true, false),
            ("/x", false, true),
            ("$SYS/node", true, false),
            ("$SYS/other", false, false),
        ] {
            assert_eq!(a.check("c", Some("u"), topic, Read), read, "{topic}");
            assert_eq!(a.check("c", Some("u"), topic, Write), write, "{topic}");
        }
    }

    #[test]
    fn first_match_without_requested_access_falls_through() {
        let a = acl("user bob\ntopic read a/b\ntopic write a/#\n");
        assert!(a.check("c", Some("bob"), "a/b", Write));
        assert!(a.check("c", Some("bob"), "a/b", Read));
        assert!(!a.check("c", Some("bob"), "a/c", Read));
    }

    #[test]
    fn dollar_topics_need_dollar_entries() {
        let a = acl("user bob\ntopic read #\ntopic read $SYS/broker/#\n");
        assert!(a.check("c", Some("bob"), "x/y", Read));
        assert!(!a.check("c", Some("bob"), "$SYS/other", Read));
        assert!(a.check("c", Some("bob"), "$SYS/broker/uptime", Read));
    }

    #[test]
    fn patterns() {
        let a = acl(
            "pattern write devices/%c/out\npattern read users/%u/#\npattern deny devices/%c/locked\n",
        );
        assert!(a.check("dev1", None, "devices/dev1/out", Write));
        assert!(!a.check("dev1", None, "devices/dev2/out", Write));
        assert!(!a.check("dev1", None, "users/x/y", Read));
        assert!(a.check("dev1", Some("ann"), "users/ann/inbox", Read));
        assert!(a.check("dev1", Some("ann"), "users/ann", Read));
        assert!(!a.check("dev1", Some("ann"), "devices/dev1/locked", Write));
        // Patterns also apply to users that have no `user` section.
        assert!(a.check("dev9", Some("nobody"), "devices/dev9/out", Write));
        // Wildcards in identities disable pattern access entirely.
        assert!(!a.check("dev+", None, "devices/dev+/out", Write));
        assert!(!a.check("dev1", Some("a#"), "devices/dev1/out", Write));
    }

    #[test]
    fn line_syntax_follows_mosquitto() {
        let a = acl(concat!(
            "# comment\n\n   \r\n",
            "topic x/anon\n",
            "user   john doe  \n",
            "topic  write  x/y\n",
            "topic read with space/t \t\n",
            "topic x/z\n",
        ));
        assert!(a.check("c", None, "x/anon", Write));
        assert!(a.check("c", Some("john doe"), "x/y", Write));
        assert!(!a.check("c", Some("john doe"), "x/y", Read));
        assert!(a.check("c", Some("john doe"), "with space/t", Read));
        assert!(a.check("c", Some("john doe"), "x/z", Read));
        assert!(a.check("c", Some("john doe"), "x/z", Write));
        assert!(a.warnings().is_empty());
        let p = acl("pattern read fixed/topic\n");
        assert_eq!(
            p.warnings(),
            [AclWarning::PatternWithoutSubstitution {
                line: 1,
                topic: "fixed/topic".into()
            }]
        );
    }

    // libcommon/file_common.c: mosquitto_fgets returns NULL for a line with
    // an embedded NUL, which ends acl_file__parse's read loop: Mosquitto 2.1.4
    // starts with this file and ignores everything after the NUL. A NUL at the
    // start of a line is an empty string instead, and parsing continues.
    #[test]
    fn embedded_nul_ends_the_file_like_mosquitto_fgets() {
        let a =
            AclFile::parse(b"user alice\ntopic read a/#\nfoo\0bar\ntopic write b/#\nnonsense\n")
                .unwrap();
        assert!(a.check("c", Some("alice"), "a/x", Read));
        assert!(!a.check("c", Some("alice"), "b/x", Write));
        assert!(matches!(
            AclFile::parse(b"user alice\n\0foo\nnonsense\n"),
            Err(AclFileError::InvalidLine { line: 3 })
        ));
    }

    // mosquitto_sub_topic_check counts bytes: Mosquitto 2.1.4 loads a topic
    // of 30000 non-UTF-8 bytes. It can never match, but the file is valid.
    #[test]
    fn non_utf8_topic_length_is_counted_in_bytes() {
        let mut text = b"topic read ".to_vec();
        text.extend([0xff; 30_000]);
        text.extend(b"\ntopic read ok/#\n");
        let a = AclFile::parse(&text).unwrap();
        assert!(a.check("c", None, "ok/x", Read));
        let mut text = b"topic read ".to_vec();
        text.extend([0xff; 65_536]);
        assert!(matches!(
            AclFile::parse(&text),
            Err(AclFileError::InvalidTopic { line: 1 })
        ));
    }

    #[test]
    fn parse_errors_match_mosquitto() {
        let err = |t: &str| AclFile::parse(t.as_bytes()).unwrap_err();
        assert!(matches!(
            err("topic\n"),
            AclFileError::EmptyTopic { line: 1 }
        ));
        assert!(matches!(
            err("topic readx a/b\n"),
            AclFileError::InvalidAccess { line: 1 }
        ));
        assert!(matches!(
            err("topic read a/#/b\n"),
            AclFileError::InvalidTopic { line: 1 }
        ));
        assert!(matches!(
            err("user\n"),
            AclFileError::MissingUsername { line: 1 }
        ));
        assert!(matches!(
            err("nonsense\n"),
            AclFileError::InvalidLine { line: 1 }
        ));
        // Tabs are not separators, and indented comments are not comments.
        assert!(matches!(
            err("topic\tread\ta\n"),
            AclFileError::InvalidLine { line: 1 }
        ));
        assert!(matches!(
            err("  # note\n"),
            AclFileError::InvalidLine { line: 1 }
        ));
        assert!(matches!(
            err("# ok\ntopic a\nbad\n"),
            AclFileError::InvalidLine { line: 3 }
        ));
    }
}

use std::{
    collections::BTreeSet,
    hash::RandomState,
    ops::Bound::{Excluded, Unbounded},
    str::Split,
    sync::Arc,
    time::Duration,
};

use hashlink::{LinkedHashMap, linked_hash_map::RawEntryMut};
use serde::{Deserialize, Serialize};

use crate::inbox::{MAX_MESSAGE_AGE, Message};

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RetainedTree")]
pub(crate) struct Retained {
    ordinary: Branch,
    dollar: Branch,
    #[serde(skip)]
    totals: Totals,
    #[serde(skip)]
    noncanonical_paths: bool,
    #[serde(skip)]
    legacy_undated: bool,
    #[serde(skip)]
    visible_names: BTreeSet<Box<str>>,
}

#[derive(Deserialize)]
#[serde(rename = "Retained")]
struct RetainedTree {
    ordinary: Branch,
    dollar: Branch,
}

impl From<RetainedTree> for Retained {
    fn from(RetainedTree { ordinary, dollar }: RetainedTree) -> Self {
        let mut tree = Self {
            ordinary,
            dollar,
            ..Self::default()
        };
        tree.ordinary.summarize(
            None,
            false,
            &mut tree.totals,
            &mut tree.noncanonical_paths,
            &mut tree.visible_names,
        );
        tree.dollar.summarize(
            None,
            true,
            &mut tree.totals,
            &mut tree.noncanonical_paths,
            &mut tree.visible_names,
        );
        tree
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Totals {
    count: i64,
    bytes: i64,
}

impl Totals {
    fn add(&mut self, message: &Message) {
        self.count += 1;
        self.bytes += message.payload.len() as i64;
    }

    fn remove(&mut self, message: &Message) {
        self.count -= 1;
        self.bytes -= message.payload.len() as i64;
    }
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Branch {
    #[serde(with = "children")]
    children: Option<Box<ChildMap>>,
    #[serde(with = "crate::snapshot::optional")]
    message: Option<Arc<Message>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stored_at: Option<Duration>,
}

// A borrowed path on the traversal stack avoids building a topic or hashing it
// again when checking a restored slot's key.
struct TopicPath<'a> {
    parent: Option<&'a Self>,
    level: &'a str,
}

impl TopicPath<'_> {
    fn matches(mut path: Option<&Self>, topic: &str) -> bool {
        for level in topic.rsplit('/') {
            let Some(entry) = path else {
                return false;
            };
            if entry.level != level {
                return false;
            }
            path = entry.parent;
        }
        path.is_none()
    }
}

// A retained tombstone prunes one child without shifting all later siblings.
// Leaves do not allocate a map. Snapshots still contain insertion-ordered maps
// (including an empty map for a leaf), not linked-list or Option metadata.
type ChildMap = LinkedHashMap<Box<str>, Branch, RandomState>;

mod children {
    use super::*;
    use serde::{
        Deserializer, Serializer,
        de::{MapAccess, Visitor},
        ser::SerializeMap,
    };
    use std::fmt;

    pub(super) fn serialize<S: Serializer>(
        children: &Option<Box<ChildMap>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match children {
            Some(map) => s.collect_map(map.iter()),
            None => s.serialize_map(Some(0))?.end(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Box<ChildMap>>, D::Error> {
        struct Children;
        impl<'de> Visitor<'de> for Children {
            type Value = Option<Box<ChildMap>>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of retained topic levels")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
                let capacity = input.size_hint().unwrap_or_default().min(1024);
                let Some((key, value)) = input.next_entry()? else {
                    return Ok(None);
                };
                let mut children = ChildMap::with_capacity_and_hasher(capacity, RandomState::new());
                children.insert(key, value);
                while let Some((key, value)) = input.next_entry()? {
                    children.replace(key, value);
                }
                Ok(Some(Box::new(children)))
            }
        }
        d.deserialize_map(Children)
    }
}

pub(crate) enum RetainedVisit<'a> {
    SourceExists(&'a str),
    Replay(&'a Arc<Message>),
}

impl Retained {
    #[cfg(test)]
    pub(crate) fn for_each(&self, mut visit: impl FnMut(&Arc<Message>)) {
        self.for_each_stored(|message, _| visit(message));
    }

    pub(crate) fn for_each_stored<'a>(
        &'a self,
        mut visit: impl FnMut(&'a Arc<Message>, Option<Duration>),
    ) {
        self.ordinary.for_each(&mut visit);
        self.dollar.for_each(&mut visit);
    }

    pub(crate) fn stored_after(
        &self,
        cursor: &str,
    ) -> impl Iterator<Item = (&Arc<Message>, Option<Duration>)> + '_ {
        self.visible_names
            .range::<str, _>((Excluded(cursor), Unbounded))
            .filter_map(|topic| {
                let slot = self
                    .get_stored(topic)
                    .filter(|(message, _)| message.topic.as_ref() == topic.as_ref());
                debug_assert!(
                    slot.is_some(),
                    "visible retained name must match a live slot"
                );
                slot
            })
    }

    pub(crate) fn count(&self) -> i64 {
        self.totals.count
    }

    pub(crate) fn bytes(&self) -> i64 {
        self.totals.bytes
    }

    pub(crate) fn has_canonical_paths(&self) -> bool {
        !self.noncanonical_paths
    }

    // An exact lookup of the stored slot, without replay or expiry handling.
    pub(crate) fn get(&self, topic: &str) -> Option<&Arc<Message>> {
        self.get_stored(topic).map(|(message, _)| message)
    }

    pub(crate) fn get_stored(&self, topic: &str) -> Option<(&Arc<Message>, Option<Duration>)> {
        let mut branch = self.root(topic);
        for level in topic.split('/') {
            branch = branch.child(level)?;
        }
        Some((branch.message.as_ref()?, branch.stored_at))
    }

    fn root(&self, topic: &str) -> &Branch {
        if topic.starts_with('$') {
            &self.dollar
        } else {
            &self.ordinary
        }
    }

    pub(crate) fn store(&mut self, message: &Arc<Message>, stored_at: Option<Duration>) {
        if message.payload.is_empty() {
            // retain.c: retain__store creates a hierarchy even for an absent
            // tombstone. Only live messages should keep a topic path here.
            self.clear_existing(message);
            return;
        }
        // New messages already carry their publish time in the hard deadline.
        // Keep a side timestamp only if it contributes older legacy information.
        let stored_at = stored_at.filter(|at| {
            message
                .broker_expires
                .is_none_or(|deadline| at.saturating_add(MAX_MESSAGE_AGE) < deadline)
        });
        let topic = &message.topic;
        let root = if topic.starts_with('$') {
            &mut self.dollar
        } else {
            &mut self.ordinary
        };
        root.store(topic.split('/'), message, stored_at, &mut self.totals);
        if crate::iot::retained_topic_visible(topic) && !self.visible_names.contains(topic.as_ref())
        {
            self.visible_names.insert(topic.clone());
        }
    }

    pub(crate) fn clear_existing(&mut self, message: &Arc<Message>) {
        debug_assert!(message.payload.is_empty());
        self.clear_topic(&message.topic);
    }

    fn clear_topic(&mut self, topic: &str) {
        let root = if topic.starts_with('$') {
            &mut self.dollar
        } else {
            &mut self.ordinary
        };
        root.clear(topic.split('/'), &mut self.totals);
        self.visible_names.remove(topic);
    }

    pub(crate) fn visit(
        &mut self,
        filter: &str,
        now: Duration,
        dollar_root: bool,
        max_age: Option<Duration>,
        mut visit: impl FnMut(RetainedVisit<'_>) -> bool,
    ) -> bool {
        self.seed_legacy_age(now);
        let totals = &mut self.totals;
        let visible_names = &mut self.visible_names;
        let mut handle = |branch: &mut Branch| {
            let message = branch.message.as_mut().unwrap();
            if Self::expired(message, branch.stored_at, now, max_age) {
                if Self::renewable(message, |id| visit(RetainedVisit::SourceExists(id))) {
                    Self::renew(message, &mut branch.stored_at, now);
                } else {
                    // retain.c: retain__delete_expired_msg keeps the branch.
                    // The traversal will unlink it if no descendants remain.
                    visible_names.remove(message.topic.as_ref());
                    branch.clear_message(totals);
                    return true;
                }
            }
            visit(RetainedVisit::Replay(message))
        };
        let mut levels = filter.split('/');
        let root = if filter.starts_with('$') {
            &mut self.dollar
        } else {
            &mut self.ordinary
        };
        if dollar_root && filter.starts_with('$') {
            root.visit_child_mut(levels.next().unwrap(), |child| {
                child.search_mut(levels, false, &mut handle)
            })
        } else {
            root.search_mut(levels, true, &mut handle)
        }
    }

    pub(crate) fn inspect(
        &self,
        filter: &str,
        now: Duration,
        dollar_root: bool,
        max_age: Option<Duration>,
        mut source_exists: impl FnMut(&str) -> bool,
        mut visit: impl FnMut(&Arc<Message>) -> bool,
    ) -> bool {
        self.search(filter, dollar_root, |message, stored_at| {
            if !Self::expired(message, stored_at, now, max_age)
                || Self::renewable(message, &mut source_exists)
            {
                visit(message)
            } else {
                true
            }
        })
    }

    fn search(
        &self,
        filter: &str,
        dollar_root: bool,
        mut visit: impl FnMut(&Arc<Message>, Option<Duration>) -> bool,
    ) -> bool {
        let mut levels = filter.split('/');
        if dollar_root && filter.starts_with('$') {
            // retain.c: retain__search starts a dollar topic at level zero,
            // where `/#` includes the parent only if it has children.
            self.dollar
                .child(levels.next().unwrap())
                .is_none_or(|branch| branch.search(levels, false, &mut visit))
        } else {
            self.root(filter).search(levels, true, &mut visit)
        }
    }

    fn published_at(message: &Message, stored_at: Duration) -> Duration {
        // QoS 2 release may store the retained value after the original PUBLISH.
        message.broker_expires.map_or(stored_at, |deadline| {
            stored_at.min(deadline.saturating_sub(MAX_MESSAGE_AGE))
        })
    }

    pub(crate) fn expired(
        message: &Message,
        stored_at: Option<Duration>,
        now: Duration,
        max_age: Option<Duration>,
    ) -> bool {
        let max_age = max_age.unwrap_or(MAX_MESSAGE_AGE).min(MAX_MESSAGE_AGE);
        message.expires.is_some_and(|at| at <= now)
            || message.broker_expired(now)
            || now >= Self::published_at(message, stored_at.unwrap_or(now)).saturating_add(max_age)
    }

    fn renewable(message: &Message, source_exists: impl FnOnce(&str) -> bool) -> bool {
        message.expires.is_none()
            && message.topic.starts_with("$SYS/")
            && (message.source.id.is_empty() || source_exists(&message.source.id))
    }

    fn renew(message: &mut Arc<Message>, stored_at: &mut Option<Duration>, now: Duration) {
        // A current system value can legitimately go unchanged for years.
        // Refresh only the retained copy: an already queued delivery keeps
        // its original deadline and never receives an unsolicited update.
        Arc::make_mut(message).broker_expires = Some(now.saturating_add(MAX_MESSAGE_AGE));
        *stored_at = None;
    }

    pub(crate) fn has_messages(&self) -> bool {
        self.count() != 0
    }

    pub(crate) fn restore_age(&mut self) -> bool {
        self.legacy_undated = self.ordinary.initialize_age(None) | self.dollar.initialize_age(None);
        self.legacy_undated
    }

    fn seed_legacy_age(&mut self, now: Duration) {
        if std::mem::take(&mut self.legacy_undated) {
            self.ordinary.initialize_age(Some(now));
            self.dollar.initialize_age(Some(now));
        }
    }

    pub(crate) fn expire(
        &mut self,
        now: Duration,
        max_age: Option<Duration>,
        persistence_changes: &mut u64,
        mut source_exists: impl FnMut(&str) -> bool,
    ) -> bool {
        self.seed_legacy_age(now);
        let visible_names = &mut self.visible_names;
        let mut expired = |message: &mut Arc<Message>, stored_at: &mut Option<Duration>| {
            if !Self::expired(message, *stored_at, now, max_age) {
                return false;
            }
            if Self::renewable(message, &mut source_exists) {
                Self::renew(message, stored_at, now);
                return false;
            }
            // Native persistence omits $SYS, but the expiry policy includes it.
            *persistence_changes += u64::from(!message.topic.starts_with("$SYS"));
            visible_names.remove(message.topic.as_ref());
            true
        };
        // retain.c: retain__expire leaves empty branches. Unlink them here,
        // without changing the order of the surviving sibling branches.
        self.ordinary.prune(&mut self.totals, &mut expired);
        self.dollar.prune(&mut self.totals, &mut expired);
        self.has_messages()
    }
}

impl Branch {
    fn child(&self, level: &str) -> Option<&Self> {
        self.children.as_ref()?.get(level)
    }

    fn children(&self) -> impl Iterator<Item = &Self> {
        self.children.iter().flat_map(|map| map.values())
    }

    fn children_mut(&mut self) -> impl Iterator<Item = &mut Self> {
        self.children.iter_mut().flat_map(|map| map.values_mut())
    }

    fn for_each<'a>(&'a self, visit: &mut impl FnMut(&'a Arc<Message>, Option<Duration>)) {
        if let Some(message) = &self.message {
            visit(message, self.stored_at);
        }
        for child in self.children() {
            child.for_each(visit);
        }
    }

    fn summarize(
        &mut self,
        path: Option<&TopicPath<'_>>,
        dollar: bool,
        totals: &mut Totals,
        noncanonical_paths: &mut bool,
        visible_names: &mut BTreeSet<Box<str>>,
    ) {
        if let Some(message) = &self.message {
            totals.add(message);
            // Keep accepting snapshots that store messages under mismatched
            // keys, but disable topic probes for their pointer intersections.
            let canonical = message.topic.starts_with('$') == dollar
                && TopicPath::matches(path, &message.topic);
            *noncanonical_paths |= !canonical;
            if canonical && crate::iot::retained_topic_visible(&message.topic) {
                visible_names.insert(message.topic.clone());
            }
        }
        if let Some(children) = &mut self.children {
            children.retain_with_order(|level, child| {
                child.summarize(
                    Some(&TopicPath {
                        parent: path,
                        level,
                    }),
                    dollar,
                    totals,
                    noncanonical_paths,
                    visible_names,
                );
                !child.is_empty()
            });
            self.trim_children();
        }
    }

    fn clear_message(&mut self, totals: &mut Totals) {
        self.stored_at = None;
        if let Some(message) = self.message.take() {
            totals.remove(&message);
        }
    }

    fn store(
        &mut self,
        mut levels: Split<'_, char>,
        message: &Arc<Message>,
        stored_at: Option<Duration>,
        totals: &mut Totals,
    ) {
        let Some(level) = levels.next() else {
            self.stored_at = stored_at;
            if let Some(previous) = self.message.replace(message.clone()) {
                totals.bytes += message.payload.len() as i64 - previous.payload.len() as i64;
            } else {
                totals.add(message);
            }
            return;
        };
        let children = self.children.get_or_insert_with(Box::default);
        let child = match children.raw_entry_mut().from_key(level) {
            RawEntryMut::Occupied(entry) => entry.into_key_value().1,
            RawEntryMut::Vacant(entry) => entry.insert(level.into(), Self::default()).1,
        };
        child.store(levels, message, stored_at, totals);
    }

    fn clear(&mut self, mut levels: Split<'_, char>, totals: &mut Totals) {
        let Some(level) = levels.next() else {
            self.clear_message(totals);
            return;
        };
        self.visit_child_mut(level, |child| {
            child.clear(levels, totals);
            true
        });
    }

    fn visit_child_mut(&mut self, level: &str, visit: impl FnOnce(&mut Self) -> bool) -> bool {
        if let Some(children) = &mut self.children
            && let RawEntryMut::Occupied(mut entry) = children.raw_entry_mut().from_key(level)
        {
            let child = entry.get_mut();
            let complete = visit(child);
            if child.is_empty() {
                entry.remove();
                self.trim_children();
            }
            complete
        } else {
            true
        }
    }

    fn is_empty(&self) -> bool {
        self.message.is_none() && self.children.is_none()
    }

    fn trim_children(&mut self) {
        if let Some(children) = &mut self.children {
            if children.is_empty() {
                self.children = None;
            } else if children.len() < children.capacity() / 4 {
                children.shrink_to_fit();
            }
        }
    }

    // retain.c: retain__search visits children in insertion order, and `#`
    // visits descendants before the parent that matched without a suffix.
    fn search(
        &self,
        mut levels: Split<'_, char>,
        include_leaf_for_hash: bool,
        visit: &mut impl FnMut(&Arc<Message>, Option<Duration>) -> bool,
    ) -> bool {
        match levels.next() {
            None => self.visit_message(visit),
            Some("#") => {
                self.children().all(|child| child.visit_tree(visit))
                    && ((!include_leaf_for_hash && self.children.is_none())
                        || self.visit_message(visit))
            }
            Some("+") => self
                .children()
                .all(|child| child.search(levels.clone(), true, visit)),
            Some(level) => self
                .child(level)
                .is_none_or(|child| child.search(levels, true, visit)),
        }
    }

    fn visit_message(
        &self,
        visit: &mut impl FnMut(&Arc<Message>, Option<Duration>) -> bool,
    ) -> bool {
        self.message
            .as_ref()
            .is_none_or(|message| visit(message, self.stored_at))
    }

    fn visit_tree(&self, visit: &mut impl FnMut(&Arc<Message>, Option<Duration>) -> bool) -> bool {
        self.visit_message(visit) && self.children().all(|child| child.visit_tree(visit))
    }

    // As in `search`, the presence of children at the start of a bare-dollar
    // wildcard determines whether this replay includes the parent itself.
    fn search_mut(
        &mut self,
        mut levels: Split<'_, char>,
        include_leaf_for_hash: bool,
        visit: &mut impl FnMut(&mut Self) -> bool,
    ) -> bool {
        match levels.next() {
            None => self.visit_message_mut(visit),
            Some("#") => {
                let include_message = include_leaf_for_hash || self.children.is_some();
                self.visit_children_mut(|child| child.visit_tree_mut(visit))
                    && (!include_message || self.visit_message_mut(visit))
            }
            Some("+") => {
                self.visit_children_mut(|child| child.search_mut(levels.clone(), true, visit))
            }
            Some(level) => {
                self.visit_child_mut(level, |child| child.search_mut(levels, true, visit))
            }
        }
    }

    fn visit_message_mut(&mut self, visit: &mut impl FnMut(&mut Self) -> bool) -> bool {
        self.message.is_none() || visit(self)
    }

    fn visit_tree_mut(&mut self, visit: &mut impl FnMut(&mut Self) -> bool) -> bool {
        self.visit_message_mut(visit)
            && self.visit_children_mut(|child| child.visit_tree_mut(visit))
    }

    fn visit_children_mut(&mut self, mut visit: impl FnMut(&mut Self) -> bool) -> bool {
        let mut complete = true;
        if let Some(children) = &mut self.children {
            children.retain_with_order(|_, child| {
                complete = complete && visit(child);
                !child.is_empty()
            });
            self.trim_children();
        }
        complete
    }

    fn initialize_age(&mut self, now: Option<Duration>) -> bool {
        let mut undated = false;
        if let Some(message) = &mut self.message
            && message.broker_expires.is_none()
        {
            if let Some(stored_at) = self.stored_at.take().or(now) {
                // A subsequent retained replay must carry the same broker deadline.
                Arc::make_mut(message).cap_age(stored_at);
            } else {
                undated = true;
            }
        }
        for child in self.children_mut() {
            undated |= child.initialize_age(now);
        }
        undated
    }

    fn prune(
        &mut self,
        totals: &mut Totals,
        expired: &mut impl FnMut(&mut Arc<Message>, &mut Option<Duration>) -> bool,
    ) {
        if let Some(children) = &mut self.children {
            children.retain_with_order(|_, child| {
                child.prune(totals, expired);
                !child.is_empty()
            });
            self.trim_children();
        }
        if self
            .message
            .as_mut()
            .is_some_and(|message| expired(message, &mut self.stored_at))
        {
            self.clear_message(totals);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BrokerConfig, ReloadableLimits, inbox::Publisher, persistence::PersistentState};
    use indexmap::IndexMap;

    fn message(topic: &str, payload: &'static [u8], expires: Option<Duration>) -> Arc<Message> {
        Arc::new(Message {
            source: Publisher {
                id: "source".into(),
                username: None,
                security: 0,
                dynamic_security: None,
                external: None,
                device_target: None,
            },
            topic: topic.into(),
            payload: bytes::Bytes::from_static(payload),
            qos: mqx_codec::QoS::AtLeastOnce,
            retain: true,
            properties: Vec::new(),
            expires,
            broker_expires: None,
        })
    }

    #[test]
    fn sibling_deletes_keep_replay_order_across_snapshot_restore() {
        let mut tree = Retained::default();
        for name in ["z", "a", "b", "c", "d", "e"] {
            tree.store(&message(name, b"initial", None), None);
        }
        for name in ["a", "c", "e"] {
            tree.store(&message(name, b"", None), None);
        }
        tree.store(&message("b", b"replaced", None), None);
        tree.store(&message("a", b"readded", None), None);
        tree.store(&message("$SYS/value", b"system", None), None);
        let bytes = rmp_serde::to_vec(&tree).unwrap();
        let restored: Retained = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!((restored.count(), restored.bytes()), (5, 35));
        assert!(restored.has_canonical_paths());
        let mut order = Vec::new();
        restored.inspect(
            "#",
            Duration::ZERO,
            false,
            None,
            |_| false,
            |m| {
                order.push((m.topic.clone(), m.payload.clone()));
                true
            },
        );
        assert_eq!(
            order,
            [
                ("z", "initial"),
                ("b", "replaced"),
                ("d", "initial"),
                ("a", "readded")
            ]
            .map(|(topic, payload)| (
                Box::from(topic),
                bytes::Bytes::from_static(payload.as_bytes())
            ))
        );
    }

    #[test]
    fn retained_cursor_orders_topics_and_tracks_removed_slots_across_restore() {
        fn page(tree: &Retained, after: &str) -> Vec<Box<str>> {
            tree.stored_after(after)
                .map(|(message, _)| message.topic.clone())
                .collect()
        }

        let mut tree = Retained::default();
        let now = Duration::from_secs(10);
        for topic in ["a/b", "a-", "z", "a", "$SYS/uptime", "$aws/reserved"] {
            tree.store(&message(topic, b"value", None), Some(now));
        }
        tree.store(&message("a-", b"replaced", None), Some(now));
        tree.store(&message("z", b"", None), None);
        assert_eq!(page(&tree, "a"), ["a-", "a/b"].map(Box::<str>::from));
        tree.store(&message("expired/sweep", b"value", Some(now)), Some(now));
        tree.store(&message("expired/replay", b"value", Some(now)), Some(now));
        tree.visit("expired/replay", now, false, None, |_| true);
        tree.expire(now, None, &mut 0, |_| false);
        assert_eq!(page(&tree, ""), ["a", "a-", "a/b"].map(Box::<str>::from));

        let bytes = rmp_serde::to_vec(&tree).unwrap();
        let restored: Retained = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(restored.visible_names, tree.visible_names);
        assert_eq!(page(&restored, "a-"), page(&tree, "a-"));
        assert_eq!(rmp_serde::to_vec(&restored).unwrap(), bytes);
    }

    #[test]
    fn retained_totals_follow_slot_lifetime() {
        let mut tree = Retained::default();
        let now = Duration::from_secs(1);
        tree.store(&message("root", b"first", None), None);
        tree.store(&message("root", b"replacement", None), None);
        let child = message("root/child", b"child", Some(now));
        tree.store(&child, None);
        tree.store(&message("swept", b"value", Some(now)), None);
        tree.store(&message("$SYS/swept", b"value", Some(now)), None);
        assert_eq!((tree.count(), tree.bytes()), (4, 26));

        let root = message("root", b"", None);
        tree.store(&root, None);
        tree.store(&root, None);
        tree.clear_existing(&message("missing/child", b"", None));
        assert_eq!((tree.count(), tree.bytes()), (3, 15));

        tree.store(&message("$SYS/cleared", b"value", None), None);
        tree.clear_existing(&message("$SYS/cleared", b"", None));
        assert_eq!((tree.count(), tree.bytes()), (3, 15));

        assert!(Arc::ptr_eq(tree.get("root/child").unwrap(), &child));
        assert!(tree.visit("root/#", now, false, None, |_| {
            panic!("expired retained message must not be replayed")
        }));
        assert!(tree.get("root/child").is_none());
        assert_eq!((tree.count(), tree.bytes()), (2, 10));

        let mut persistence_changes = 0;
        assert!(!tree.expire(now, None, &mut persistence_changes, |_| false));
        assert_eq!(persistence_changes, 1);
        assert_eq!((tree.count(), tree.bytes()), (0, 0));
        assert!(!tree.has_messages());
        assert_eq!(tree, Retained::default());
    }

    #[test]
    fn expired_paths_do_not_reserve_replay_positions_or_dollar_children() {
        let now = Duration::from_secs(1);
        for sweep in [false, true] {
            let mut tree = Retained::default();
            for (topic, expiry) in [
                ("events/first/leaf", Some(now)),
                ("events/second", None),
                ("$custom", None),
                ("$custom/child", Some(now)),
            ] {
                tree.store(&message(topic, b"retained", expiry), None);
            }
            tree.store(&message("events/missing", b"", None), None);
            if sweep {
                let mut changes = 0;
                assert!(tree.expire(now, None, &mut changes, |_| false));
                assert_eq!(changes, 2);
            } else {
                assert!(tree.visit("events/#", now, false, None, |_| true));
                assert!(tree.visit("$custom/+", now, false, None, |_| {
                    panic!("expired child replayed")
                }));
            }

            assert!(
                tree.ordinary
                    .child("events")
                    .unwrap()
                    .child("missing")
                    .is_none()
            );
            tree.store(&message("events/first/leaf", b"replacement", None), None);
            let mut replayed = Vec::new();
            let mut replay = |step: RetainedVisit<'_>| {
                let RetainedVisit::Replay(message) = step else {
                    return false;
                };
                replayed.push(message.topic.clone());
                true
            };
            assert!(tree.visit("events/#", now, false, None, &mut replay));
            assert!(tree.visit("$custom/#", now, true, None, &mut replay));
            assert_eq!(
                replayed,
                ["events/second", "events/first/leaf"].map(Box::from)
            );
        }
    }

    #[test]
    fn disabled_max_age_keeps_legacy_messagepack_shapes() {
        #[derive(Serialize)]
        struct OldLimits {
            message_size_limit: usize,
            persistent_client_expiration: Option<Duration>,
            queue_qos0_messages: bool,
            upgrade_outgoing_qos: bool,
            allow_duplicate_messages: bool,
            clientid_prefixes: Option<String>,
        }

        let limits = BrokerConfig {
            retain_max_age: None,
            ..BrokerConfig::default()
        }
        .reloadable_limits();
        let old = OldLimits {
            message_size_limit: limits.message_size_limit,
            persistent_client_expiration: limits.persistent_client_expiration,
            queue_qos0_messages: limits.queue_qos0_messages,
            upgrade_outgoing_qos: limits.upgrade_outgoing_qos,
            allow_duplicate_messages: limits.allow_duplicate_messages,
            clientid_prefixes: limits.clientid_prefixes.clone(),
        };
        let encoded = rmp_serde::to_vec(&old).unwrap();
        assert_eq!(rmp_serde::to_vec(&limits).unwrap(), encoded);
        assert_eq!(
            rmp_serde::from_slice::<ReloadableLimits>(&encoded).unwrap(),
            limits
        );

        #[derive(Default, Serialize)]
        struct OldBranch {
            children: IndexMap<Box<str>, Self>,
            message: Option<Arc<Message>>,
        }

        let message = message("retained", b"retained payload", None);
        let mut tree = Retained::default();
        tree.store(&message, None);
        let ordinary = OldBranch {
            children: IndexMap::from([(
                "retained".into(),
                OldBranch {
                    message: Some(message.clone()),
                    ..OldBranch::default()
                },
            )]),
            message: None,
        };
        let encoded = rmp_serde::to_vec(&(ordinary, OldBranch::default())).unwrap();
        assert_eq!(rmp_serde::to_vec(&tree).unwrap(), encoded);
        let restored = rmp_serde::from_slice::<Retained>(&encoded).unwrap();
        assert_eq!((restored.count(), restored.bytes()), (1, 16));
        assert_eq!(restored, tree);

        let image = PersistentState {
            messages: vec![message],
            retained: vec![0],
            ..PersistentState::default()
        };
        let encoded =
            rmp_serde::to_vec(&(&image.messages, &image.retained, &image.sessions)).unwrap();
        assert_eq!(rmp_serde::to_vec(&image).unwrap(), encoded);
        let restored: PersistentState = rmp_serde::from_slice(&encoded).unwrap();
        assert!(restored.retained_store_times.is_empty());
    }
}

mod rows;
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

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(from = "RetainedTree")]
pub(crate) struct Retained {
    ordinary: Branch,
    dollar: Branch,
    #[serde(skip)]
    totals: Totals,
    #[serde(skip)]
    visible_names: BTreeSet<Arc<str>>,
    #[serde(skip)]
    expiry: Deadlines,
    #[serde(skip)]
    pub(crate) changed: crate::state::rows::Changes<Arc<str>>,
    #[serde(skip)]
    pub(crate) last_order: u64,
}

impl PartialEq for Retained {
    fn eq(&self, other: &Self) -> bool {
        self.ordinary == other.ordinary && self.dollar == other.dollar
    }
}

impl Eq for Retained {}

// Never keep a Message here: parking its body must release the last payload
// reference. Both indexes share the name with the retained listing cursor.
#[derive(Debug, Default)]
struct Deadlines {
    mqtt: BTreeSet<(Duration, Arc<str>)>,
    broker: BTreeSet<(Duration, Arc<str>)>,
}

impl Deadlines {
    fn insert(&mut self, topic: &Arc<str>, expiry: Expiry) {
        self.broker.insert((expiry.broker, topic.clone()));
        if let Some(at) = expiry.mqtt {
            self.mqtt.insert((at, topic.clone()));
        }
    }

    fn remove(&mut self, topic: &Arc<str>, expiry: Expiry) {
        self.broker.remove(&(expiry.broker, topic.clone()));
        if let Some(at) = expiry.mqtt {
            self.mqtt.remove(&(at, topic.clone()));
        }
    }

    fn due(&self, now: Duration, max_age: Option<Duration>) -> Option<Arc<str>> {
        if let Some((at, topic)) = self.mqtt.first()
            && *at <= now
        {
            return Some(topic.clone());
        }
        // Shortening retain_max_age preserves the broker deadline order.
        let &(broker, ref topic) = self.broker.first()?;
        (Expiry { broker, mqtt: None })
            .due(now, max_age)
            .then(|| topic.clone())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Expiry {
    mqtt: Option<Duration>,
    broker: Duration,
}

impl Expiry {
    fn of(message: &Message) -> Self {
        Self {
            mqtt: message.expires,
            broker: message
                .broker_expires
                .expect("retained message has a broker deadline"),
        }
    }

    fn published_at(&self) -> Duration {
        self.broker.saturating_sub(MAX_MESSAGE_AGE)
    }

    fn due(&self, now: Duration, max_age: Option<Duration>) -> bool {
        self.mqtt.is_some_and(|at| now >= at)
            || now >= self.broker
            || max_age.is_some_and(|age| now >= self.published_at().saturating_add(age))
    }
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
        let mut summarize = |message: &Arc<Message>| {
            tree.totals.add(message);
            let topic = Arc::from(message.topic.as_ref());
            tree.expiry.insert(&topic, Expiry::of(message));
            if crate::iot::retained_topic_visible(&topic) {
                tree.visible_names.insert(topic);
            }
        };
        tree.ordinary.for_each(&mut summarize);
        tree.dollar.for_each(&mut summarize);
        tree
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Totals {
    count: i64,
    bytes: i64,
    external_sources: usize,
}

impl Totals {
    fn add(&mut self, message: &Message) {
        self.count += 1;
        self.bytes += message.payload_len() as i64;
        self.external_sources += usize::from(message.source.external.is_some());
    }

    fn remove(&mut self, message: &Message) {
        self.count -= 1;
        self.bytes -= message.payload_len() as i64;
        self.external_sources -= usize::from(message.source.external.is_some());
    }
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Branch {
    #[serde(skip)]
    order: u64,
    #[serde(with = "children")]
    children: Option<Box<ChildMap>>,
    #[cfg_attr(test, serde(with = "crate::snapshot::optional"))]
    message: Option<Arc<Message>>,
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
    pub(crate) fn for_each<'a>(&'a self, mut visit: impl FnMut(&'a Arc<Message>)) {
        self.ordinary.for_each(&mut visit);
        self.dollar.for_each(&mut visit);
    }

    pub(crate) fn stored_after(&self, cursor: &str) -> impl Iterator<Item = &Arc<Message>> + '_ {
        self.visible_names
            .range::<str, _>((Excluded(cursor), Unbounded))
            .filter_map(|topic| self.get(topic))
    }

    pub(crate) fn count(&self) -> i64 {
        self.totals.count
    }

    pub(crate) fn bytes(&self) -> i64 {
        self.totals.bytes
    }

    // An exact lookup of the stored slot, without replay or expiry handling.
    pub(crate) fn get(&self, topic: &str) -> Option<&Arc<Message>> {
        let mut branch = self.root(topic);
        for level in topic.split('/') {
            branch = branch.child(level)?;
        }
        branch.message.as_ref()
    }

    fn root(&self, topic: &str) -> &Branch {
        if topic.starts_with('$') {
            &self.dollar
        } else {
            &self.ordinary
        }
    }

    pub(crate) fn store(&mut self, message: &Arc<Message>) {
        if message.payload_len() == 0 {
            // retain.c: retain__store creates a hierarchy even for an absent
            // tombstone. Only live messages should keep a topic path here.
            self.clear_existing(message);
            return;
        }
        let topic = &message.topic;
        let root = if topic.starts_with('$') {
            &mut self.dollar
        } else {
            &mut self.ordinary
        };
        let mut sequence = (self.changed.position != 0).then_some(&mut self.last_order);
        let old = root.store(topic.split('/'), message, &mut self.totals, &mut sequence);
        let name = self
            .visible_names
            .get(topic.as_ref())
            .cloned()
            .unwrap_or_else(|| {
                let name: Arc<str> = Arc::from(topic.as_ref());
                if crate::iot::retained_topic_visible(topic) {
                    self.visible_names.insert(name.clone());
                }
                name
            });
        self.changed.mark(&name);
        let expiry = Expiry::of(message);
        if let Some(previous) = old {
            let before = Expiry::of(&previous);
            if before == expiry {
                return;
            }
            self.expiry.remove(&name, before);
        }
        self.expiry.insert(&name, expiry);
    }

    pub(crate) fn clear_existing(&mut self, message: &Arc<Message>) {
        debug_assert!(message.payload.is_empty());
        let topic = message.topic.as_ref();
        if let Some(old) = self.clear_topic(topic) {
            let name = self
                .visible_names
                .take(topic)
                .unwrap_or_else(|| Arc::from(topic));
            self.changed.mark(&name);
            self.expiry.remove(&name, Expiry::of(&old));
        }
    }

    fn clear_topic(&mut self, topic: &str) -> Option<Arc<Message>> {
        let root = if topic.starts_with('$') {
            &mut self.dollar
        } else {
            &mut self.ordinary
        };
        root.clear(topic.split('/'), &mut self.totals)
    }

    pub(crate) fn visit(
        &mut self,
        filter: &str,
        now: Duration,
        dollar_root: bool,
        max_age: Option<Duration>,
        mut visit: impl FnMut(RetainedVisit<'_>) -> bool,
    ) -> bool {
        let totals = &mut self.totals;
        let visible_names = &mut self.visible_names;
        let mut handle = |branch: &mut Branch| {
            let message = branch.message.as_mut().unwrap();
            if Self::expired(message, now, max_age) {
                let name = visible_names
                    .get(message.topic.as_ref())
                    .cloned()
                    .unwrap_or_else(|| Arc::from(message.topic.as_ref()));
                self.changed.mark(&name);
                self.expiry.remove(&name, Expiry::of(message));
                if Self::renewable(message, |id| visit(RetainedVisit::SourceExists(id))) {
                    Self::renew(message, now);
                    self.expiry.insert(&name, Expiry::of(message));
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
        self.search(filter, dollar_root, |message| {
            if !Self::expired(message, now, max_age) || Self::renewable(message, &mut source_exists)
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
        mut visit: impl FnMut(&Arc<Message>) -> bool,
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

    pub(crate) fn published_at(message: &Message) -> Duration {
        // QoS 2 release may store the retained value after the original PUBLISH.
        Expiry::of(message).published_at()
    }

    pub(crate) fn expired(message: &Message, now: Duration, max_age: Option<Duration>) -> bool {
        Expiry::of(message).due(now, max_age)
    }

    fn renewable(message: &Message, source_exists: impl FnOnce(&str) -> bool) -> bool {
        message.expires.is_none()
            && message.topic.starts_with("$SYS/")
            && (message.source.id.is_empty() || source_exists(&message.source.id))
    }

    fn renew(message: &mut Arc<Message>, now: Duration) {
        // A current system value can legitimately go unchanged for years.
        // Refresh only the retained copy: an already queued delivery keeps
        // its original deadline and never receives an unsolicited update.
        let value = Arc::make_mut(message);
        value.publication_id.invalidate();
        value.broker_expires = Some(now.saturating_add(MAX_MESSAGE_AGE));
    }

    pub(crate) fn has_messages(&self) -> bool {
        self.count() != 0
    }

    pub(crate) fn has_external_source(&self) -> bool {
        self.totals.external_sources != 0
    }

    pub(crate) fn expire(
        &mut self,
        now: Duration,
        max_age: Option<Duration>,
        persistence_changes: &mut u64,
        mut source_exists: impl FnMut(&str) -> bool,
    ) -> bool {
        let mut deferred = Vec::new();
        while let Some(topic) = self.expiry.due(now, max_age) {
            let value = self.get(&topic).expect("indexed retained topic");
            let renew = Self::renewable(value, &mut source_exists);
            let previous = Expiry::of(value);
            self.expiry.remove(&topic, previous);
            self.changed.mark(&topic);
            if renew {
                let message = self.slot_mut(&topic).unwrap();
                Self::renew(message, now);
                let expiry = Expiry::of(message);
                if expiry.due(now, max_age) {
                    // A zero age or a saturated clock must not renew the
                    // same system publication twice during one sweep.
                    deferred.push((topic, expiry));
                } else {
                    self.expiry.insert(&topic, expiry);
                }
            } else {
                *persistence_changes += u64::from(!topic.starts_with("$SYS"));
                self.visible_names.remove(&topic);
                self.clear_topic(&topic);
            }
        }
        for (topic, expiry) in deferred {
            self.expiry.insert(&topic, expiry);
        }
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

    fn for_each<'a>(&'a self, visit: &mut impl FnMut(&'a Arc<Message>)) {
        if let Some(message) = &self.message {
            visit(message);
        }
        for child in self.children() {
            child.for_each(visit);
        }
    }

    fn clear_message(&mut self, totals: &mut Totals) -> Option<Arc<Message>> {
        let message = self.message.take()?;
        totals.remove(&message);
        Some(message)
    }

    fn store(
        &mut self,
        mut levels: Split<'_, char>,
        message: &Arc<Message>,
        totals: &mut Totals,
        sequence: &mut Option<&mut u64>,
    ) -> Option<Arc<Message>> {
        let Some(level) = levels.next() else {
            let old = self.message.replace(message.clone());
            if let Some(previous) = &old {
                totals.bytes += message.payload_len() as i64 - previous.payload_len() as i64;
            } else {
                totals.add(message);
            }
            return old;
        };
        let children = self.children.get_or_insert_with(Box::default);
        let child = match children.raw_entry_mut().from_key(level) {
            RawEntryMut::Occupied(entry) => entry.into_key_value().1,
            RawEntryMut::Vacant(entry) => {
                let mut child = Self::default();
                if let Some(last) = sequence.as_deref_mut() {
                    *last += 1;
                    child.order = *last;
                }
                entry.insert(level.into(), child).1
            }
        };
        child.store(levels, message, totals, sequence)
    }

    fn clear(&mut self, mut levels: Split<'_, char>, totals: &mut Totals) -> Option<Arc<Message>> {
        let Some(level) = levels.next() else {
            return self.clear_message(totals);
        };
        let mut removed = None;
        self.visit_child_mut(level, |child| {
            removed = child.clear(levels, totals);
            true
        });
        removed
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
        visit: &mut impl FnMut(&Arc<Message>) -> bool,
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

    fn visit_message(&self, visit: &mut impl FnMut(&Arc<Message>) -> bool) -> bool {
        self.message.as_ref().is_none_or(visit)
    }

    fn visit_tree(&self, visit: &mut impl FnMut(&Arc<Message>) -> bool) -> bool {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbox::Publisher;

    fn message(topic: &str, payload: &'static [u8], expires: Option<Duration>) -> Arc<Message> {
        Arc::new(Message {
            publication_id: Default::default(),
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
            broker_expires: Some(MAX_MESSAGE_AGE),
        })
    }

    #[test]
    fn sibling_deletes_keep_replay_order_across_snapshot_restore() {
        let mut tree = Retained::default();
        for name in ["z", "a", "b", "c", "d", "e"] {
            tree.store(&message(name, b"initial", None));
        }
        for name in ["a", "c", "e"] {
            tree.store(&message(name, b"", None));
        }
        tree.store(&message("b", b"replaced", None));
        tree.store(&message("a", b"readded", None));
        tree.store(&message("$SYS/value", b"system", None));
        let bytes = rmp_serde::to_vec(&tree).unwrap();
        let restored: Retained = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!((restored.count(), restored.bytes()), (5, 35));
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
                .map(|message| message.topic.clone())
                .collect()
        }

        let mut tree = Retained::default();
        let now = Duration::from_secs(10);
        for topic in ["a/b", "a-", "z", "a", "$SYS/uptime", "$aws/reserved"] {
            tree.store(&message(topic, b"value", None));
        }
        tree.store(&message("a-", b"replaced", None));
        tree.store(&message("z", b"", None));
        assert_eq!(page(&tree, "a"), ["a-", "a/b"].map(Box::<str>::from));
        tree.store(&message("expired/sweep", b"value", Some(now)));
        tree.store(&message("expired/replay", b"value", Some(now)));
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
        tree.store(&message("root", b"first", None));
        tree.store(&message("root", b"replacement", None));
        let child = message("root/child", b"child", Some(now));
        tree.store(&child);
        tree.store(&message("swept", b"value", Some(now)));
        tree.store(&message("$SYS/swept", b"value", Some(now)));
        assert_eq!((tree.count(), tree.bytes()), (4, 26));

        let root = message("root", b"", None);
        tree.store(&root);
        tree.store(&root);
        tree.clear_existing(&message("missing/child", b"", None));
        assert_eq!((tree.count(), tree.bytes()), (3, 15));

        tree.store(&message("$SYS/cleared", b"value", None));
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
    fn sweeps_follow_overwrites_restores_and_a_shorter_retention_limit() {
        let mut tree = Retained::default();
        let mut changes = 0;
        let seconds = Duration::from_secs;
        tree.store(&message("sensor/a", b"old", Some(seconds(20))));
        tree.store(&message("sensor/b", b"next", Some(seconds(10))));
        tree.store(&message("sensor/c", b"last", None));
        assert!(tree.expire(seconds(4), None, &mut changes, |_| false));
        tree.store(&message("sensor/a", b"new", Some(seconds(5))));
        assert!(tree.expire(seconds(5), None, &mut changes, |_| false));
        assert!(tree.get("sensor/a").is_none());
        assert_eq!((tree.count(), changes), (2, 1));

        let bytes = rmp_serde::to_vec(&tree).unwrap();
        let mut tree: Retained = rmp_serde::from_slice(&bytes).unwrap();
        assert!(tree.expire(seconds(9), None, &mut changes, |_| false));
        assert_eq!((tree.count(), changes), (2, 1));
        assert!(tree.expire(seconds(10), None, &mut changes, |_| false));
        assert!(tree.get("sensor/b").is_none());
        assert_eq!((tree.count(), changes), (1, 2));
        assert!(!tree.expire(seconds(11), Some(seconds(11)), &mut changes, |_| false));
        assert_eq!((tree.count(), changes), (0, 3));
    }

    #[test]
    fn replaced_deadlines_do_not_expire_new_values_or_spin_on_a_saturated_clock() {
        let mut tree = Retained::default();
        let mut changes = 0;
        for at in 1..=1000 {
            tree.store(&message("a", b"latest", Some(Duration::from_secs(at))));
        }
        tree.store(&message("a/b", b"keep", None));
        tree.store(&message("a", b"", None));
        tree.store(&message("a", b"again", None));
        tree.store(&message("$SYS/live", b"ok", None));
        tree.expire(Duration::from_secs(1000), None, &mut changes, |_| false);
        assert_eq!(tree.get("a").unwrap().payload, b"again"[..]);
        assert_eq!(tree.count(), 3);
        let mut renewals = 0;
        tree.expire(Duration::MAX, None, &mut changes, |_| {
            renewals += 1;
            true
        });
        assert_eq!((changes, renewals, tree.count()), (2, 1, 1));
        assert!(!tree.expire(Duration::MAX, None, &mut changes, |_| false));
    }

    #[test]
    fn renewed_system_value_expires_when_its_publisher_leaves() {
        let mut tree = Retained::default();
        let mut changes = 0;
        let queued = message("$SYS/test", b"current", None);
        queued.identify(&mut 0);
        let previous = queued.projection_key().unwrap().0;
        tree.store(&queued);
        assert!(tree.expire(MAX_MESSAGE_AGE, None, &mut changes, |_| true));
        let renewed = tree.get("$SYS/test").unwrap();
        assert_ne!(renewed.projection_key().unwrap().0, previous);
        assert_eq!(queued.projection_key().unwrap().0, previous);
        assert!(queued.broker_expired(MAX_MESSAGE_AGE));
        assert!(!renewed.broker_expired(MAX_MESSAGE_AGE));
        assert!(tree.expire(MAX_MESSAGE_AGE, None, &mut changes, |_| false));
        assert!(!tree.expire(MAX_MESSAGE_AGE * 2, None, &mut changes, |_| false));
        assert_eq!(changes, 0);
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
                tree.store(&message(topic, b"retained", expiry));
            }
            tree.store(&message("events/missing", b"", None));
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
            tree.store(&message("events/first/leaf", b"replacement", None));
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
}

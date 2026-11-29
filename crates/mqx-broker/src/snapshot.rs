//! Broker snapshot message references. A MessagePack array defines a base
//! publication; a nonnegative integer refers to an earlier definition.

use std::{cell::RefCell, collections::HashMap, fmt, sync::Arc, thread::LocalKey};

use mqx_cluster::ClusterError;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{inbox::Message, state::State};

const MAGIC: &[u8] = b"MQXB\x03";

#[derive(Default)]
struct Encoder {
    next: usize,
    referenced_prefix: usize,
    shared: HashMap<*const Message, usize>,
}

struct Decoder {
    referenced_prefix: usize,
    messages: Vec<Arc<Message>>,
}

thread_local! {
    static WRITER: RefCell<Option<Encoder>> = const { RefCell::new(None) };
    static READER: RefCell<Option<Decoder>> = const { RefCell::new(None) };
}

// State serialization is synchronous and invokes no application callbacks.
// Scope the tables to this one traversal; mesh and standalone use ordinary
// self-contained messages, including after decode errors or unwinding.
fn scoped<T: 'static, R>(
    slot: &'static LocalKey<RefCell<Option<T>>>,
    value: Option<T>,
    f: impl FnOnce() -> R,
) -> R {
    struct Reset<T: 'static>(&'static LocalKey<RefCell<Option<T>>>, Option<T>);
    impl<T> Drop for Reset<T> {
        fn drop(&mut self) {
            self.0.set(self.1.take());
        }
    }
    let _reset = Reset(slot, slot.replace(value));
    f()
}

pub(crate) fn encode(state: &State) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(MAGIC);
    scoped(&WRITER, Some(Encoder::default()), || {
        rmp_serde::encode::write(&mut out, state).expect("broker state is serializable");
        // A retained-only snapshot has no references and needs no reader
        // table. Unique publications after the last reference target also
        // need not be kept in the table (sessions precede retained slots).
        let prefix = WRITER.with_borrow(|slot| slot.as_ref().unwrap().referenced_prefix);
        out.extend_from_slice(&(prefix as u64).to_be_bytes());
    });
    out
}

pub(crate) fn decode(bytes: &[u8]) -> Result<State, ClusterError> {
    let bytes = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unsupported broker snapshot format; use a matching binary or a fresh cluster data directory",
        ))?;
    let (body, trailer) = bytes
        .split_last_chunk::<8>()
        .ok_or_else(|| ClusterError::Restore("truncated broker snapshot".into()))?;
    let prefix = u64::from_be_bytes(*trailer);
    if prefix > body.len() as u64 {
        return Err(ClusterError::Restore(
            "invalid broker snapshot publication range".into(),
        ));
    }
    let table = (prefix != 0).then(|| Decoder {
        referenced_prefix: prefix as usize,
        messages: Vec::new(),
    });
    scoped(&READER, table, || rmp_serde::from_slice(body))
        .map_err(|e| ClusterError::Restore(e.to_string()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::{BrokerConfig, state::Command};

    #[test]
    fn restored_clock_rejects_an_older_snapshot_without_rewinding() {
        let mut state = State::new(Arc::new(BrokerConfig::default()));
        let before_first_tick = state.snapshot();

        let now = Duration::from_secs(123);
        state.apply(Command::AdvanceClock {
            previous: None,
            now,
        });
        let bytes = state.snapshot();
        assert!(bytes.starts_with(MAGIC));
        assert_eq!(decode(&bytes).unwrap().clock, Some(now));
        assert!(state.restore(&before_first_tick).is_err());
        assert_eq!(state.clock, Some(now));
    }
}

pub(crate) fn serialize<S: Serializer>(
    msg: &Arc<Message>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let reference = WRITER.with_borrow_mut(|slot| {
        let table = slot.as_mut()?;
        if Arc::strong_count(msg) > 1 {
            use std::collections::hash_map::Entry;
            match table.shared.entry(Arc::as_ptr(msg)) {
                Entry::Occupied(e) => {
                    let id = *e.get();
                    table.referenced_prefix = table.referenced_prefix.max(id + 1);
                    return Some(id);
                }
                Entry::Vacant(e) => {
                    e.insert(table.next);
                }
            }
        }
        // Even unshared definitions consume an ordinal: a temporary external
        // Arc must not change the bytes or the IDs of subsequent publications.
        table.next += 1;
        None
    });
    match reference {
        Some(id) => id.serialize(serializer),
        None => msg.serialize(serializer),
    }
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<Arc<Message>, D::Error> {
    if !READER.with_borrow(Option::is_some) {
        return Arc::deserialize(input);
    }
    struct Publication;
    impl<'de> de::Visitor<'de> for Publication {
        type Value = Arc<Message>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a publication or an earlier publication's index")
        }
        fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
            let msg = Arc::new(Message::deserialize(
                de::value::SeqAccessDeserializer::new(seq),
            )?);
            READER.with_borrow_mut(|slot| {
                let table = slot.as_mut().unwrap();
                if table.messages.len() < table.referenced_prefix {
                    table.messages.push(msg.clone());
                }
            });
            Ok(msg)
        }
        fn visit_u64<E: de::Error>(self, id: u64) -> Result<Self::Value, E> {
            READER.with_borrow(|slot| {
                usize::try_from(id)
                    .ok()
                    .and_then(|i| slot.as_ref()?.messages.get(i))
                    .cloned()
                    .ok_or_else(|| E::custom("invalid broker snapshot publication index"))
            })
        }
    }
    input.deserialize_any(Publication)
}

pub(crate) mod optional {
    use super::*;

    #[derive(Serialize)]
    #[serde(transparent)]
    struct Borrowed<'a>(#[serde(serialize_with = "super::serialize")] &'a Arc<Message>);

    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Owned(#[serde(deserialize_with = "super::deserialize")] Arc<Message>);

    pub(crate) fn serialize<S: Serializer>(
        msg: &Option<Arc<Message>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        msg.as_ref().map(Borrowed).serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Arc<Message>>, D::Error> {
        Ok(Option::<Owned>::deserialize(d)?.map(|msg| msg.0))
    }
}

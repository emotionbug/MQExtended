//! Sibling insertion order is visible to wildcard subscribers. A topic's
//! creation time alone cannot recover it after replacing or deleting a parent.
use super::*;
use crate::ClusterError;

impl Retained {
    pub(crate) fn ordered(&self, topic: &str) -> Option<(Vec<u64>, Arc<Message>)> {
        let mut branch = self.root(topic);
        let mut path = Vec::new();
        for level in topic.split('/') {
            branch = branch.child(level)?;
            path.push(branch.order);
        }
        Some((path, branch.message.clone()?))
    }

    // Call in lexicographic path order so that the linked maps recover their
    // original iteration order. Future writes must keep the exact saved ranks.
    pub(crate) fn load_ordered(
        &mut self,
        path: &[u64],
        message: &Arc<Message>,
    ) -> Result<(), ClusterError> {
        let invalid = || ClusterError::Restore("invalid retained topic order".into());
        if message.payload.is_empty() || path.len() != message.topic.split('/').count() {
            return Err(invalid());
        }
        self.store(message);
        let mut branch = if message.topic.starts_with('$') {
            &mut self.dollar
        } else {
            &mut self.ordinary
        };
        for (level, &order) in message.topic.split('/').zip(path) {
            branch = branch
                .children
                .as_mut()
                .and_then(|map| map.get_mut(level))
                .ok_or_else(invalid)?;
            if order == 0 || (branch.order != 0 && branch.order != order) {
                return Err(invalid());
            }
            branch.order = order;
        }
        Ok(())
    }

    pub(crate) fn track_legacy_rows(&mut self) {
        fn visit(
            branch: &mut Branch,
            last: &mut u64,
            changed: &mut crate::state::rows::Changes<Box<str>>,
        ) {
            if let Some(message) = &branch.message {
                changed.mark(&message.topic);
            }
            if let Some(children) = &mut branch.children {
                for child in children.values_mut() {
                    *last += 1;
                    child.order = *last;
                    visit(child, last, changed);
                }
            }
        }
        for root in [&mut self.ordinary, &mut self.dollar] {
            visit(root, &mut self.last_order, &mut self.changed);
        }
    }
}

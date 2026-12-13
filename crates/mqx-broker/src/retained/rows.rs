//! Sibling insertion order is visible to wildcard subscribers. A topic's
//! creation time alone cannot recover it after replacing or deleting a parent.
use super::*;
use crate::ClusterError;

impl Retained {
    pub(super) fn slot_mut(&mut self, topic: &str) -> Option<&mut Arc<Message>> {
        let mut branch = if topic.starts_with('$') {
            &mut self.dollar
        } else {
            &mut self.ordinary
        };
        for level in topic.split('/') {
            branch = branch.children.as_mut()?.get_mut(level)?;
        }
        branch.message.as_mut()
    }

    pub(crate) fn swap_body(&mut self, value: Arc<Message>) -> Option<Arc<Message>> {
        let slot = self.slot_mut(&value.topic)?;
        if slot.publication_id.value != value.publication_id.value {
            return None;
        }
        Some(std::mem::replace(slot, value))
    }

    pub(crate) fn park(&mut self, topic: &str) -> Result<(), rmp_serde::encode::Error> {
        if !topic.starts_with("$SYS/")
            && let Some(slot) = self.slot_mut(topic)
            && slot.publication_id.stored.is_none()
        {
            let key = slot.sql_key(&slot.sql_attributes()?);
            let value = Arc::make_mut(slot);
            value.publication_id.stored = Some(Box::new((key, value.payload.len())));
            value.payload = Default::default();
            value.properties = Vec::new();
        }
        Ok(())
    }
    pub(crate) fn ordered(&self, topic: &str) -> Option<(Vec<u64>, Arc<Message>)> {
        let mut branch = self.root(topic);
        let mut path = Vec::new();
        for level in topic.split('/') {
            branch = branch.child(level)?;
            path.push(branch.order);
        }
        Some((path, branch.message.clone()?))
    }

    // Load each page directly. Restore sibling iteration order after the
    // last page rather than buffering every topic and its entire path.
    pub(crate) fn load_ordered(
        &mut self,
        path: &[u64],
        message: &Arc<Message>,
    ) -> Result<(), ClusterError> {
        let invalid = || ClusterError::Restore("invalid retained topic order".into());
        if message.payload_len() == 0 || path.len() != message.topic.split('/').count() {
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

    pub(crate) fn restore_order(&mut self) {
        self.ordinary.restore_order();
        self.dollar.restore_order();
    }
}

impl Branch {
    fn restore_order(&mut self) {
        let Some(children) = self.children.as_mut() else {
            return;
        };
        if !children.values().is_sorted_by_key(|child| child.order) {
            let mut siblings: Vec<_> = children.drain().collect();
            siblings.sort_unstable_by_key(|(_, child)| child.order);
            children.extend(siblings);
        }
        for child in children.values_mut() {
            child.restore_order();
        }
    }
}

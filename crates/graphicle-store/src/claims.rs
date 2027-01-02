//! Grounded interpretation claims, their review events and the entities they link.

use crate::StoreResult;

/// One claim as stored; `data` is the claim payload as canonical JSON.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaimRow {
    pub id: String,
    pub repository_id: String,
    pub memory_id: Option<String>,
    pub state: String,
    pub data: String,
    pub source_state: String,
    pub created_at: String,
    pub updated_at: String,
}

/// One immutable event of a claim's history.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaimEvent {
    pub claim_id: String,
    pub action: String,
    pub data: String,
    pub created_at: String,
}

/// A claim's memory and state, as a replayed proposal reports it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaimRef {
    pub id: String,
    pub memory_id: Option<String>,
    pub state: String,
}

/// A proposed claim, stored as a draft bound to its draft memory.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaimDraft {
    pub id: String,
    pub memory_id: String,
    pub data: String,
    pub source_state: String,
    pub stamp: String,
}

/// An entity a claim's subject or object resolves to.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Entity {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub data: String,
}

/// The subject and object entities an approved active claim links.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaimEntities {
    pub subject: Entity,
    pub object: Entity,
}

/// The approval of a draft claim: its result memory, new state, event and entity links.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Approval {
    pub claim_id: String,
    pub memory_id: String,
    pub state: String,
    pub action: String,
    pub data: String,
    pub stamp: String,
    pub entities: Option<ClaimEntities>,
}

/// A claim's link to its subject and object entities.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EntityLink {
    pub claim_id: String,
    pub subject_id: String,
    pub object_id: String,
}

/// An entity link with the memory of the claim it belongs to.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReviewedLink {
    pub claim_id: String,
    pub subject_id: String,
    pub object_id: String,
    pub memory_id: Option<String>,
}

/// The claims of one repository and namespace (`None`: shared memory).
pub trait ClaimStore {
    /// The active claims, by id.
    fn active(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<ClaimRow>>;
    /// Every claim, oldest first.
    fn all(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<ClaimRow>>;
    /// The events of every claim, in the order they happened.
    fn events(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<ClaimEvent>>;
    /// Which of these claim ids already exist.
    fn existing(
        &self,
        repository: &str,
        namespace: Option<&str>,
        ids: &[String],
    ) -> StoreResult<Vec<ClaimRef>>;
    /// The claim a draft memory belongs to.
    fn by_memory(
        &self,
        repository: &str,
        namespace: Option<&str>,
        memory_id: &str,
    ) -> StoreResult<Option<ClaimRow>>;
    /// One active claim by id.
    fn active_by_id(
        &self,
        repository: &str,
        namespace: Option<&str>,
        id: &str,
    ) -> StoreResult<Option<ClaimRow>>;
    /// Store proposed claims as drafts.
    fn insert_drafts(
        &self,
        repository: &str,
        namespace: Option<&str>,
        drafts: &[ClaimDraft],
    ) -> StoreResult<()>;
    /// Mark a claim rejected.
    fn reject(&self, claim_id: &str, stamp: &str) -> StoreResult<()>;
    /// Retire a claim with its updated payload and record the retirement event.
    fn retire(
        &self,
        repository: &str,
        namespace: Option<&str>,
        claim_id: &str,
        data: &str,
        stamp: &str,
    ) -> StoreResult<()>;
    /// Approve a draft: update the claim, record its event and link its entities.
    fn approve(
        &self,
        repository: &str,
        namespace: Option<&str>,
        approval: &Approval,
    ) -> StoreResult<()>;
    /// The entity links of the namespace.
    fn entity_links(
        &self,
        repository: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<EntityLink>>;
    /// The entity links of the repository with their claims' memories, in claim order.
    fn reviewed_links(&self, repository: &str) -> StoreResult<Vec<ReviewedLink>>;
    /// The entities of the namespace.
    fn entities(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<Entity>>;
    /// The entities of `repository` with one of `ids`.
    fn entities_by_ids(
        &self,
        repository: &str,
        namespace: Option<&str>,
        ids: &[&str],
    ) -> StoreResult<Vec<Entity>>;
}

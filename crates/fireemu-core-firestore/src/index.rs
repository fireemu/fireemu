//! Index definitions and the production-rule index validator (spec 8.6, 8.7, 8.8).
//!
//! Soundness rule (`INV-INDEX-001`): a `UseIndex` decision always names a concrete supporting
//! index, either an explicit composite index or the automatic single-field index. Anything the
//! reference rules cannot prove servable is `MissingRequired` (Standard) or a full-scan plan
//! (Enterprise); the validator never guesses in favour of the query.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use fireemu_core_types::codec::{write_json_string, JsonControlEscape};
use fireemu_core_types::edition::{FirestoreApiMode, FirestoreEdition};
use fireemu_core_types::ids::CollectionId;

use crate::field_path::FieldPath;
use crate::query::{Direction, FieldOp, FilterExpr, OrderClause, Query, UnaryOp};
use crate::store::Aggregation;
use crate::value::Value;

/// Index field mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexFieldMode {
    /// Ascending order.
    Ascending,
    /// Descending order.
    Descending,
    /// Array contains.
    Contains,
    /// Vector index with the configured embedding dimension.
    Vector {
        /// Number of components accepted by the index.
        dimension: u32,
    },
}

impl IndexFieldMode {
    // Only ordered modes provide scalar equality keys. In particular, a vector index
    // supports FindNearest, not the equality prefix of an ordinary query or index merge.
    fn is_ordered(self) -> bool {
        matches!(self, Self::Ascending | Self::Descending)
    }

    fn json(self) -> String {
        match self {
            Self::Ascending => "\"order\": \"ASCENDING\"".to_owned(),
            Self::Descending => "\"order\": \"DESCENDING\"".to_owned(),
            Self::Contains => "\"arrayConfig\": \"CONTAINS\"".to_owned(),
            Self::Vector { dimension } => {
                format!("\"vectorConfig\": {{\"dimension\": {dimension}, \"flat\": {{}}}}")
            }
        }
    }
}

/// One field of an index.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IndexField {
    /// Field path.
    pub path: FieldPath,
    /// Mode.
    pub mode: IndexFieldMode,
}

/// Index query scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexQueryScope {
    /// Collection scope.
    Collection,
    /// Collection-group scope.
    CollectionGroup,
}

/// A composite index definition (`firestore.indexes.json` entry).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IndexDefinition {
    /// Collection group.
    pub collection_group: CollectionId,
    /// Query scope.
    pub query_scope: IndexQueryScope,
    /// Fields in order.
    pub fields: Vec<IndexField>,
}

/// Most fields a composite index may have (`FS-LIMIT-FIELDS-PER-COMPOSITE-INDEX`).
pub const MAX_COMPOSITE_INDEX_FIELDS: usize = 100;

/// Local capacity for each index configuration list, independent of billing quotas.
pub const MAX_CONFIG_INDEX_ENTRIES: usize = 8_192;

/// Configured and runtime composite indexes share one database capacity.
pub const MAX_COMPOSITE_INDEXES: usize = MAX_CONFIG_INDEX_ENTRIES;

/// Why a composite index definition is refused, whichever way it arrives: the index file,
/// or `collectionGroups/{g}/indexes.create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeShapeError {
    /// More than [`MAX_COMPOSITE_INDEX_FIELDS`] fields. The text is fireemu's own: no
    /// production answer is recorded for it (UNRECORDED).
    TooManyFields,
    /// More than one `arrayConfig: CONTAINS` field. The text is fireemu's own: no production
    /// answer is recorded for it (UNRECORDED).
    MultipleArrayFields,
    /// A single-field index, which the automatic single-field indexes already cover. The text
    /// is production's: `conformance/fs-config-lifecycle-production.json`,
    /// `fs-config/index/lifecycle/composite/steps/single-field`, 400 `INVALID_ARGUMENT`.
    NotNecessary,
}

impl fmt::Display for CompositeShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooManyFields => "FS-LIMIT-FIELDS-PER-COMPOSITE-INDEX: maximum 100 fields",
            Self::MultipleArrayFields => "a composite index may contain only one array field",
            Self::NotNecessary => {
                "this index is not necessary, configure using single field index controls"
            }
        })
    }
}

impl IndexDefinition {
    /// The limits on the shape of a composite index, which every profile applies: at most
    /// [`MAX_COMPOSITE_INDEX_FIELDS`] fields and at most one array field.
    ///
    /// # Errors
    ///
    /// The limit the definition exceeds.
    pub fn check_capacity(&self) -> Result<(), CompositeShapeError> {
        if self.fields.len() > MAX_COMPOSITE_INDEX_FIELDS {
            return Err(CompositeShapeError::TooManyFields);
        }
        if self
            .fields
            .iter()
            .filter(|field| field.mode == IndexFieldMode::Contains)
            .count()
            > 1
        {
            return Err(CompositeShapeError::MultipleArrayFields);
        }
        Ok(())
    }

    /// Whether production would refuse the definition as unnecessary: it has fewer than two
    /// fields and none of them is `__name__` or a vector field. Production deployed
    /// `(n ASC, __name__ DESC)`, `(__name__ DESC)` and a one-field vector index
    /// (`conformance/fs-query-index.indexes.json`), so those stay accepted.
    ///
    /// # Errors
    ///
    /// [`CompositeShapeError::NotNecessary`].
    pub fn check_necessary(&self) -> Result<(), CompositeShapeError> {
        let names_document = self
            .fields
            .iter()
            .any(|field| field.path.is_document_name());
        let vector = self
            .fields
            .iter()
            .any(|field| matches!(field.mode, IndexFieldMode::Vector { .. }));
        if self.fields.len() < 2 && !names_document && !vector {
            return Err(CompositeShapeError::NotNecessary);
        }
        Ok(())
    }

    /// `firestore.indexes.json` `fieldOverrides` fragment when this requirement is a
    /// single-field `COLLECTION_GROUP` exemption (one non-`__name__` ordered or array-contains
    /// field followed only by the implied `__name__` tiebreak).
    #[must_use]
    pub fn field_override_json_fragment(&self) -> Option<String> {
        if self.query_scope != IndexQueryScope::CollectionGroup {
            return None;
        }
        let first = self.fields.first()?;
        if first.path.is_document_name() || matches!(first.mode, IndexFieldMode::Vector { .. }) {
            return None;
        }
        let implied = match first.mode {
            IndexFieldMode::Descending => IndexFieldMode::Descending,
            _ => IndexFieldMode::Ascending,
        };
        let rest_is_implied_name = match &self.fields[1..] {
            [] => true,
            [name] => name.path.is_document_name() && name.mode == implied,
            _ => false,
        };
        if !rest_is_implied_name {
            return None;
        }
        // A fieldOverride replaces the built-in COLLECTION modes for that field, so preserve
        // COLLECTION ASCENDING/DESCENDING/CONTAINS alongside the needed COLLECTION_GROUP mode.
        Some(format!(
            "{{\n  \"collectionGroup\": {},\n  \"fieldPath\": {},\n  \"indexes\": [\n    {{\"queryScope\": \"COLLECTION\", \"order\": \"ASCENDING\"}},\n    {{\"queryScope\": \"COLLECTION\", \"order\": \"DESCENDING\"}},\n    {{\"queryScope\": \"COLLECTION\", \"arrayConfig\": \"CONTAINS\"}},\n    {{\"queryScope\": \"COLLECTION_GROUP\", {}}}\n  ]\n}}",
            index_json_string(self.collection_group.as_str()),
            index_json_string(&first.path.canonical()),
            first.mode.json()
        ))
    }

    /// `firestore.indexes.json` fragment: a `fieldOverrides` entry for single-field
    /// `COLLECTION_GROUP` exemptions, or a composite `indexes` entry otherwise.
    #[must_use]
    pub fn indexes_or_override_json_fragment(&self) -> String {
        self.field_override_json_fragment()
            .unwrap_or_else(|| self.indexes_json_fragment())
    }

    /// `firestore.indexes.json` fragment.
    #[must_use]
    pub fn indexes_json_fragment(&self) -> String {
        let fields: Vec<String> = self
            .fields
            .iter()
            .map(|f| {
                format!(
                    "      {{\"fieldPath\": {}, {}}}",
                    index_json_string(&f.path.canonical()),
                    f.mode.json()
                )
            })
            .collect();
        format!(
            "{{\n  \"collectionGroup\": {},\n  \"queryScope\": \"{}\",\n  \"fields\": [\n{}\n  ]\n}}",
            index_json_string(self.collection_group.as_str()),
            match self.query_scope {
                IndexQueryScope::Collection => "COLLECTION",
                IndexQueryScope::CollectionGroup => "COLLECTION_GROUP",
            },
            fields.join(",\n")
        )
    }
}

// FieldPath's backtick escaping is distinct from JSON escaping. Use the existing
// RFC 8259 codec for both user-controlled strings, retaining their exact identities.
fn index_json_string(text: &str) -> String {
    let mut output = String::with_capacity(text.len() + 2);
    write_json_string(&mut output, text, JsonControlEscape::Unicode);
    output
}

/// A single-field index exemption.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SingleFieldExemption {
    /// Collection group.
    pub collection_group: CollectionId,
    /// Field.
    pub field: FieldPath,
    /// Scope of the disabled automatic index.
    pub query_scope: IndexQueryScope,
}

type SingleFieldModes = Vec<(IndexQueryScope, IndexFieldMode)>;
const BUILTIN_MODES: &[(IndexQueryScope, IndexFieldMode)] = &[
    (IndexQueryScope::Collection, IndexFieldMode::Ascending),
    (IndexQueryScope::Collection, IndexFieldMode::Descending),
    (IndexQueryScope::Collection, IndexFieldMode::Contains),
];
type SingleFieldOverrides = BTreeMap<(String, Vec<String>), SingleFieldModes>;

/// Positions in the composite list, per collection group, in list order.
type CompositesByGroup = BTreeMap<CollectionId, Vec<usize>>;

/// The set of configured indexes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexSet {
    /// Every composite definition in the order it was added; this is what
    /// [`Self::composites`] returns and what query planning scans.
    composites: Vec<IndexDefinition>,
    /// The positions in `composites` of each collection group's definitions, ascending, so
    /// per-document accounting visits only its own group. Derived from `composites` and kept in
    /// step by every mutation, so it never changes equality.
    composites_by_group: CompositesByGroup,
    single_fields: SingleFieldOverrides,
}

impl IndexSet {
    /// Adds a composite index.
    pub fn add_composite(&mut self, index: IndexDefinition) {
        self.composites_by_group
            .entry(index.collection_group.clone())
            .or_default()
            .push(self.composites.len());
        self.composites.push(index);
    }

    /// Removes a composite index (an Admin `indexes.delete`); returns whether it was present.
    pub fn remove_composite(&mut self, index: &IndexDefinition) -> bool {
        let before = self.composites.len();
        self.composites.retain(|existing| existing != index);
        let removed = self.composites.len() != before;
        if removed {
            // Positions after the removed definitions shift, so rebuild the whole map.
            self.composites_by_group.clear();
            for (position, definition) in self.composites.iter().enumerate() {
                self.composites_by_group
                    .entry(definition.collection_group.clone())
                    .or_default()
                    .push(position);
            }
        }
        removed
    }

    /// Adds a single-field exemption.
    pub fn add_exemption(&mut self, exemption: &SingleFieldExemption) {
        let mut modes = self.single_field_modes(&exemption.collection_group, &exemption.field);
        modes.retain(|(scope, _)| *scope != exemption.query_scope);
        self.set_single_field_indexes(&exemption.collection_group, &exemption.field, modes);
    }

    /// Overrides automatic modes for a literal field, inherited by map descendants.
    pub fn set_single_field_indexes(
        &mut self,
        collection: &CollectionId,
        field: &FieldPath,
        modes: Vec<(IndexQueryScope, IndexFieldMode)>,
    ) {
        let mut unique = Vec::new();
        for mode in modes {
            if !unique.contains(&mode) {
                unique.push(mode);
            }
        }
        self.single_fields.insert(
            (collection.as_str().to_owned(), field.segments().to_vec()),
            unique,
        );
    }

    /// Removes a literal field's override, so it inherits again (an Admin `fields.patch` that
    /// clears `indexConfig`); returns whether there was one.
    pub fn clear_single_field_override(
        &mut self,
        collection: &CollectionId,
        field: &FieldPath,
    ) -> bool {
        self.single_fields
            .remove(&(collection.as_str().to_owned(), field.segments().to_vec()))
            .is_some()
    }

    /// Overrides defaults for every field in a collection group (the unquoted `*`).
    pub fn set_default_single_field_indexes(
        &mut self,
        collection: &CollectionId,
        modes: Vec<(IndexQueryScope, IndexFieldMode)>,
    ) {
        let mut unique = Vec::new();
        for mode in modes {
            if !unique.contains(&mode) {
                unique.push(mode);
            }
        }
        self.single_fields
            .insert((collection.as_str().to_owned(), Vec::new()), unique);
    }

    /// Effective automatic modes, after the most specific field override.
    #[must_use]
    pub fn single_field_modes(
        &self,
        collection: &CollectionId,
        field: &FieldPath,
    ) -> Vec<(IndexQueryScope, IndexFieldMode)> {
        let mut key = (collection.as_str().to_owned(), field.segments().to_vec());
        loop {
            #[cfg(test)]
            SINGLE_FIELD_LOOKUPS.with(|visits| visits.set(visits.get() + 1));
            if let Some(modes) = self.single_fields.get(&key) {
                return modes.clone();
            }
            if key.1.pop().is_none() {
                return BUILTIN_MODES.to_vec();
            }
        }
    }

    /// The override declared for exactly this field, absent when the field inherits its
    /// automatic indexes from the collection group default or from the built-in default.
    ///
    /// This is what `collectionGroups.fields.get` reports as `usesAncestorConfig`: a field
    /// with no override of its own is described by an ancestor's configuration.
    #[must_use]
    pub fn single_field_override(
        &self,
        collection: &CollectionId,
        field: &FieldPath,
    ) -> Option<&[(IndexQueryScope, IndexFieldMode)]> {
        self.single_fields
            .get(&(collection.as_str().to_owned(), field.segments().to_vec()))
            .map(Vec::as_slice)
    }

    /// The collection group's default (`*`) override, absent when it declares none.
    #[must_use]
    pub fn default_single_field_override(
        &self,
        collection: &CollectionId,
    ) -> Option<&[(IndexQueryScope, IndexFieldMode)]> {
        self.single_fields
            .get(&(collection.as_str().to_owned(), Vec::new()))
            .map(Vec::as_slice)
    }

    /// Every explicitly configured single-field override, as collection group, field
    /// segments and modes. The collection-group default (the unquoted `*`) has no segments.
    pub fn single_field_overrides(
        &self,
    ) -> impl Iterator<Item = (&str, &[String], &[(IndexQueryScope, IndexFieldMode)])> {
        self.single_fields
            .iter()
            .map(|((collection, path), modes)| {
                (collection.as_str(), path.as_slice(), modes.as_slice())
            })
    }

    /// Composite indexes.
    #[must_use]
    pub fn composites(&self) -> &[IndexDefinition] {
        &self.composites
    }

    /// The composite indexes of one collection group, in the order [`Self::composites`] lists
    /// them; other groups' definitions are not visited.
    pub(crate) fn composites_for<'a>(
        &'a self,
        collection_group: &CollectionId,
    ) -> impl Iterator<Item = &'a IndexDefinition> + 'a {
        self.composites_by_group
            .get(collection_group)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .inspect(|_| {
                #[cfg(test)]
                COMPOSITES_EXAMINED.with(|examined| examined.set(examined.get() + 1));
            })
            .map(|&position| &self.composites[position])
    }

    pub(crate) fn is_exempt(
        &self,
        collection: &CollectionId,
        field: &FieldPath,
        group: bool,
    ) -> bool {
        !self
            .single_field_modes(collection, field)
            .iter()
            .any(|(scope, _)| (*scope == IndexQueryScope::CollectionGroup) == group)
    }
}

#[cfg(test)]
thread_local! {
    /// Composite definitions the grouped selection examined, whoever asked for them.
    pub(crate) static COMPOSITES_EXAMINED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Index validation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexValidationPolicy {
    /// Production Firestore's rules, verified against a real project by conformance: a query
    /// needs a configured composite index, the automatic single-field index, or a merge of
    /// configured indexes production performs itself. Nothing is assumed.
    Production,
    /// Production's rules, except that a Standard query production would refuse for a missing
    /// composite index is served as if the index existed (`AssumedIndex`) and reported. Every
    /// query production serves, by one index or by a merge, is planned exactly as under
    /// [`Self::Production`], so nothing production serves is reported. An explicit opt-out of
    /// the strict profile (`firestore.missingIndexes: "report"`); the default there is
    /// [`Self::Production`] (owner decision of 2026-10-13).
    ProductionReport,
    /// Firebase Emulator Suite parity: every composite index a query needs is assumed to
    /// exist (`AssumedIndex`), so a project without `firestore.indexes.json` runs the same
    /// queries it runs against the Emulator. Structural validation and the Standard query
    /// limits are unchanged; it says nothing about production index conformance.
    Emulator,
}

impl IndexValidationPolicy {
    /// Whether production's rules apply (the strict profile): index merges, production's
    /// canonicalization and every other refusal only production makes. Only the emulator
    /// policy drops them; whether a missing index is refused does not change this.
    #[must_use]
    pub const fn production_rules(self) -> bool {
        !matches!(self, Self::Emulator)
    }

    /// Whether a Standard query without its composite index is served as if the index existed.
    #[must_use]
    pub const fn assumes_missing_indexes(self) -> bool {
        !matches!(self, Self::Production)
    }
}

/// Planning inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanningContext {
    /// Edition.
    pub edition: FirestoreEdition,
    /// API mode.
    pub api_mode: FirestoreApiMode,
    /// Policy.
    pub policy: IndexValidationPolicy,
}

/// Enterprise full-scan plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullScanPlan {
    /// Collection scope description.
    pub collection_scope: String,
    /// Diagnostics such as `FS_ENT_FULL_COLLECTION_SCAN`.
    pub diagnostics: Vec<&'static str>,
    /// Index that would have served the query.
    pub missing_index: IndexDefinition,
}

/// Index decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexDecision {
    /// A supporting index exists (explicit or the automatic single-field index).
    UseIndex {
        /// Supporting index.
        index: IndexDefinition,
    },
    /// Production's rules ([`IndexValidationPolicy::production_rules`]): no single index serves
    /// the query, but production merges these indexes (scalar equality filters, optionally ordered): each member serves
    /// some of the equality fields followed by the same order suffix.
    MergeIndexes {
        /// Indexes merged; together they cover every equality field.
        indexes: Vec<IndexDefinition>,
    },
    /// Enterprise: no index; scan the collection with a cost warning.
    FullScanAllowed {
        /// Plan.
        plan: FullScanPlan,
    },
    /// Standard: a required composite index is missing.
    MissingRequired {
        /// Required index.
        requirement: IndexDefinition,
    },
    /// [`IndexValidationPolicy::assumes_missing_indexes`]: the required composite index is not
    /// configured but the query is served as if it were (what the Firebase Emulator does).
    AssumedIndex {
        /// The index production would require.
        requirement: IndexDefinition,
    },
    /// Internal kindless descendant query; no collection-specific index can represent it.
    KindlessScan,
    /// The query uses an operator the validator does not model; never treated as index-free.
    Unsupported {
        /// Feature.
        feature: &'static str,
    },
}

impl fmt::Display for IndexDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UseIndex { index } => write!(f, "use index {}", describe(index)),
            Self::MergeIndexes { indexes } => {
                let parts: Vec<String> = indexes.iter().map(describe).collect();
                write!(f, "merge indexes {}", parts.join(" + "))
            }
            Self::FullScanAllowed { plan } => write!(f, "full scan of {}", plan.collection_scope),
            Self::MissingRequired { requirement } => {
                write!(f, "missing index {}", describe(requirement))
            }
            Self::AssumedIndex { requirement } => {
                write!(
                    f,
                    "assumed index {} (not configured)",
                    describe(requirement)
                )
            }
            Self::KindlessScan => write!(f, "kindless descendant scan"),
            Self::Unsupported { feature } => write!(f, "unsupported: {feature}"),
        }
    }
}

fn describe(i: &IndexDefinition) -> String {
    let parts: Vec<String> = i
        .fields
        .iter()
        .map(|f| format!("{} {:?}", f.path, f.mode))
        .collect();
    format!("({})", parts.join(", "))
}

/// Requirement derived from one DNF disjunction.
#[derive(Clone)]
struct Requirement {
    equality: Vec<FieldPath>,
    contains: Option<FieldPath>,
    order: Vec<OrderClause>,
    /// Whether an explicit order names an equality field. Production then needs one index
    /// that carries it: it merges no single-field indexes (FS-QUERY-INDEX
    /// query-limits/components#equalities-99-and-order).
    equality_ordered: bool,
}

fn requirement_for(disjunction: &[FilterExpr], effective_order: &[OrderClause]) -> Requirement {
    let mut equality: Vec<FieldPath> = Vec::new();
    let mut contains = None;
    for atom in disjunction {
        match atom {
            FilterExpr::Field {
                field,
                op: FieldOp::Equal,
                ..
            }
            | FilterExpr::Unary {
                field,
                op: UnaryOp::IsNull | UnaryOp::IsNan,
            } => {
                // `__name__` is the primary key: an equality on it is served by any index (or
                // by the key itself) and never needs a field index of its own.
                if !field.is_document_name() && !equality.contains(field) {
                    equality.push(field.clone());
                }
            }
            FilterExpr::Field {
                field,
                op: FieldOp::ArrayContains | FieldOp::ArrayContainsAny,
                ..
            } => contains = Some(field.clone()),
            _ => {}
        }
    }
    // Ordered fields: the effective order minus fields already constrained by equality.
    let equality_ordered = effective_order.iter().any(|o| equality.contains(&o.field));
    let order: Vec<OrderClause> = effective_order
        .iter()
        .filter(|o| !equality.contains(&o.field))
        .cloned()
        .collect();
    Requirement {
        equality,
        contains,
        order,
        equality_ordered,
    }
}

fn requirement_for_aggregation(
    disjunction: &[FilterExpr],
    effective_order: &[OrderClause],
    aggregations: &[Aggregation],
) -> Requirement {
    let mut requirement = requirement_for(disjunction, effective_order);
    let mut fields = BTreeSet::new();
    for aggregation in aggregations {
        match aggregation {
            Aggregation::Count { .. } => {}
            Aggregation::Sum(field) | Aggregation::Avg(field) => {
                fields.insert(field.clone());
            }
        }
    }
    for field in fields {
        if requirement.equality.contains(&field)
            || requirement.contains.as_ref() == Some(&field)
            || requirement.order.iter().any(|o| o.field == field)
        {
            continue;
        }
        let name_position = requirement
            .order
            .iter()
            .position(|o| o.field.is_document_name())
            .unwrap_or(requirement.order.len());
        requirement.order.insert(
            name_position,
            OrderClause {
                field,
                direction: Direction::Ascending,
            },
        );
    }
    requirement
}

/// The index that would serve `req` (canonical: equality fields in canonical order, then the
/// array field, then ordered fields).
fn required_index(req: &Requirement, collection: &CollectionId, group: bool) -> IndexDefinition {
    let mut fields: Vec<IndexField> = Vec::new();
    let mut eq = req.equality.clone();
    eq.sort();
    for e in eq {
        fields.push(IndexField {
            path: e,
            mode: IndexFieldMode::Ascending,
        });
    }
    if let Some(c) = &req.contains {
        fields.push(IndexField {
            path: c.clone(),
            mode: IndexFieldMode::Contains,
        });
    }
    for o in &req.order {
        fields.push(IndexField {
            path: o.field.clone(),
            mode: match o.direction {
                Direction::Ascending => IndexFieldMode::Ascending,
                Direction::Descending => IndexFieldMode::Descending,
            },
        });
    }
    IndexDefinition {
        collection_group: collection.clone(),
        query_scope: if group {
            IndexQueryScope::CollectionGroup
        } else {
            IndexQueryScope::Collection
        },
        fields,
    }
}

fn mode_for_direction(direction: Direction) -> IndexFieldMode {
    match direction {
        Direction::Ascending => IndexFieldMode::Ascending,
        Direction::Descending => IndexFieldMode::Descending,
    }
}

/// The direction the query asks of `__name__`: explicit when ordered, ascending otherwise.
fn requested_name_direction(req: &Requirement) -> Direction {
    req.order
        .iter()
        .find(|o| o.field.is_document_name())
        .map_or(Direction::Ascending, |o| o.direction)
}

fn scope_for(group: bool) -> IndexQueryScope {
    if group {
        IndexQueryScope::CollectionGroup
    } else {
        IndexQueryScope::Collection
    }
}

fn has_single_field_mode(
    set: &IndexSet,
    collection: &CollectionId,
    field: &FieldPath,
    group: bool,
    mode: IndexFieldMode,
) -> bool {
    let scope = scope_for(group);
    set.single_field_modes(collection, field)
        .iter()
        .any(|(candidate_scope, candidate)| *candidate_scope == scope && *candidate == mode)
}

/// The automatic single-field index `(field mode, __name__ name_mode)`.
fn single_field_index(
    collection: &CollectionId,
    group: bool,
    field: &FieldPath,
    mode: IndexFieldMode,
    name_mode: IndexFieldMode,
) -> IndexDefinition {
    IndexDefinition {
        collection_group: collection.clone(),
        query_scope: scope_for(group),
        fields: vec![
            IndexField {
                path: field.clone(),
                mode,
            },
            IndexField {
                path: FieldPath::document_name(),
                mode: name_mode,
            },
        ],
    }
}

/// Whether the automatic single-field indexes (or the primary key) serve `req`: at most one
/// non-`__name__` field is touched (by equality, array-contains, or ordering), it is not
/// exempt, and the index's implicit `__name__` runs in the requested direction. Each automatic index is
/// `(field ASC, __name__ ASC)`, `(field DESC, __name__ DESC)` or `(field CONTAINS, __name__
/// ASC)`; a `__name__` direction none of them provides needs a composite index. Returns the
/// concrete index that serves the query.
fn automatic_index_for(
    req: &Requirement,
    set: &IndexSet,
    collection: &CollectionId,
    group: bool,
) -> Option<IndexDefinition> {
    let mut touched: BTreeSet<FieldPath> = req.equality.iter().cloned().collect();
    if let Some(c) = &req.contains {
        touched.insert(c.clone());
    }
    for o in &req.order {
        if !o.field.is_document_name() {
            touched.insert(o.field.clone());
        }
    }
    if touched.len() > 1 {
        return None;
    }
    let name_direction = requested_name_direction(req);
    let name_mode = mode_for_direction(name_direction);
    let Some(field) = touched.into_iter().next() else {
        // Only `__name__`: the primary key serves the ascending direction. Production answers
        // a bare descending name order with FAILED_PRECONDITION until an explicit
        // `(__name__ DESC)` index exists in the query's scope (oracle, 2026-09-08), whatever
        // the single-field configuration says.
        if name_direction == Direction::Descending {
            return None;
        }
        return Some(IndexDefinition {
            collection_group: collection.clone(),
            query_scope: scope_for(group),
            fields: vec![IndexField {
                path: FieldPath::document_name(),
                mode: name_mode,
            }],
        });
    };
    if set.is_exempt(collection, &field, group) {
        return None;
    }
    let ordered = req.order.iter().find(|o| o.field == field);
    let mode = if req.contains.is_some() {
        // Array-contains together with ordering on the same field is not served (one
        // automatic index per mode). With only a `__name__` order the contains index serves
        // either name direction (no production evidence of a rejection; see the DIR-6 oracle
        // follow-up).
        if ordered.is_some() {
            return None;
        }
        IndexFieldMode::Contains
    } else if let Some(o) = ordered {
        // The implicit `__name__` of `(field ASC)` is ASC and of `(field DESC)` is DESC; the
        // opposite tie-break needs an explicit composite index.
        if o.direction != name_direction {
            return None;
        }
        mode_for_direction(o.direction)
    } else {
        // Equality only: an equality prefix serves either direction, so any enabled ordered
        // mode does; prefer the one whose `__name__` runs in the requested direction.
        [
            name_mode,
            IndexFieldMode::Ascending,
            IndexFieldMode::Descending,
        ]
        .into_iter()
        .find(|mode| has_single_field_mode(set, collection, &field, group, *mode))?
    };
    if !has_single_field_mode(set, collection, &field, group, mode) {
        return None;
    }
    Some(single_field_index(
        collection, group, &field, mode, name_mode,
    ))
}

/// Production merges indexes for a conjunction of scalar equality filters (no array filter,
/// no inequality): each member serves a subset of the equality fields followed by the same
/// order suffix, and together the members cover every equality field. Members are explicit
/// composite indexes; with nothing but `__name__` ordered, the automatic single-field indexes
/// qualify too, provided the one in the requested `__name__` direction is enabled. Returns the
/// members chosen, largest equality prefix first.
fn merged_indexes_for(
    req: &Requirement,
    set: &IndexSet,
    collection: &CollectionId,
    group: bool,
) -> Option<Vec<IndexDefinition>> {
    // Production merges scalar equalities, and an array-contains with them (FS-QUERY-INDEX
    // index-selection#equality-and-array-contains-merge), but not when an explicit order
    // names an equality field.
    let members = req.equality.len() + usize::from(req.contains.is_some());
    if members < 2 || req.equality_ordered {
        return None;
    }
    let equalities: BTreeSet<&FieldPath> = req.equality.iter().collect();
    let mut wanted = equalities.clone();
    if let Some(contains) = &req.contains {
        wanted.insert(contains);
    }
    // (equality fields served, index), composites first.
    let mut candidates: Vec<(BTreeSet<&FieldPath>, IndexDefinition)> = Vec::new();
    for index in set.composites() {
        let served: Vec<FieldPath> = index
            .fields
            .iter()
            .take_while(|f| equalities.contains(&f.path) && f.mode.is_ordered())
            .map(|f| f.path.clone())
            .collect();
        if served.is_empty() {
            continue;
        }
        let sub = Requirement {
            equality: served,
            contains: None,
            order: req.order.clone(),
            equality_ordered: false,
        };
        if composite_serves(index, &sub, collection, group) {
            let fields: BTreeSet<&FieldPath> = sub
                .equality
                .iter()
                .filter_map(|f| wanted.get(f).copied())
                .collect();
            candidates.push((fields, index.clone()));
        }
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    if req.order.iter().all(|o| o.field.is_document_name()) {
        let name_mode = mode_for_direction(requested_name_direction(req));
        let mut fields = req.equality.clone();
        fields.sort();
        for field in &fields {
            if !set.is_exempt(collection, field, group)
                && has_single_field_mode(set, collection, field, group, name_mode)
            {
                candidates.push((
                    BTreeSet::from([wanted.get(field).copied()?]),
                    single_field_index(collection, group, field, name_mode, name_mode),
                ));
            }
        }
        // The array field joins through its automatic contains index, whose `__name__` runs
        // ascending.
        if let Some(contains) = &req.contains {
            if name_mode == IndexFieldMode::Ascending
                && !set.is_exempt(collection, contains, group)
                && has_single_field_mode(set, collection, contains, group, IndexFieldMode::Contains)
            {
                candidates.push((
                    BTreeSet::from([wanted.get(contains).copied()?]),
                    single_field_index(
                        collection,
                        group,
                        contains,
                        IndexFieldMode::Contains,
                        name_mode,
                    ),
                ));
            }
        }
    }
    let mut covered: BTreeSet<&FieldPath> = BTreeSet::new();
    let mut members = Vec::new();
    for (fields, index) in candidates {
        if fields.is_subset(&covered) {
            continue;
        }
        covered.extend(fields);
        members.push(index);
    }
    (covered == wanted).then_some(members)
}

/// The canonical query's eligibility for the recorded stage-B rules. DNF expansion loses
/// distinctions such as one-element IN and the source of an equality arm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RecordedShape {
    merge: Option<RecordedMerge>,
    equality_refusal: Option<EqualityRefusal>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EqualityRefusal {
    DescendingName,
    EitherName,
    OrderedGroupComposite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordedMerge {
    Descending,
    DescendingMember,
    GroupDescendingPair,
    DescendingTriple,
    CountPair,
    SharedAscending,
    Carrier,
    CarrierOrReverseAutomatic,
    ReverseAutomatic,
    SharedArrayPath,
}

impl RecordedShape {
    fn of(query: &Query, aggregations: &[Aggregation]) -> Self {
        if query.find_nearest.is_some() {
            return Self::default();
        }
        Self {
            merge: recorded_merge_shape(query, aggregations),
            equality_refusal: recorded_equality_refusal(query, aggregations),
        }
    }
}

/// The recorded cases distinguish the canonical query's membership operator, query scope
/// and explicit ordering. An arbitrary disjunction arm with the same index requirement
/// does not inherit an override.
fn recorded_merge_shape(query: &Query, aggregations: &[Aggregation]) -> Option<RecordedMerge> {
    let count = match aggregations {
        [] => false,
        [Aggregation::Count { up_to: None }] => true,
        _ => return None,
    };
    let mut atoms = Vec::new();
    if !conjunction_atoms(query.filter.as_ref()?, &mut atoms) {
        return None;
    }
    let mut equalities = BTreeMap::new();
    let mut membership = None;
    for (field, op, value) in atoms {
        if field.is_document_name() || !ordinary_index_value(value) {
            return None;
        }
        match op {
            FieldOp::Equal => {
                if equalities
                    .insert(field, matches!(value, Value::Array(_)))
                    .is_some()
                {
                    return None;
                }
            }
            FieldOp::ArrayContains => {
                if membership.replace((field, false)).is_some() {
                    return None;
                }
            }
            FieldOp::ArrayContainsAny
                if matches!(value, Value::Array(values)
                if matches!(values.as_slice(), [value] if ordinary_index_value(value))) =>
            {
                if membership.replace((field, true)).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let explicit_name = match query.order_by.as_slice() {
        [] => None,
        [order] if order.field.is_document_name() => Some(order.direction),
        _ => return None,
    };
    let group = query.scope.all_descendants();
    let equalities_count = equalities.len();
    let Some((field, any)) = membership else {
        return (!group
            && !count
            && equalities_count == 2
            && explicit_name == Some(Direction::Ascending))
        .then_some(RecordedMerge::ReverseAutomatic);
    };
    if equalities_count == 0 {
        return None;
    }
    if let Some(is_array) = equalities.get(field) {
        if !*is_array || group || count || any {
            return None;
        }
        return match (explicit_name, equalities_count) {
            (Some(Direction::Ascending), 1 | 2) => Some(RecordedMerge::SharedAscending),
            (Some(Direction::Descending), 2) => Some(RecordedMerge::SharedArrayPath),
            _ => None,
        };
    }
    match explicit_name {
        Some(Direction::Descending) if !count => match (group, any, equalities_count) {
            (false, false, 1) => Some(RecordedMerge::DescendingMember),
            (false, false, 3) => Some(RecordedMerge::DescendingTriple),
            (true, false, 2) => Some(RecordedMerge::GroupDescendingPair),
            (false, false, _) | (true, false, 1) | (false, true, 1) => {
                Some(RecordedMerge::Descending)
            }
            _ => None,
        },
        None if !count && !any && equalities_count == 2 => {
            Some(RecordedMerge::CarrierOrReverseAutomatic)
        }
        _ if group => None,
        None if count && !any && equalities_count == 2 => Some(RecordedMerge::CountPair),
        None if any && !count && equalities_count == 2 => Some(RecordedMerge::Carrier),
        _ if count || any => None,
        Some(Direction::Ascending) if equalities_count == 1 => {
            Some(RecordedMerge::ReverseAutomatic)
        }
        _ => Some(RecordedMerge::Carrier),
    }
}

fn ordinary_index_value(value: &Value) -> bool {
    !matches!(value, Value::Null) && !matches!(value, Value::Double(d) if d.is_nan())
}

fn ordinary_equality_field(filter: &FilterExpr) -> Option<&FieldPath> {
    match filter {
        FilterExpr::Field {
            field,
            op: FieldOp::Equal,
            value,
        } if !field.is_document_name() && ordinary_index_value(value) => Some(field),
        _ => None,
    }
}

/// Plain equality admits the mirrored automatic refusal in both scopes. Observation 2b
/// also distinguishes the ordered collection read served only by a group composite.
fn recorded_equality_refusal(
    query: &Query,
    aggregations: &[Aggregation],
) -> Option<EqualityRefusal> {
    if query.filter.is_none()
        && !query.scope.all_descendants()
        && aggregations.is_empty()
        && matches!(&query.order_by[..], [field, name] if !field.field.is_document_name()
            && field.direction == Direction::Ascending && name.field.is_document_name()
            && name.direction == Direction::Descending)
    {
        return Some(EqualityRefusal::OrderedGroupComposite);
    }
    let filter = query.filter.as_ref()?;
    let name_only = query
        .order_by
        .iter()
        .all(|order| order.field.is_document_name());
    if let Some(field) = ordinary_equality_field(filter) {
        return match (aggregations, query.order_by.as_slice()) {
            ([], _) if name_only => Some(EqualityRefusal::EitherName),
            ([Aggregation::Count { up_to: None }], _) if name_only => {
                Some(EqualityRefusal::DescendingName)
            }
            ([], [order]) if order.field == *field && order.direction == Direction::Descending => {
                Some(EqualityRefusal::DescendingName)
            }
            ([], [order, name]) if order.field == *field && name.field.is_document_name() => {
                Some(EqualityRefusal::DescendingName)
            }
            _ => None,
        };
    }
    if !name_only || !aggregations.is_empty() {
        return None;
    }
    let recorded = match filter {
        FilterExpr::Field {
            field,
            op: FieldOp::In,
            value: Value::Array(values),
        } => {
            !field.is_document_name()
                && matches!(values.as_slice(), [value] if ordinary_index_value(value))
        }
        FilterExpr::Unary {
            field,
            op: UnaryOp::IsNull,
        } => !field.is_document_name(),
        FilterExpr::Or(children) => matches!(
            children.as_slice(),
            [left, right] if ordinary_equality_field(left)
                .is_some_and(|field| ordinary_equality_field(right) == Some(field))
        ),
        _ => false,
    };
    recorded.then_some(EqualityRefusal::DescendingName)
}

/// Collects the field filters of a conjunction (nested `and`s included); false for anything
/// else.
fn conjunction_atoms<'a>(
    filter: &'a FilterExpr,
    atoms: &mut Vec<(&'a FieldPath, FieldOp, &'a Value)>,
) -> bool {
    match filter {
        FilterExpr::Field { field, op, value } => {
            atoms.push((field, *op, value));
            true
        }
        FilterExpr::And(children) => children.iter().all(|c| conjunction_atoms(c, atoms)),
        FilterExpr::Unary { .. } | FilterExpr::Or(_) => false,
    }
}

/// The recorded single-field refusals cover a mismatched automatic mode (c) or a
/// collection read supported only by the group-scoped ordered composite (Q7).
fn refuses_single_equality(
    req: &Requirement,
    set: &IndexSet,
    collection: &CollectionId,
    group: bool,
    shape: RecordedShape,
    base: &IndexDefinition,
) -> bool {
    let requested = requested_name_direction(req);
    // A collection equality or unfiltered ordering cannot use just a group (field ASC, name DESC).
    if !group
        && requested == Direction::Descending
        && matches!(
            shape.equality_refusal,
            Some(EqualityRefusal::EitherName | EqualityRefusal::OrderedGroupComposite)
        )
        && matches!(&base.fields[..], [field, name] if field.mode == IndexFieldMode::Ascending
            && name.path.is_document_name() && name.mode == IndexFieldMode::Descending
            && set.is_exempt(collection, &field.path, false))
        && base.query_scope == IndexQueryScope::CollectionGroup
    {
        return set
            .composites_for(collection)
            .filter(|i| composite_serves(i, req, collection, group))
            .all(|i| i == base);
    }
    let recorded = matches!(
        (requested, shape.equality_refusal),
        (Direction::Descending, Some(_))
            | (Direction::Ascending, Some(EqualityRefusal::EitherName))
    );
    recorded
        && req.equality.len() == 1
        && req.contains.is_none()
        && req.order.iter().all(|o| o.field.is_document_name())
        && base
            .fields
            .first()
            .is_some_and(|f| f.mode != mode_for_direction(requested))
        && automatic_index_for(req, set, collection, group).as_ref() == Some(base)
        && !set
            .composites()
            .iter()
            .any(|i| composite_serves(i, req, collection, group))
}

/// What a member of a stage-B merge covers: an equality filter on a field (by an ordered index
/// field) or the array filter (by a contains index field). Only the stage-B merges cover by
/// kind; the pre-stage-B attempt covers by path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Cover {
    Equality,
    Contains,
}

enum RecordedMergeOutcome {
    NoCarrier,
    Unavailable,
    Members(Vec<IndexDefinition>),
    MembersForUnserved(Vec<IndexDefinition>),
}

struct RelevantConfiguration<'a> {
    composites: Vec<&'a IndexDefinition>,
    modes: Vec<SingleFieldModes>,
}

impl<'a> RelevantConfiguration<'a> {
    /// Compare every composite on the collection and both scopes' modes for each named field.
    fn for_fields(set: &'a IndexSet, collection: &CollectionId, fields: &[&FieldPath]) -> Self {
        let composites = set.composites_for(collection).collect();
        let modes = fields
            .iter()
            .map(|f| set.single_field_modes(collection, f))
            .collect();
        Self { composites, modes }
    }

    /// Recorded composites and mode entries are distinct. Ignore catalog insertion order
    /// while comparing each composite's scope and ordered fields exactly.
    fn matches(
        &self,
        composites: &[&IndexDefinition],
        modes: &[&[(IndexQueryScope, IndexFieldMode)]],
    ) -> bool {
        self.composites.len() == composites.len()
            && composites.iter().all(|i| self.composites.contains(i))
            && self.modes.len() == modes.len()
            && self.modes.iter().zip(modes).all(|(actual, expected)| {
                actual.len() == expected.len() && expected.iter().all(|mode| actual.contains(mode))
            })
    }
}

/// Complete an otherwise unserved recorded query. The two-equality plain query admits
/// the additional carriers from observation 2b. The count admits the two ascending carriers.
fn recorded_merge(
    req: &Requirement,
    set: &IndexSet,
    collection: &CollectionId,
    group: bool,
    case: RecordedMerge,
) -> Option<Vec<IndexDefinition>> {
    use IndexFieldMode::{Ascending, Contains, Descending};
    if matches!(
        case,
        RecordedMerge::GroupDescendingPair
            | RecordedMerge::SharedArrayPath
            | RecordedMerge::SharedAscending
            | RecordedMerge::ReverseAutomatic
    ) {
        return None;
    }
    let contains = req.contains.as_ref()?;
    if case == RecordedMerge::DescendingMember {
        let equality = &req.equality[0];
        let name = FieldPath::document_name();
        let member = single_field_index(collection, false, equality, Ascending, Descending);
        let catalog =
            RelevantConfiguration::for_fields(set, collection, &[equality, contains, &name]);
        if catalog.matches(&[&member], &[&[], BUILTIN_MODES, BUILTIN_MODES]) {
            return Some(vec![
                single_field_index(collection, false, contains, Contains, Descending),
                member,
            ]);
        }
    }
    if matches!(
        case,
        RecordedMerge::CarrierOrReverseAutomatic | RecordedMerge::CountPair
    ) {
        use IndexQueryScope::{Collection, CollectionGroup};
        let [e1, e2] = req.equality.as_slice() else {
            return None;
        };
        let carrier = |scope, field: &FieldPath, mode| IndexDefinition {
            collection_group: collection.clone(),
            query_scope: scope,
            fields: vec![
                IndexField {
                    path: field.clone(),
                    mode,
                },
                IndexField {
                    path: contains.clone(),
                    mode: Contains,
                },
            ],
        };
        let asc = carrier(Collection, e1, Ascending);
        let second = carrier(Collection, e2, Ascending);
        let catalog = RelevantConfiguration::for_fields(set, collection, &[e1, e2, contains]);
        if !group && catalog.matches(&[&asc, &second], &[&[], &[], &[]]) {
            return Some(vec![second, asc]);
        }
        if case == RecordedMerge::CarrierOrReverseAutomatic {
            let mut desc = carrier(Collection, e1, Descending);
            let group_carrier = carrier(CollectionGroup, e1, Ascending);
            let remainder = || single_field_index(collection, group, e2, Ascending, Ascending);
            let modes = [&[][..], BUILTIN_MODES, &[]];
            if !group
                && (catalog.matches(&[&asc, &desc], &modes) || catalog.matches(&[&desc], &modes))
            {
                desc.fields.push(IndexField {
                    path: FieldPath::document_name(),
                    mode: Ascending,
                });
                return Some(vec![desc, remainder()]);
            }
            if catalog.matches(
                &[&group_carrier],
                &[
                    &[],
                    &[(Collection, Ascending), (CollectionGroup, Ascending)],
                    &[],
                ],
            ) {
                return Some(vec![group_carrier, remainder()]);
            }
        }
        if group {
            return None;
        }
    }
    match recorded_merge_outcome(req, set, collection, group) {
        RecordedMergeOutcome::Members(members)
        | RecordedMergeOutcome::MembersForUnserved(members) => Some(members),
        RecordedMergeOutcome::NoCarrier | RecordedMergeOutcome::Unavailable => None,
    }
}

fn recorded_merge_outcome(
    req: &Requirement,
    set: &IndexSet,
    collection: &CollectionId,
    group: bool,
) -> RecordedMergeOutcome {
    let Some(contains) = req.contains.as_ref().filter(|_| {
        !req.equality.is_empty()
            && !req.equality_ordered
            && req.order.iter().all(|o| o.field.is_document_name())
    }) else {
        return RecordedMergeOutcome::Unavailable;
    };
    let name_direction = requested_name_direction(req);
    let name_mode = mode_for_direction(name_direction);
    let automatic = |field: &FieldPath, mode: IndexFieldMode| {
        (!set.is_exempt(collection, field, group)
            && has_single_field_mode(set, collection, field, group, mode))
        .then(|| single_field_index(collection, group, field, mode, name_mode))
    };
    let mut fields: Vec<&FieldPath> = req.equality.iter().collect();
    fields.sort();
    let wanted: BTreeSet<(Cover, &FieldPath)> = req
        .equality
        .iter()
        .map(|f| (Cover::Equality, f))
        .chain([(Cover::Contains, contains)])
        .collect();
    let complete = |first: IndexDefinition, mut covered: BTreeSet<_>| {
        let mut members = vec![first];
        for field in &fields {
            if covered.insert((Cover::Equality, *field)) {
                members.push(automatic(field, name_mode)?);
            }
        }
        (covered == wanted).then_some(members)
    };
    if name_direction == Direction::Descending {
        return automatic(contains, IndexFieldMode::Contains)
            .and_then(|member| complete(member, BTreeSet::from([(Cover::Contains, contains)])))
            .map_or(
                RecordedMergeOutcome::Unavailable,
                RecordedMergeOutcome::Members,
            );
    }
    let equalities: BTreeSet<&FieldPath> = req.equality.iter().collect();
    let mut carrier = None;
    let mut has_unqualified_carrier = false;
    for index in set
        .composites()
        .iter()
        .filter(|index| index.collection_group == *collection)
    {
        let served: Vec<&FieldPath> = index
            .fields
            .iter()
            .take_while(|f| equalities.contains(&f.path) && f.mode.is_ordered())
            .map(|f| &f.path)
            .collect();
        if served.is_empty()
            || !index
                .fields
                .get(served.len())
                .is_some_and(|f| &f.path == contains && f.mode == IndexFieldMode::Contains)
        {
            continue;
        }
        let sub = Requirement {
            equality: served.iter().map(|f| (*f).clone()).collect(),
            contains: Some(contains.clone()),
            order: req.order.clone(),
            equality_ordered: false,
        };
        // As recorded (`(a ASC, tags CONTAINS)`): collection scope and ascending prefix fields.
        if index.query_scope != IndexQueryScope::Collection
            || index.fields[..served.len()]
                .iter()
                .any(|f| f.mode != IndexFieldMode::Ascending)
            || !composite_serves(index, &sub, collection, false)
        {
            has_unqualified_carrier = true;
            continue;
        }
        // The earlier plan replacement requires a unique ascending collection carrier.
        if carrier.replace((served, index)).is_some() {
            return RecordedMergeOutcome::Unavailable;
        }
    }
    let Some((served, index)) = carrier else {
        return if has_unqualified_carrier {
            RecordedMergeOutcome::Unavailable
        } else {
            RecordedMergeOutcome::NoCarrier
        };
    };
    let covered = served
        .into_iter()
        .map(|f| (Cover::Equality, f))
        .chain([(Cover::Contains, contains)])
        .collect();
    complete(index.clone(), covered).map_or(RecordedMergeOutcome::Unavailable, |members| {
        // A unique recorded carrier may remove a refusal in this catalog. Only the
        // recorded one-carrier shape may also replace a plan that already served.
        if has_unqualified_carrier {
            RecordedMergeOutcome::MembersForUnserved(members)
        } else {
            RecordedMergeOutcome::Members(members)
        }
    })
}

/// The baseline automatic plan lists the ordered members in field order and the optional
/// contains member last. Compare exact definitions before replacing its members or order.
fn recorded_plan(
    req: &Requirement,
    set: &IndexSet,
    collection: &CollectionId,
    case: RecordedMerge,
    base: &[IndexDefinition],
) -> Option<Vec<IndexDefinition>> {
    let name_mode = mode_for_direction(requested_name_direction(req));
    let automatic = |field, mode| single_field_index(collection, false, field, mode, name_mode);
    let mut fields: Vec<_> = req.equality.iter().collect();
    fields.sort();
    let mut ordered: Vec<_> = fields
        .into_iter()
        .map(|field| automatic(field, name_mode))
        .collect();
    match case {
        RecordedMerge::SharedArrayPath | RecordedMerge::SharedAscending => {
            if req.equality.len() != 2 {
                return None;
            }
            let contains = req.contains.as_ref()?;
            if ordered != base
                || !has_single_field_mode(
                    set,
                    collection,
                    contains,
                    false,
                    IndexFieldMode::Contains,
                )
            {
                return None;
            }
            ordered.sort_by_key(|index| index.fields[0].path == *contains);
            ordered.insert(0, automatic(contains, IndexFieldMode::Contains));
        }
        RecordedMerge::ReverseAutomatic | RecordedMerge::CarrierOrReverseAutomatic => {
            if let Some(contains) = &req.contains {
                ordered.push(automatic(contains, IndexFieldMode::Contains));
            }
            if ordered != base {
                return None;
            }
            if case == RecordedMerge::CarrierOrReverseAutomatic {
                match recorded_merge_outcome(req, set, collection, false) {
                    RecordedMergeOutcome::NoCarrier => {}
                    RecordedMergeOutcome::Unavailable
                    | RecordedMergeOutcome::MembersForUnserved(_) => return None,
                    RecordedMergeOutcome::Members(members) => return Some(members),
                }
            }
            ordered.reverse();
        }
        _ => return None,
    }
    Some(ordered)
}

/// Whether composite `index` serves `req`: equality fields (any order) as a prefix, then the
/// array field, then the ordered fields with exactly matching directions, then `__name__`.
fn composite_serves(
    index: &IndexDefinition,
    req: &Requirement,
    collection: &CollectionId,
    group: bool,
) -> bool {
    composite_fields_serve(
        &index.fields,
        index.query_scope,
        &index.collection_group == collection,
        group,
        &CompositeRequirementView {
            equality: &req.equality,
            contains: req.contains.as_ref(),
            order: &req.order,
            is_document_name: FieldPath::is_document_name,
        },
        |field| (&field.path, field.mode),
        |order| (&order.field, order.direction),
    )
}

/// Borrowed structural requirement used by the production composite predicate.
/// Field identities need equality only; parsing and concrete identity representation are external.
#[doc(hidden)]
pub struct CompositeRequirementView<'a, F, O, N> {
    /// Equality identities, preserving duplicate and prefix-length semantics.
    pub equality: &'a [F],
    /// Optional array-contains identity.
    pub contains: Option<&'a F>,
    /// Ordered fields, including any explicit document-name order.
    pub order: &'a [O],
    /// Identity-only document-name accessor; the runtime uses its existing path method.
    pub is_document_name: N,
}

/// Actual production composite-serving predicate over borrowed field identities.
/// Accessors expose identity and production enums without deciding acceptance or allocating views.
#[doc(hidden)]
pub fn composite_fields_serve<F: Eq, I, O>(
    fields: &[I],
    scope: IndexQueryScope,
    collection_matches: bool,
    group: bool,
    req: &CompositeRequirementView<'_, F, O, impl Fn(&F) -> bool>,
    index_field: impl for<'a> Fn(&'a I) -> (&'a F, IndexFieldMode),
    order_field: impl for<'a> Fn(&'a O) -> (&'a F, Direction),
) -> bool {
    if !collection_matches || (scope == IndexQueryScope::Collection && group) {
        return false;
    }
    let n_eq = req.equality.len();
    if fields.len() < n_eq {
        return false;
    }
    let prefix = &fields[..n_eq];
    // Two-way membership is set equality, including the original treatment of duplicates.
    if prefix
        .iter()
        .any(|field| !req.equality.contains(index_field(field).0))
        || req
            .equality
            .iter()
            .any(|path| !prefix.iter().any(|field| index_field(field).0 == path))
        || prefix
            .iter()
            .any(|field| !index_field(field).1.is_ordered())
    {
        return false;
    }
    let mut pos = n_eq;
    if let Some(contains) = req.contains {
        match fields.get(pos).map(&index_field) {
            Some((path, IndexFieldMode::Contains)) if path == contains => pos += 1,
            _ => return false,
        }
    }
    let mut order = req
        .order
        .iter()
        .filter(|field| !(req.is_document_name)(order_field(field).0));
    let mut last_ordered = None;
    for field in fields[pos..]
        .iter()
        .filter(|field| !(req.is_document_name)(index_field(field).0))
    {
        let Some(wanted) = order.next() else {
            return false;
        };
        let (path, mode) = index_field(field);
        let (wanted_path, direction) = order_field(wanted);
        if path != wanted_path || mode != mode_for_direction(direction) {
            return false;
        }
        last_ordered = Some(mode);
    }
    if order.next().is_some() {
        return false;
    }
    let wanted_name = req
        .order
        .iter()
        .find(|field| (req.is_document_name)(order_field(field).0))
        .map_or(Direction::Ascending, |field| order_field(field).1);
    // Preserve the first explicit name, including malformed duplicate-name shapes.
    if let Some(name) = fields[pos..]
        .iter()
        .find(|field| (req.is_document_name)(index_field(field).0))
    {
        index_field(name).1 == mode_for_direction(wanted_name)
    } else if let Some(mode) = last_ordered {
        mode == mode_for_direction(wanted_name)
    } else {
        true
    }
}

/// How one DNF disjunct of a served query reads its index entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlannedScan {
    /// One index (explicit, automatic, the primary key, or a vector index).
    Index(IndexDefinition),
    /// Several indexes joined on their shared order suffix, in join order.
    Merge(Vec<IndexDefinition>),
}

/// The planner's answer for one DNF disjunct.
#[cfg_attr(test, derive(Debug, PartialEq))]
enum DisjunctDecision {
    Scan(PlannedScan),
    /// `IndexValidationPolicy::Emulator` or `ProductionReport` on Standard: served as if the
    /// index existed.
    Assumed(IndexDefinition),
    Missing(IndexDefinition),
}

/// Apply the recorded overrides to the pre-stage-B decision. Each added refusal
/// identifies the recorded catalog as well as the canonical query shape.
fn decide_disjunct(
    req: &Requirement,
    indexes: &IndexSet,
    collection: &CollectionId,
    group: bool,
    ctx: PlanningContext,
    shape: RecordedShape,
) -> DisjunctDecision {
    let base = decide_disjunct_base(req, indexes, collection, group, ctx);
    if !ctx.policy.production_rules() || ctx.edition != FirestoreEdition::Standard {
        return base;
    }
    if let DisjunctDecision::Scan(PlannedScan::Index(index)) = &base {
        if refuses_single_equality(req, indexes, collection, group, shape, index) {
            return unserved(req, collection, group, ctx);
        }
    }
    let Some(case) = shape.merge else {
        return base;
    };
    // These refusals, including the already refused neighbours, suggest the array field first.
    // Keep the original requirement and its display order for all other configurations.
    if let Some(array) = &req.contains {
        use IndexFieldMode::{Ascending, Contains, Descending};
        let missing = matches!(
            base,
            DisjunctDecision::Missing(_) | DisjunctDecision::Assumed(_)
        );
        let array_first = match (case, req.equality.as_slice()) {
            (RecordedMerge::DescendingMember, [field])
                if indexes.is_exempt(collection, field, false)
                    && indexes.is_exempt(collection, array, false) =>
            {
                matches!(base, DisjunctDecision::Scan(PlannedScan::Index(_)))
                    && indexes
                        .composites_for(collection)
                        .filter(|i| composite_serves(i, req, collection, false))
                        .all(|i| {
                            i.query_scope == IndexQueryScope::Collection && i.fields.len() == 2
                        })
            }
            (RecordedMerge::SharedAscending, fields) => {
                fields.iter().all(|field| {
                    let mut modes = indexes.single_field_modes(collection, field);
                    modes.retain(|(scope, _)| *scope == IndexQueryScope::Collection);
                    matches!(
                        (field == array, modes.as_slice()),
                        (true, [(_, Contains)]) | (false, [(_, Ascending | Descending)])
                    )
                }) && !indexes
                    .composites_for(collection)
                    .any(|i| i.fields.iter().any(|f| f.path == *array))
            }
            (RecordedMerge::ReverseAutomatic, [field]) if missing => {
                indexes.is_exempt(collection, field, false)
                    && has_single_field_mode(indexes, collection, array, false, Contains)
                    && indexes.composites().contains(&single_field_index(
                        collection, false, field, Ascending, Descending,
                    ))
            }
            (RecordedMerge::GroupDescendingPair | RecordedMerge::DescendingTriple, fields)
                if missing =>
            {
                indexes.is_exempt(collection, array, group)
                    && indexes.composites_for(collection).any(|i| {
                        let Some((member, prefix)) = i.fields.split_last() else {
                            return false;
                        };
                        i.query_scope == scope_for(group)
                            && member.path == *array
                            && member.mode == Contains
                            && prefix.len() + 1 == fields.len()
                            && prefix.iter().all(|f| {
                                f.mode == Ascending
                                    && fields.contains(&f.path)
                                    && indexes.is_exempt(collection, &f.path, group)
                            })
                            && fields.iter().any(|f| {
                                !prefix.iter().any(|p| p.path == *f)
                                    && has_single_field_mode(
                                        indexes, collection, f, group, Ascending,
                                    )
                            })
                    })
            }
            _ => false,
        };
        if array_first {
            let mut decision = unserved(req, collection, group, ctx);
            if let DisjunctDecision::Assumed(index) | DisjunctDecision::Missing(index) =
                &mut decision
            {
                index.fields[..=req.equality.len()].rotate_right(1);
            }
            return decision;
        }
    }
    let members = match &base {
        DisjunctDecision::Missing(_) | DisjunctDecision::Assumed(_) => {
            recorded_merge(req, indexes, collection, group, case)
        }
        DisjunctDecision::Scan(PlannedScan::Merge(members)) if !group => {
            recorded_plan(req, indexes, collection, case, members)
        }
        DisjunctDecision::Scan(_) => None,
    };
    match members {
        Some(members) => DisjunctDecision::Scan(PlannedScan::Merge(members)),
        None => base,
    }
}

/// The pre-stage-B (4fcd8a7a3) answer for one DNF disjunct.
fn decide_disjunct_base(
    req: &Requirement,
    indexes: &IndexSet,
    collection: &CollectionId,
    group: bool,
    ctx: PlanningContext,
) -> DisjunctDecision {
    if let Some(auto) = automatic_index_for(req, indexes, collection, group) {
        return DisjunctDecision::Scan(PlannedScan::Index(auto));
    }
    if let Some(i) = indexes
        .composites()
        .iter()
        .find(|i| composite_serves(i, req, collection, group))
    {
        return DisjunctDecision::Scan(PlannedScan::Index(i.clone()));
    }
    if let Some(members) = ctx
        .policy
        .production_rules()
        .then(|| merged_indexes_for(req, indexes, collection, group))
        .flatten()
    {
        return DisjunctDecision::Scan(PlannedScan::Merge(members));
    }
    unserved(req, collection, group, ctx)
}

/// The answer for a disjunct no index serves: assumed where the policy assumes missing
/// indexes on Standard, missing otherwise.
fn unserved(
    req: &Requirement,
    collection: &CollectionId,
    group: bool,
    ctx: PlanningContext,
) -> DisjunctDecision {
    let requirement = required_index(req, collection, group);
    if ctx.policy.assumes_missing_indexes() && ctx.edition == FirestoreEdition::Standard {
        DisjunctDecision::Assumed(requirement)
    } else {
        DisjunctDecision::Missing(requirement)
    }
}

fn missing_decision(
    ctx: PlanningContext,
    collection: &CollectionId,
    group: bool,
    requirement: IndexDefinition,
) -> IndexDecision {
    match ctx.edition {
        FirestoreEdition::Standard => IndexDecision::MissingRequired { requirement },
        FirestoreEdition::Enterprise => IndexDecision::FullScanAllowed {
            plan: FullScanPlan {
                collection_scope: format!(
                    "{}{}",
                    collection.as_str(),
                    if group { " (collection group)" } else { "" }
                ),
                diagnostics: vec!["FS_ENT_FULL_COLLECTION_SCAN"],
                missing_index: requirement,
            },
        },
    }
}

fn decide_with_requirements(
    query: &Query,
    indexes: &IndexSet,
    ctx: PlanningContext,
    shape: RecordedShape,
    mut requirement_for_query: impl FnMut(&[FilterExpr], &[OrderClause]) -> Requirement,
) -> IndexDecision {
    let Some(collection) = query.scope.collection_id() else {
        return IndexDecision::KindlessScan;
    };
    let group = query.scope.all_descendants();
    let effective_order = query.effective_order_by();
    let mut chosen: Option<IndexDefinition> = None;
    let mut merged: Option<Vec<IndexDefinition>> = None;
    let mut assumed: Option<IndexDefinition> = None;
    for disjunction in query.dnf() {
        let req = requirement_for_query(&disjunction, &effective_order);
        match decide_disjunct(&req, indexes, collection, group, ctx, shape) {
            DisjunctDecision::Scan(PlannedScan::Index(index)) => {
                chosen.get_or_insert(index);
            }
            DisjunctDecision::Scan(PlannedScan::Merge(members)) => {
                merged.get_or_insert(members);
            }
            DisjunctDecision::Assumed(requirement) => {
                assumed.get_or_insert(requirement);
            }
            DisjunctDecision::Missing(requirement) => {
                return missing_decision(ctx, collection, group, requirement);
            }
        }
    }
    if let Some(requirement) = assumed {
        return IndexDecision::AssumedIndex { requirement };
    }
    if let Some(indexes) = merged {
        return IndexDecision::MergeIndexes { indexes };
    }
    match chosen {
        Some(index) => IndexDecision::UseIndex { index },
        None => IndexDecision::Unsupported {
            feature: "empty query plan",
        },
    }
}

fn required_vector_index(
    disjunction: &[FilterExpr],
    explicit_order: &[OrderClause],
    find_nearest: &crate::query::FindNearest,
    collection: &CollectionId,
    group: bool,
) -> IndexDefinition {
    let req = requirement_for(disjunction, explicit_order);
    let mut fields = Vec::new();
    let mut equality = req.equality;
    equality.sort();
    for field in equality {
        if field != find_nearest.vector_field {
            fields.push(IndexField {
                path: field,
                mode: IndexFieldMode::Ascending,
            });
        }
    }
    if let Some(field) = req.contains {
        if field != find_nearest.vector_field {
            fields.push(IndexField {
                path: field,
                mode: IndexFieldMode::Contains,
            });
        }
    }
    for order in req.order {
        if !order.field.is_document_name() && order.field != find_nearest.vector_field {
            fields.push(IndexField {
                path: order.field,
                mode: mode_for_direction(order.direction),
            });
        }
    }
    fields.push(IndexField {
        path: find_nearest.vector_field.clone(),
        mode: IndexFieldMode::Vector {
            dimension: u32::try_from(find_nearest.query_vector.len())
                .expect("validated vector dimension fits u32"),
        },
    });
    IndexDefinition {
        collection_group: collection.clone(),
        query_scope: scope_for(group),
        fields,
    }
}

fn vector_index_serves(index: &IndexDefinition, required: &IndexDefinition) -> bool {
    index.collection_group == required.collection_group
        && index.query_scope == required.query_scope
        && index.fields == required.fields
}

fn decide_nearest_disjunct(
    disjunction: &[FilterExpr],
    explicit_order: &[OrderClause],
    find_nearest: &crate::query::FindNearest,
    indexes: &IndexSet,
    collection: &CollectionId,
    group: bool,
    ctx: PlanningContext,
) -> DisjunctDecision {
    let required =
        required_vector_index(disjunction, explicit_order, find_nearest, collection, group);
    if required.fields.len() == 1
        && matches!(required.fields[0].mode, IndexFieldMode::Vector { .. })
        && has_single_field_mode(
            indexes,
            collection,
            &required.fields[0].path,
            group,
            required.fields[0].mode,
        )
    {
        return DisjunctDecision::Scan(PlannedScan::Index(required));
    }
    if let Some(index) = indexes
        .composites()
        .iter()
        .find(|index| vector_index_serves(index, &required))
    {
        return DisjunctDecision::Scan(PlannedScan::Index(index.clone()));
    }
    if ctx.policy.assumes_missing_indexes() && ctx.edition == FirestoreEdition::Standard {
        DisjunctDecision::Assumed(required)
    } else {
        DisjunctDecision::Missing(required)
    }
}

fn decide_find_nearest(query: &Query, indexes: &IndexSet, ctx: PlanningContext) -> IndexDecision {
    let Some(collection) = query.scope.collection_id() else {
        return IndexDecision::Unsupported {
            feature: "findNearest requires a collection source",
        };
    };
    let Some(find_nearest) = query.find_nearest.as_ref() else {
        unreachable!("nearest planner requires a findNearest stage");
    };
    let group = query.scope.all_descendants();
    let explicit_order = query.effective_order_by();
    let mut chosen = None;
    let mut assumed = None;
    for disjunction in query.dnf() {
        match decide_nearest_disjunct(
            &disjunction,
            &explicit_order,
            find_nearest,
            indexes,
            collection,
            group,
            ctx,
        ) {
            DisjunctDecision::Scan(PlannedScan::Index(index)) => {
                chosen.get_or_insert(index);
            }
            DisjunctDecision::Scan(PlannedScan::Merge(_)) => {
                unreachable!("a vector search reads one index")
            }
            DisjunctDecision::Assumed(requirement) => {
                assumed.get_or_insert(requirement);
            }
            DisjunctDecision::Missing(requirement) => {
                return missing_decision(ctx, collection, group, requirement);
            }
        }
    }
    if let Some(requirement) = assumed {
        return IndexDecision::AssumedIndex { requirement };
    }
    chosen.map_or(
        IndexDecision::Unsupported {
            feature: "empty query plan",
        },
        |index| IndexDecision::UseIndex { index },
    )
}

/// Every distinct missing index of a validated canonical query, in DNF planning order.
/// This supplements diagnostics without changing the planner's first refusal. Callers apply
/// the same query and DNF limits as for [`plan_scans`] before collecting requirements.
#[must_use]
pub fn missing_requirements(
    query: &Query,
    aggregations: &[Aggregation],
    indexes: &IndexSet,
    ctx: &PlanningContext,
) -> Vec<IndexDefinition> {
    let Some(collection) = query.scope.collection_id() else {
        return Vec::new();
    };
    let group = query.scope.all_descendants();
    let query = if query.find_nearest.is_some() {
        nearest_with_aggregation_fields(query, aggregations)
    } else {
        query.clone()
    };
    let order = query.effective_order_by();
    let shape = RecordedShape::of(&query, aggregations);
    let mut missing = Vec::new();
    for disjunction in query.dnf() {
        let decision = if let Some(nearest) = &query.find_nearest {
            decide_nearest_disjunct(
                &disjunction,
                &order,
                nearest,
                indexes,
                collection,
                group,
                *ctx,
            )
        } else {
            let requirement = if aggregations.is_empty() {
                requirement_for(&disjunction, &order)
            } else {
                requirement_for_aggregation(&disjunction, &order, aggregations)
            };
            decide_disjunct(&requirement, indexes, collection, group, *ctx, shape)
        };
        if let DisjunctDecision::Missing(requirement) | DisjunctDecision::Assumed(requirement) =
            decision
        {
            if !missing.contains(&requirement) {
                missing.push(requirement);
            }
        }
    }
    missing
}

/// The index scans of each DNF disjunct of a served query, in [`Query::dnf`] order, as the
/// planner chose them (an assumed index stands for itself). `None` for a query no index
/// plan describes (kindless) or one that is not served. `aggregations` is empty for a plain
/// query; its sum and average fields join the plan as they do in
/// [`validate_aggregation_query`].
#[must_use]
pub fn plan_scans(
    query: &Query,
    aggregations: &[Aggregation],
    indexes: &IndexSet,
    ctx: &PlanningContext,
) -> Option<Vec<PlannedScan>> {
    let collection = query.scope.collection_id()?;
    let group = query.scope.all_descendants();
    let scan = |decision| match decision {
        DisjunctDecision::Scan(scan) => Some(scan),
        DisjunctDecision::Assumed(requirement) => Some(PlannedScan::Index(requirement)),
        DisjunctDecision::Missing(_) => None,
    };
    if let Some(find_nearest) = query.find_nearest.as_ref() {
        let with_fields = nearest_with_aggregation_fields(query, aggregations);
        let explicit_order = with_fields.effective_order_by();
        return with_fields
            .dnf()
            .iter()
            .map(|disjunction| {
                scan(decide_nearest_disjunct(
                    disjunction,
                    &explicit_order,
                    find_nearest,
                    indexes,
                    collection,
                    group,
                    *ctx,
                ))
            })
            .collect();
    }
    let effective_order = query.effective_order_by();
    let shape = RecordedShape::of(query, aggregations);
    query
        .dnf()
        .iter()
        .map(|disjunction| {
            let req = if aggregations.is_empty() {
                requirement_for(disjunction, &effective_order)
            } else {
                requirement_for_aggregation(disjunction, &effective_order, aggregations)
            };
            scan(decide_disjunct(
                &req, indexes, collection, group, *ctx, shape,
            ))
        })
        .collect()
}

/// A nearest-neighbour query with each sum or avg field joined as an ascending order before
/// the vector (FS-QUERY-INDEX vector/with-query-clauses#sum-over-nearest).
fn nearest_with_aggregation_fields(query: &Query, aggregations: &[Aggregation]) -> Query {
    let mut with_fields = query.clone();
    for aggregation in aggregations {
        if let Aggregation::Sum(field) | Aggregation::Avg(field) = aggregation {
            if !with_fields.order_by.iter().any(|o| &o.field == field) {
                with_fields.order_by.push(OrderClause {
                    field: field.clone(),
                    direction: Direction::Ascending,
                });
            }
        }
    }
    with_fields
}

/// Decides how a canonical query is served.
#[must_use]
pub fn decide(query: &Query, indexes: &IndexSet, ctx: &PlanningContext) -> IndexDecision {
    if query.find_nearest.is_some() {
        return decide_find_nearest(query, indexes, *ctx);
    }
    decide_with_requirements(
        query,
        indexes,
        *ctx,
        RecordedShape::of(query, &[]),
        requirement_for,
    )
}

/// Decides how a canonical aggregation query is served. `sum` and `avg` fields are added to the
/// index requirement. Callers validate and normalize aggregation ordering before planning;
/// this function does not silently repair invalid explicit ordering at the gateway boundary.
#[must_use]
pub fn validate_aggregation_query(
    query: &Query,
    aggregations: &[Aggregation],
    indexes: &IndexSet,
    ctx: &PlanningContext,
) -> IndexDecision {
    if query.find_nearest.is_some() {
        return decide_find_nearest(
            &nearest_with_aggregation_fields(query, aggregations),
            indexes,
            *ctx,
        );
    }
    let shape = RecordedShape::of(query, aggregations);
    decide_with_requirements(
        query,
        indexes,
        *ctx,
        shape,
        |disjunction, effective_order| {
            requirement_for_aggregation(disjunction, effective_order, aggregations)
        },
    )
}

#[cfg(test)]
thread_local! {
    static SINGLE_FIELD_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod performance_tests {
    use super::*;

    #[test]
    fn ancestor_lookup_work_ignores_unrelated_overrides() {
        let mut indexes = IndexSet::default();
        let collection = CollectionId::try_new("items").unwrap();
        for i in 0..1024 {
            indexes.set_single_field_indexes(
                &collection,
                &FieldPath::parse(&format!("unrelated{i}")).unwrap(),
                Vec::new(),
            );
        }
        indexes.set_single_field_indexes(
            &collection,
            &FieldPath::parse("nested").unwrap(),
            Vec::new(),
        );
        SINGLE_FIELD_LOOKUPS.with(|visits| visits.set(0));
        assert_eq!(
            indexes
                .single_field_modes(&collection, &FieldPath::parse("nested.child.leaf").unwrap()),
            Vec::new()
        );
        assert_eq!(SINGLE_FIELD_LOOKUPS.with(std::cell::Cell::get), 3);
    }
    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(128))]
        #[test]
        fn ancestor_lookup_matches_original_scan_after_catalog_changes(operations in proptest::collection::vec((0u8..4, 0usize..2, 0usize..5, proptest::bool::ANY), 0..64)) {
            let collections = [CollectionId::try_new("items").unwrap(), CollectionId::try_new("other").unwrap()];
            let fields = ["a", "a.b", "`a.b`", "a.b.c", "x"].map(|field| FieldPath::parse(field).unwrap());
            let mut indexes = IndexSet::default();
            for (op, c, f, enabled) in operations {
                let modes = if enabled { vec![(IndexQueryScope::Collection, IndexFieldMode::Ascending)] } else { Vec::new() };
                match op {
                    0 => indexes.set_default_single_field_indexes(&collections[c], modes),
                    1 | 2 => indexes.set_single_field_indexes(&collections[c], &fields[f], modes),
                    _ => { indexes.clear_single_field_override(&collections[c], &fields[f]); }
                }
                for collection in &collections {
                    for field in &fields {
                        let expected = indexes.single_fields.iter().filter(|((c, path), _)| c == collection.as_str() && field.segments().starts_with(path)).max_by_key(|((_, path), _)| path.len()).map_or_else(|| vec![(IndexQueryScope::Collection, IndexFieldMode::Ascending), (IndexQueryScope::Collection, IndexFieldMode::Descending), (IndexQueryScope::Collection, IndexFieldMode::Contains)], |(_, modes)| modes.clone());
                        proptest::prop_assert_eq!(indexes.single_field_modes(collection, field), expected);
                    }
                }
            }
        }
    }
}

/// Check the complete base answer outside the recorded guards, including the member order.
/// The emulator and Enterprise keep their base answers for every generated query.
#[cfg(test)]
mod stage_b_layer_tests {
    use super::*;
    use crate::query::QueryScope;
    use proptest::prelude::*;

    const FIELDS: [&str; 5] = ["a", "b", "tags", "e", "__name__"];
    const MODES: [IndexFieldMode; 3] = [
        IndexFieldMode::Ascending,
        IndexFieldMode::Descending,
        IndexFieldMode::Contains,
    ];

    fn path(name: &str) -> FieldPath {
        FieldPath::parse(name).unwrap()
    }

    fn atom(kind: u8, field: usize) -> FilterExpr {
        let field = path(FIELDS[field]);
        let value = if field.is_document_name() {
            Value::Reference("projects/p/databases/(default)/documents/qx/d".to_owned())
        } else {
            Value::Integer(if kind == 2 { 2 } else { 1 })
        };
        let array = Value::Array(vec![Value::Integer(1), Value::Integer(2)]);
        match kind {
            0..=2 => FilterExpr::Field {
                field,
                op: FieldOp::Equal,
                value,
            },
            10 if !field.is_document_name() => FilterExpr::Field {
                field,
                op: FieldOp::Equal,
                value: array,
            },
            3 => FilterExpr::Field {
                field,
                op: FieldOp::ArrayContains,
                value,
            },
            4 => FilterExpr::Field {
                field,
                op: FieldOp::ArrayContainsAny,
                value: array,
            },
            5 => FilterExpr::Field {
                field,
                op: FieldOp::In,
                value: array,
            },
            9 => FilterExpr::Field {
                field,
                op: FieldOp::In,
                value: Value::Array(vec![value]),
            },
            6 => FilterExpr::Unary {
                field,
                op: UnaryOp::IsNull,
            },
            7 => FilterExpr::Field {
                field,
                op: FieldOp::Equal,
                value: Value::Null,
            },
            _ => FilterExpr::Field {
                field,
                op: FieldOp::GreaterThan,
                value,
            },
        }
    }

    fn query_strategy() -> impl Strategy<Value = Query> {
        (
            proptest::collection::vec((0u8..11, 0usize..5), 0..5),
            proptest::bool::weighted(0.15),
            0usize..6,
            proptest::bool::weighted(0.2),
        )
            .prop_filter_map("canonical", |(atoms, or, order, group)| {
                let id = CollectionId::try_new("qx").unwrap();
                let mut q = Query::new(if group {
                    QueryScope::collection_group(id)
                } else {
                    QueryScope::collection(None, id)
                });
                let mut atoms: Vec<FilterExpr> =
                    atoms.into_iter().map(|(k, f)| atom(k, f)).collect();
                match atoms.len() {
                    0 => {}
                    1 => q = q.with_filter(atoms.remove(0)),
                    _ if or => q = q.with_filter(FilterExpr::Or(atoms)),
                    _ => q = q.with_filter(FilterExpr::And(atoms)),
                }
                let orders: &[(&str, Direction)] = match order {
                    0 => &[],
                    1 => &[("__name__", Direction::Ascending)],
                    2 => &[("__name__", Direction::Descending)],
                    3 => &[("e", Direction::Ascending)],
                    4 => &[("a", Direction::Descending)],
                    _ => &[
                        ("a", Direction::Ascending),
                        ("__name__", Direction::Descending),
                    ],
                };
                for (f, d) in orders {
                    q = q.with_order(OrderClause {
                        field: path(f),
                        direction: *d,
                    });
                }
                q.canonicalize().ok()
            })
    }

    fn set_strategy() -> impl Strategy<Value = IndexSet> {
        (
            proptest::collection::vec(
                (
                    proptest::collection::vec((0usize..5, 0usize..3), 1..4),
                    proptest::bool::weighted(0.2),
                ),
                0..4,
            ),
            proptest::collection::vec(
                proptest::option::weighted(
                    0.4,
                    proptest::collection::vec((any::<bool>(), 0usize..3), 0..4),
                ),
                4,
            ),
        )
            .prop_map(|(composites, overrides)| {
                let collection = CollectionId::try_new("qx").unwrap();
                let mut set = IndexSet::default();
                for (fields, group) in composites {
                    let mut seen = BTreeSet::new();
                    let fields: Vec<IndexField> = fields
                        .into_iter()
                        .filter(|(f, _)| seen.insert(*f))
                        .map(|(f, m)| IndexField {
                            path: path(FIELDS[f]),
                            mode: if f == 4 && m == 2 {
                                IndexFieldMode::Ascending
                            } else {
                                MODES[m]
                            },
                        })
                        .collect();
                    set.add_composite(IndexDefinition {
                        collection_group: collection.clone(),
                        query_scope: scope_for(group),
                        fields,
                    });
                }
                for (field, modes) in FIELDS.iter().zip(overrides) {
                    if let Some(modes) = modes {
                        let modes = modes
                            .into_iter()
                            .map(|(g, m)| (scope_for(g), MODES[m]))
                            .collect();
                        set.set_single_field_indexes(&collection, &path(field), modes);
                    }
                }
                set
            })
    }

    fn ctx_strategy() -> impl Strategy<Value = PlanningContext> {
        (0usize..3, any::<bool>()).prop_map(|(policy, enterprise)| PlanningContext {
            edition: if enterprise {
                FirestoreEdition::Enterprise
            } else {
                FirestoreEdition::Standard
            },
            api_mode: FirestoreApiMode::Native,
            policy: [
                IndexValidationPolicy::Production,
                IndexValidationPolicy::ProductionReport,
                IndexValidationPolicy::Emulator,
            ][policy],
        })
    }

    proptest! {
        #[test]
        fn one_changed_relevant_entry_preserves_the_base_or_an_independent_recorded_rule(
            edit in 0..5usize,
            pick in 0..12usize,
            mode in 0..4usize,
            at_group in any::<bool>(),
        ) {
            use IndexFieldMode::{Ascending, Contains, Descending};
            let collection = CollectionId::try_new("qx").unwrap();
            let carrier = |field, mode, group| IndexDefinition {
                collection_group: collection.clone(),
                query_scope: scope_for(group),
                fields: vec![
                    IndexField {
                        path: path(field),
                        mode,
                    },
                    IndexField {
                        path: path("tags"),
                        mode: Contains,
                    },
                ],
            };
            let asc = carrier("a", Ascending, false);
            let desc = carrier("a", Descending, false);
            let member = single_field_index(&collection, false, &path("a"), Ascending, Descending);
            let ctx = PlanningContext {
                edition: FirestoreEdition::Standard,
                api_mode: FirestoreApiMode::Native,
                policy: IndexValidationPolicy::Production,
            };
            for (row, group, count, composites) in [
                (
                    1,
                    false,
                    false,
                    vec![asc.clone(), carrier("b", Ascending, false)],
                ),
                (
                    1,
                    false,
                    true,
                    vec![asc.clone(), carrier("b", Ascending, false)],
                ),
                (4, false, false, vec![asc.clone(), desc.clone()]),
                (8, false, false, vec![member.clone()]),
                (9, true, false, vec![carrier("a", Ascending, true)]),
                (10, false, false, vec![desc.clone()]),
                (11, false, false, vec![carrier("a", Ascending, true)]),
            ] {
                let mut set = IndexSet::default();
                // Reverse the fixture order to check that it cannot select the plan order.
                for index in composites.iter().rev() {
                    set.add_composite(index.clone());
                }
                set.set_single_field_indexes(&collection, &path("a"), vec![]);
                if row != 8 {
                    set.set_single_field_indexes(&collection, &path("tags"), vec![]);
                }
                if row == 1 {
                    set.set_single_field_indexes(&collection, &path("b"), vec![]);
                } else if matches!(row, 9 | 11) {
                    set.set_single_field_indexes(
                        &collection,
                        &path("b"),
                        vec![(scope_for(true), Ascending), (scope_for(false), Ascending)],
                    );
                }
                let explicit_name = row == 8;
                let mut q = Query::new(if group {
                    QueryScope::collection_group(collection.clone())
                } else {
                    QueryScope::collection(None, collection.clone())
                });
                let mut filters = vec![atom(0, 0)];
                if !explicit_name {
                    filters.push(atom(0, 1));
                }
                filters.push(atom(3, 2));
                q = q.with_filter(FilterExpr::And(filters));
                if explicit_name {
                    q = q.with_order(OrderClause {
                        field: FieldPath::document_name(),
                        direction: Direction::Descending,
                    });
                }
                let q = q.canonicalize().unwrap();
                let req = requirement_for(&q.dnf()[0], &q.effective_order_by());
                let shape = RecordedShape::of(
                    &q,
                    if count {
                        &[Aggregation::Count { up_to: None }]
                    } else {
                        &[]
                    },
                );
                let original = decide_disjunct(&req, &set, &collection, group, ctx, shape);
                prop_assert!(matches!(
                    original,
                    DisjunctDecision::Scan(PlannedScan::Merge(_))
                ));

                for extra_scope in [IndexQueryScope::Collection, IndexQueryScope::CollectionGroup] {
                    for fields in [
                        &[("a", Ascending), ("tags", Contains), ("c", Ascending)][..],
                        &[("b", Ascending), ("tags", Contains), ("c", Ascending)],
                        &[("c", Ascending), ("d", Ascending)],
                    ] {
                        let mut changed = set.clone();
                        changed.add_composite(IndexDefinition {
                            collection_group: collection.clone(),
                            query_scope: extra_scope,
                            fields: fields.iter().map(|&(f, mode)| IndexField {
                                path: path(f),
                                mode,
                            }).collect(),
                        });
                        let base = decide_disjunct_base(&req, &changed, &collection, group, ctx);
                        let head = decide_disjunct(&req, &changed, &collection, group, ctx, shape);
                        let expected = if row == 4 {
                            // The pinned head completes this refusal with the earlier ascending carrier.
                            prop_assert!(matches!(base, DisjunctDecision::Missing(_)));
                            DisjunctDecision::Scan(PlannedScan::Merge(vec![
                                asc.clone(),
                                single_field_index(&collection, false, &path("b"), Ascending, Ascending),
                            ]))
                        } else {
                            base
                        };
                        prop_assert_eq!(head, expected, "Q{} count={} {:?} {:?}", row, count, extra_scope, fields);
                    }
                }
                let selected = &composites[pick % composites.len()];
                match edit {
                    0 => {
                        let fields = if explicit_name {
                            ["a", "tags", "__name__"]
                        } else {
                            ["a", "b", "tags"]
                        };
                        let field = path(fields[pick % fields.len()]);
                        let mut modes = set.single_field_modes(&collection, &field);
                        let entry = (
                            scope_for(at_group),
                            [
                                Ascending,
                                Descending,
                                Contains,
                                IndexFieldMode::Vector { dimension: 4 },
                            ][mode],
                        );
                        if modes.contains(&entry) {
                            modes.retain(|m| m != &entry);
                        } else {
                            modes.push(entry);
                        }
                        set.set_single_field_indexes(&collection, &field, modes);
                    }
                    1 => {
                        set.add_composite(if row == 10 && !at_group {
                            asc.clone()
                        } else {
                            required_index(&req, &collection, at_group)
                        });
                    }
                    2 => {
                        set.remove_composite(selected);
                    }
                    3 | 4 => {
                        set.remove_composite(selected);
                        let mut changed = selected.clone();
                        if edit == 3 {
                            changed.fields[0].mode = if changed.fields[0].mode == Ascending {
                                Descending
                            } else {
                                Ascending
                            };
                        } else {
                            changed.query_scope =
                                scope_for(changed.query_scope == IndexQueryScope::Collection);
                        }
                        set.add_composite(changed);
                    }
                    _ => unreachable!(),
                }
                let base = decide_disjunct_base(&req, &set, &collection, group, ctx);
                let head = decide_disjunct(&req, &set, &collection, group, ctx, shape);
                // Removing Q4's ascending carrier yields Q10; adding it to Q10 yields Q4.
                if (row == 4 && edit == 2 && selected == &asc) || (row == 10 && edit == 1 && !at_group) {
                    prop_assert_eq!(head, original);
                } else if !group && matches!(base, DisjunctDecision::Missing(_)) {
                    // Observation 2a still completes its own eligible collection reads.
                    match recorded_merge_outcome(&req, &set, &collection, false) {
                        RecordedMergeOutcome::Members(ms)
                        | RecordedMergeOutcome::MembersForUnserved(ms) => {
                            prop_assert_eq!(head, DisjunctDecision::Scan(PlannedScan::Merge(ms)));
                        }
                        _ => prop_assert_eq!(head, base),
                    }
                } else {
                    prop_assert_eq!(head, base);
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn the_head_answer_is_the_base_answer_outside_the_stage_b_guards(
            query in query_strategy(),
            set in set_strategy(),
            ctx in ctx_strategy(),
            aggregate in proptest::bool::weighted(0.1),
        ) {
            let aggregations: &[Aggregation] = if aggregate { &[Aggregation::Count { up_to: None }] } else { &[] };
            let shape = RecordedShape::of(&query, aggregations);
            let collection = query.scope.collection_id().unwrap();
            let group = query.scope.all_descendants();
            let order = query.effective_order_by();
            for disjunction in query.dnf() {
                let req = requirement_for(&disjunction, &order);
                let head = decide_disjunct(&req, &set, collection, group, ctx, shape);
                let base = decide_disjunct_base(&req, &set, collection, group, ctx);
                // Related but unrecorded carrier configurations keep their baseline
                // plan even when one qualifying carrier could have removed a refusal.
                if shape.merge == Some(RecordedMerge::CarrierOrReverseAutomatic)
                    && matches!(&base, DisjunctDecision::Scan(PlannedScan::Merge(_)))
                    && matches!(
                        recorded_merge_outcome(&req, &set, collection, group),
                        RecordedMergeOutcome::Unavailable | RecordedMergeOutcome::MembersForUnserved(_)
                    )
                {
                    prop_assert_eq!(&head, &base);
                }
                if head == base {
                    continue;
                }
                prop_assert!(ctx.policy.production_rules());
                prop_assert_eq!(ctx.edition, FirestoreEdition::Standard);
                match (&base, &head, &req.contains) {
                    (_, DisjunctDecision::Assumed(index) | DisjunctDecision::Missing(index), Some(array)) => {
                        prop_assert!(!aggregate);
                        prop_assert_eq!(query.dnf().len(), 1);
                        match shape.merge {
                            Some(RecordedMerge::DescendingMember) => {
                                prop_assert!(!group && req.equality.len() == 1);
                                prop_assert!(set.is_exempt(collection, array, false));
                                prop_assert!(set.is_exempt(collection, &req.equality[0], false));
                                prop_assert!(matches!(base, DisjunctDecision::Scan(PlannedScan::Index(_))));
                            }
                            Some(RecordedMerge::SharedAscending) => {
                                prop_assert!(!group && req.equality.contains(array));
                                prop_assert_eq!(requested_name_direction(&req), Direction::Ascending);
                            }
                            Some(RecordedMerge::GroupDescendingPair | RecordedMerge::DescendingTriple | RecordedMerge::ReverseAutomatic) => {
                                prop_assert!(matches!(base, DisjunctDecision::Missing(_) | DisjunctDecision::Assumed(_)));
                            }
                            _ => prop_assert!(false, "unrecorded array refusal"),
                        }
                        let mut suggested = required_index(&req, collection, group);
                        suggested.fields[..=req.equality.len()].rotate_right(1);
                        prop_assert_eq!(index, &suggested);
                        prop_assert_eq!(matches!(head, DisjunctDecision::Assumed(_)), ctx.policy.assumes_missing_indexes());
                    }
                    // (c): the base used an automatic index with the opposite name direction.
                    (DisjunctDecision::Scan(PlannedScan::Index(index)), _, _) => {
                        prop_assert!(refuses_single_equality(&req, &set, collection, group, shape, index));
                        if index.query_scope == IndexQueryScope::CollectionGroup && !group {
                            prop_assert!(!aggregate && req.equality.len() <= 1);
                            prop_assert_eq!(requested_name_direction(&req), Direction::Descending);
                            prop_assert!(set.is_exempt(collection, &index.fields[0].path, false));
                        } else {
                            prop_assert_eq!(req.equality.len(), 1);
                            let asc = requested_name_direction(&req) == Direction::Ascending;
                            let opposite = if asc { IndexFieldMode::Descending } else { IndexFieldMode::Ascending };
                            prop_assert_eq!(index.fields.first().map(|f| f.mode), Some(opposite));
                            prop_assert!(!asc || shape.equality_refusal == Some(EqualityRefusal::EitherName));
                        }
                        prop_assert_eq!(head, unserved(&req, collection, group, ctx));
                    }
                    // (a) or (b): a refused collection disjunct becomes a recorded merge.
                    (DisjunctDecision::Missing(_) | DisjunctDecision::Assumed(_), DisjunctDecision::Scan(PlannedScan::Merge(members)), _) => {
                        prop_assert!(matches!(shape.merge, Some(RecordedMerge::Descending
                            | RecordedMerge::DescendingMember | RecordedMerge::DescendingTriple | RecordedMerge::CountPair
                            | RecordedMerge::Carrier | RecordedMerge::CarrierOrReverseAutomatic)));
                        prop_assert_eq!(query.dnf().len(), 1);
                        prop_assert_eq!(Some(members.clone()), recorded_merge(&req, &set, collection, group, shape.merge.unwrap()));
                    }
                    (DisjunctDecision::Scan(PlannedScan::Merge(before)), DisjunctDecision::Scan(PlannedScan::Merge(after)), _) => {
                        prop_assert!(!group && !aggregate);
                        prop_assert_eq!(query.dnf().len(), 1);
                        let recorded = shape.merge.and_then(|case| recorded_plan(&req, &set, collection, case, before));
                        prop_assert_eq!(recorded.as_ref(), Some(after));
                    }
                    _ => prop_assert!(false, "{base:?} became {head:?}"),
                }
            }
        }
    }
}

#[cfg(test)]
mod normalized_core_bridge_tests {
    use super::*;
    use crate::query::QueryScope;
    use crate::value::Value;

    // Keep the full normalization and complete-decision bridge visible together.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn normalized_requirement_and_full_outcomes_match_public_planner_in_all_128_cells() {
        let collection = CollectionId::try_new("i").unwrap();
        let fields = ["a", "b", "c"].map(|name| FieldPath::from_segments([name]).unwrap());
        for mask in 0..8 {
            for group in [false, true] {
                for index_group in [false, true] {
                    for descending in [false, true] {
                        for index_descending in [false, true] {
                            let direction = if descending {
                                Direction::Descending
                            } else {
                                Direction::Ascending
                            };
                            let mut query = Query::new(if group {
                                QueryScope::collection_group(collection.clone())
                            } else {
                                QueryScope::collection(None, collection.clone())
                            });
                            query.production_refusals = true;
                            query.filter = Some(FilterExpr::And(
                                [0, 1]
                                    .map(|position| FilterExpr::Field {
                                        field: fields[position].clone(),
                                        op: FieldOp::Equal,
                                        value: Value::Integer(1),
                                    })
                                    .to_vec(),
                            ));
                            query.order_by = vec![OrderClause {
                                field: fields[2].clone(),
                                direction,
                            }];
                            let equality = vec![fields[0].clone(), fields[1].clone()];
                            let order = vec![
                                OrderClause {
                                    field: fields[2].clone(),
                                    direction,
                                },
                                OrderClause {
                                    field: FieldPath::document_name(),
                                    direction,
                                },
                            ];
                            let disjunctions = query.dnf();
                            assert_eq!(disjunctions.len(), 1);
                            let derived =
                                requirement_for(&disjunctions[0], &query.effective_order_by());
                            assert_eq!(derived.equality, equality);
                            assert_eq!(derived.contains, None);
                            assert_eq!(derived.order, order);
                            assert!(!derived.equality_ordered);
                            let mut indexes = IndexSet::default();
                            for (bit, positions) in
                                [(1, &[0, 1, 2][..]), (2, &[0, 2][..]), (4, &[1, 2][..])]
                            {
                                if mask & bit != 0 {
                                    indexes.add_composite(IndexDefinition {
                                        collection_group: collection.clone(),
                                        query_scope: scope_for(index_group),
                                        fields: positions
                                            .iter()
                                            .map(|position| IndexField {
                                                path: fields[*position].clone(),
                                                mode: if *position == 2 && index_descending {
                                                    IndexFieldMode::Descending
                                                } else {
                                                    IndexFieldMode::Ascending
                                                },
                                            })
                                            .collect(),
                                    });
                                }
                            }
                            let mapping = [
                                fields[0].clone(),
                                fields[1].clone(),
                                fields[2].clone(),
                                FieldPath::document_name(),
                            ];
                            for index in &indexes.composites {
                                composite_kernel_tests::compare_real_and_scalar(
                                    index,
                                    &derived,
                                    &collection,
                                    group,
                                    &mapping,
                                );
                            }
                            let ctx = PlanningContext {
                                edition: FirestoreEdition::Standard,
                                api_mode: FirestoreApiMode::Native,
                                policy: IndexValidationPolicy::Production,
                            };
                            let complete = match decide_disjunct(
                                &derived,
                                &indexes,
                                &collection,
                                group,
                                ctx,
                                RecordedShape::of(&query, &[]),
                            ) {
                                DisjunctDecision::Scan(PlannedScan::Index(index)) => {
                                    IndexDecision::UseIndex { index }
                                }
                                DisjunctDecision::Scan(PlannedScan::Merge(indexes)) => {
                                    IndexDecision::MergeIndexes { indexes }
                                }
                                DisjunctDecision::Missing(requirement) => {
                                    IndexDecision::MissingRequired { requirement }
                                }
                                DisjunctDecision::Assumed(_) => {
                                    panic!("Production selection must not assume an index")
                                }
                            };
                            assert_eq!(complete, decide(&query, &indexes, &ctx), "mask={mask}, group={group}, index_group={index_group}, descending={descending}, index_descending={index_descending}");
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod composite_kernel_tests {
    use super::*;
    use proptest::prelude::*;

    pub(super) fn original_composite_serves(
        index: &IndexDefinition,
        req: &Requirement,
        collection: &CollectionId,
        group: bool,
    ) -> bool {
        if &index.collection_group != collection {
            return false;
        }
        // A collection-group index serves a collection query too (FS-QUERY-INDEX
        // index-selection#group-scope-composite-for-collection); a collection index serves only
        // its collection.
        let scope_ok = match index.query_scope {
            IndexQueryScope::CollectionGroup => true,
            IndexQueryScope::Collection => !group,
        };
        if !scope_ok {
            return false;
        }
        let fields = &index.fields;
        let n_eq = req.equality.len();
        if fields.len() < n_eq {
            return false;
        }
        let prefix: BTreeSet<&FieldPath> = fields[..n_eq].iter().map(|f| &f.path).collect();
        let wanted: BTreeSet<&FieldPath> = req.equality.iter().collect();
        if prefix != wanted || fields[..n_eq].iter().any(|f| !f.mode.is_ordered()) {
            return false;
        }
        let mut pos = n_eq;
        if let Some(c) = &req.contains {
            match fields.get(pos) {
                Some(f) if &f.path == c && f.mode == IndexFieldMode::Contains => pos += 1,
                _ => return false,
            }
        }
        // Remaining ordered fields, ignoring a trailing implicit __name__ on both sides.
        let order: Vec<&OrderClause> = req
            .order
            .iter()
            .filter(|o| !o.field.is_document_name())
            .collect();
        let rest: Vec<&IndexField> = fields[pos..]
            .iter()
            .filter(|f| !f.path.is_document_name())
            .collect();
        if rest.len() != order.len() {
            return false;
        }
        for (f, o) in rest.iter().zip(order.iter()) {
            if f.path != o.field || f.mode == IndexFieldMode::Contains {
                return false;
            }
            if mode_for_direction(o.direction) != f.mode {
                return false;
            }
        }

        // An explicit `__name__` uses its own direction. Without one, Firestore derives the implicit
        // name direction from the last ordered field, or ASCENDING when this index has no ordered
        // field after its equality/contains prefix.
        if let Some(name_field) = fields[pos..].iter().find(|f| f.path.is_document_name()) {
            let wanted = req
                .order
                .iter()
                .find(|o| o.field.is_document_name())
                .map_or(Direction::Ascending, |o| o.direction);
            if name_field.mode != mode_for_direction(wanted) {
                return false;
            }
        } else if let Some(last_ordered) = rest.last() {
            let wanted = req
                .order
                .iter()
                .find(|o| o.field.is_document_name())
                .map_or(Direction::Ascending, |o| o.direction);
            if last_ordered.mode != mode_for_direction(wanted) {
                return false;
            }
        }
        true
    }

    fn path(id: u8) -> FieldPath {
        match id {
            0 => FieldPath::from_segments(["a"]).unwrap(),
            1 => FieldPath::from_segments(["b"]).unwrap(),
            2 => FieldPath::from_segments(["c"]).unwrap(),
            3 => FieldPath::document_name(),
            4 => FieldPath::from_segments(["a", "b"]).unwrap(),
            5 => FieldPath::from_segments(["a.b`c"]).unwrap(),
            _ => FieldPath::from_segments(["日本語"]).unwrap(),
        }
    }

    fn mode(id: u8) -> IndexFieldMode {
        match id {
            0 => IndexFieldMode::Ascending,
            1 => IndexFieldMode::Descending,
            2 => IndexFieldMode::Contains,
            _ => IndexFieldMode::Vector { dimension: 3 },
        }
    }

    pub(super) fn compare_real_and_scalar(
        index: &IndexDefinition,
        req: &Requirement,
        collection: &CollectionId,
        group: bool,
        mapping: &[FieldPath],
    ) -> bool {
        for (i, left) in mapping.iter().enumerate() {
            for (j, right) in mapping.iter().enumerate() {
                assert_eq!(left == right, i == j);
            }
        }
        let id = |path: &FieldPath| {
            u8::try_from(
                mapping
                    .iter()
                    .position(|candidate| candidate == path)
                    .unwrap(),
            )
            .unwrap()
        };
        let fields: Vec<_> = index
            .fields
            .iter()
            .map(|field| (id(&field.path), field.mode))
            .collect();
        let equality: Vec<_> = req.equality.iter().map(id).collect();
        let contains = req.contains.as_ref().map(id);
        let order: Vec<_> = req
            .order
            .iter()
            .map(|order| (id(&order.field), order.direction))
            .collect();
        let name = id(&FieldPath::document_name());
        let scalar = composite_fields_serve(
            &fields,
            index.query_scope,
            &index.collection_group == collection,
            group,
            &CompositeRequirementView {
                equality: &equality,
                contains: contains.as_ref(),
                order: &order,
                is_document_name: |identity: &u8| *identity == name,
            },
            |field| (&field.0, field.1),
            |field| (&field.0, field.1),
        );
        let actual = composite_serves(index, req, collection, group);
        assert_eq!(
            actual,
            original_composite_serves(index, req, collection, group)
        );
        assert_eq!(actual, scalar);
        actual
    }

    fn variant_paths(variant: &str) -> [FieldPath; 4] {
        let segments: [&[&str]; 3] = match variant {
            "ordinary" => [&["a"], &["b"], &["c"]],
            "multisegment" => [&["a", "x"], &["a", "y"], &["a", "z"]],
            "literal_dot" => [&["a.b"], &["a", "b"], &["a.b", "c"]],
            "backtick" => [&["a`x"], &["a`y"], &["a`z"]],
            "common_prefix" => [&["abc"], &["abcd"], &["abce"]],
            "unicode" => [&["猫"], &["犬"], &["鳥"]],
            other => panic!("unknown path variant: {other}"),
        };
        [
            FieldPath::from_segments(segments[0].iter().copied()).unwrap(),
            FieldPath::from_segments(segments[1].iter().copied()).unwrap(),
            FieldPath::from_segments(segments[2].iter().copied()).unwrap(),
            FieldPath::document_name(),
        ]
    }

    // Keep the structural factor-to-fixture mapping in one place for required seeds and PICT.
    #[allow(clippy::too_many_lines)]
    fn structural_case(row: &[&str]) -> bool {
        let [scope, collection_match, prefix, prefix_mode, contains, suffix, name, paths]: [&str;
            8] = row.try_into().unwrap();
        let paths = variant_paths(paths);
        let (equality, prefix): (&[usize], &[usize]) = match prefix {
            "empty" => (&[], &[]),
            "ordered" => (&[0, 1], &[0, 1]),
            "permuted" => (&[0, 1], &[1, 0]),
            "duplicate" => (&[0, 0], &[0, 0]),
            "missing" => (&[0, 1], &[0, 0]),
            "unexpected" => (&[0, 0], &[0, 1]),
            "short" => (&[0, 1, 2], &[0, 1]),
            "extra" => (&[0, 1], &[0, 1, 2]),
            other => panic!("unknown prefix: {other}"),
        };
        let prefix_mode = match prefix_mode {
            "asc" => mode(0),
            "desc" => mode(1),
            "contains" => mode(2),
            "vector" => mode(3),
            other => panic!("unknown mode: {other}"),
        };
        let mut fields: Vec<_> = prefix
            .iter()
            .map(|identity| IndexField {
                path: paths[*identity].clone(),
                mode: prefix_mode,
            })
            .collect();
        let wanted_contains = if contains == "absent" {
            None
        } else {
            Some(paths[2].clone())
        };
        match contains {
            "absent" | "missing" => {}
            "match" => fields.push(IndexField {
                path: paths[2].clone(),
                mode: IndexFieldMode::Contains,
            }),
            "wrong_path" => fields.push(IndexField {
                path: paths[0].clone(),
                mode: IndexFieldMode::Contains,
            }),
            "wrong_mode" => fields.push(IndexField {
                path: paths[2].clone(),
                mode: IndexFieldMode::Ascending,
            }),
            other => panic!("unknown contains: {other}"),
        }
        let direction = if suffix == "desc" {
            Direction::Descending
        } else {
            Direction::Ascending
        };
        let mut order = Vec::new();
        if suffix != "empty" {
            order.push(OrderClause {
                field: paths[2].clone(),
                direction,
            });
        }
        match suffix {
            "empty" | "missing" => {}
            "asc" | "desc" => fields.push(IndexField {
                path: paths[2].clone(),
                mode: mode_for_direction(direction),
            }),
            "wrong_path" => fields.push(IndexField {
                path: paths[0].clone(),
                mode: IndexFieldMode::Ascending,
            }),
            "wrong_mode" => fields.push(IndexField {
                path: paths[2].clone(),
                mode: IndexFieldMode::Vector { dimension: 3 },
            }),
            "extra" => {
                fields.push(IndexField {
                    path: paths[2].clone(),
                    mode: IndexFieldMode::Ascending,
                });
                fields.push(IndexField {
                    path: paths[1].clone(),
                    mode: IndexFieldMode::Ascending,
                });
            }
            other => panic!("unknown suffix: {other}"),
        }
        let inverse = if direction == Direction::Ascending {
            Direction::Descending
        } else {
            Direction::Ascending
        };
        if name != "default" {
            order.push(OrderClause {
                field: paths[3].clone(),
                direction: if name == "implicit_wrong" {
                    inverse
                } else {
                    direction
                },
            });
        }
        match name {
            "default" | "implicit_match" | "implicit_wrong" => {}
            "explicit_match" => fields.push(IndexField {
                path: paths[3].clone(),
                mode: mode_for_direction(direction),
            }),
            "explicit_wrong" => fields.push(IndexField {
                path: paths[3].clone(),
                mode: mode_for_direction(inverse),
            }),
            "duplicate_first_match" | "duplicate_first_wrong" => {
                let first = if name == "duplicate_first_match" {
                    direction
                } else {
                    inverse
                };
                let second = if name == "duplicate_first_match" {
                    inverse
                } else {
                    direction
                };
                for value in [first, second] {
                    fields.push(IndexField {
                        path: paths[3].clone(),
                        mode: mode_for_direction(value),
                    });
                }
            }
            other => panic!("unknown name: {other}"),
        }
        let collection = CollectionId::try_new("i").unwrap();
        let index = IndexDefinition {
            collection_group: CollectionId::try_new(if collection_match == "match" {
                "i"
            } else {
                "other"
            })
            .unwrap(),
            query_scope: if scope == "group_index" {
                IndexQueryScope::CollectionGroup
            } else {
                IndexQueryScope::Collection
            },
            fields,
        };
        let req = Requirement {
            equality: equality
                .iter()
                .map(|identity| paths[*identity].clone())
                .collect(),
            contains: wanted_contains,
            order,
            equality_ordered: false,
        };
        compare_real_and_scalar(&index, &req, &collection, scope != "collection", &paths)
    }

    #[test]
    fn structural_required_examples_preserve_name_duplicates_and_path_identity() {
        let baseline = [
            "collection",
            "match",
            "ordered",
            "asc",
            "absent",
            "asc",
            "implicit_match",
            "ordinary",
        ];
        assert!(structural_case(&baseline));
        for (axis, value, expected) in [
            (0, "group_mismatch", false),
            (1, "mismatch", false),
            (2, "permuted", true),
            (2, "duplicate", true),
            (2, "missing", false),
            (2, "unexpected", false),
            (3, "vector", false),
            (3, "contains", false),
            (4, "match", true),
            (4, "missing", false),
            (4, "wrong_mode", false),
            (4, "wrong_path", false),
            (5, "wrong_path", false),
            (5, "wrong_mode", false),
            (6, "explicit_match", true),
            (6, "explicit_wrong", false),
            (6, "implicit_wrong", false),
            (6, "duplicate_first_match", true),
            (6, "duplicate_first_wrong", false),
            (7, "literal_dot", true),
            (7, "multisegment", true),
            (7, "backtick", true),
            (7, "unicode", true),
        ] {
            let mut row = baseline;
            row[axis] = value;
            assert_eq!(structural_case(&row), expected, "{row:?}");
        }
        let mut vector_suffix = baseline;
        vector_suffix[5] = "wrong_mode";
        vector_suffix[6] = "explicit_match";
        assert!(!structural_case(&vector_suffix));
        let mut empty = baseline;
        empty[2] = "empty";
        empty[5] = "empty";
        empty[6] = "default";
        assert!(structural_case(&empty));
        let mut short = empty;
        short[2] = "short";
        assert!(!structural_case(&short));
    }

    #[test]
    #[ignore = "requires FIREEMU_COMPOSITE_KERNEL_MATRIX generated PICT rows"]
    fn structural_pict_rows_match_original_and_scalar_adapter() {
        let table =
            std::fs::read_to_string(std::env::var("FIREEMU_COMPOSITE_KERNEL_MATRIX").unwrap())
                .unwrap();
        assert_eq!(
            table.lines().next().unwrap(),
            "Scope\tCollection\tPrefix\tMode\tContains\tSuffix\tName\tPaths"
        );
        let mut rows = 0;
        for row in table.lines().skip(1) {
            structural_case(&row.split('\t').collect::<Vec<_>>());
            rows += 1;
        }
        assert!(rows >= 23);
    }

    proptest! {
        #[test]
        fn original_composite_predicate_matches_borrowed_extraction(
            fields in prop::collection::vec((0u8..7, 0u8..4), 0..7),
            equality in prop::collection::vec(0u8..7, 0..4),
            order in prop::collection::vec((0u8..7, any::<bool>()), 0..5),
            contains in prop::option::of(0u8..7),
            collection_matches in any::<bool>(),
            group in any::<bool>(),
            index_group in any::<bool>(),
        ) {
            let collection = CollectionId::try_new("i").unwrap();
            let index = IndexDefinition {
                collection_group: CollectionId::try_new(if collection_matches { "i" } else { "other" }).unwrap(),
                query_scope: scope_for(index_group),
                fields: fields.into_iter().map(|(id, m)| IndexField { path: path(id), mode: mode(m) }).collect(),
            };
            let req = Requirement {
                equality: equality.into_iter().map(path).collect(),
                contains: contains.map(path),
                order: order.into_iter().map(|(id, descending)| OrderClause { field: path(id), direction: if descending { Direction::Descending } else { Direction::Ascending } }).collect(),
                equality_ordered: false,
            };
            let mapping = (0..7).map(path).collect::<Vec<_>>();
            compare_real_and_scalar(&index, &req, &collection, group, &mapping);
        }
    }
}

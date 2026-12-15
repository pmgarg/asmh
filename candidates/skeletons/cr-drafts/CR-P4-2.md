# CR-P4-2 - Data lineage node type in the digital thread (DRAFT)

* Story S4.5.3; FR-OP-08 (MC): "lineage answers which datasets derive from a source".

## Gap
trace-link node types (APPROVAL ... TEST_OBLIGATION, 22 values) have no DATASET or DATA_STORE.

## Proposed change (recommended)
No new node type: a dataset is an ARTIFACT (TYPED_RECORD with a dataset-descriptor schema: store, schema digest,
classification of personal-data fields), lineage edges are `derives` from source to derived dataset, origin
STRUCTURAL_ANALYSIS or HUMAN. The new descriptor schema is the only contract addition (artifact schema, K5 overlay).

## Alternative
Add DATASET to the node enum: more explicit, touches every consumer of the enum.

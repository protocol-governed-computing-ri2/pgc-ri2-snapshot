//! The snapshot format: how each artifact becomes a leaf of canonical bytes, how a digest names it,
//! and how a snapshot is laid out and checked. `SPECIFICATION.md` fixes each one byte for byte, so a
//! checker in any language can reproduce them.

pub mod accept;
pub mod canonical;
pub mod layout;
pub mod names;
pub mod signature;
pub mod value;

pub use accept::{complete, holders, listed, part_digest, parts_of, shared, unlisted, Holder, FORMAT, PARTS, RUNNABLE};
pub use canonical::{canonical, canonical_value, digest, from_canonical, Refusal};
pub use layout::leaf_path;
pub use value::{Map, Value};

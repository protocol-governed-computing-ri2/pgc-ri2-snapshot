# pgc-ri2-snapshot-format

How RI-2 turns admitted artifacts into a snapshot, and how anyone checks one.
[SPECIFICATION.md](SPECIFICATION.md) fixes it byte for byte:

- **the canonical form**: the one byte form of each artifact's machine block;
- **the digest**: the SHA-256 that names each leaf, and the root that names the snapshot;
- **the layout**: the leaves, the projections, the root and the folder on disk;
- **acceptance**: the checks a snapshot must pass before anything runs against it.

This repository holds the format and its code, never a snapshot. Construction depends on it to seal
a snapshot, and acceptance depends on it to check one.

```sh
cargo test
```

## Dependencies

One crate, `sha2`, computes SHA-256 (SPECIFICATION.md §2).

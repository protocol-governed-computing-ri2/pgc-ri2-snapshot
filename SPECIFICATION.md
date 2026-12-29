# The RI-2 snapshot format

This document fixes, byte for byte, how RI-2 turns admitted artifacts into a snapshot and how anyone
checks one: the canonical form of each artifact, the digest that names it, the snapshot's layout,
and acceptance. A checker written in any language can reproduce each one from this document alone.
`src/` implements them.

## 1. The canonical form

The canonical form is the one byte form of a value. Every digest in RI-2 is computed over it, so the
same meaning always gives the same digest. `platform::PPDV_CANONICAL_FORM` governs it.

### 1.1 Values

A value is one of five things:

| Value | Written as |
|---|---|
| A word or phrase | A JSON string |
| A whole number | A JSON number with no sign for zero, no leading zeros, no fraction and no exponent |
| Yes or no | `true` or `false` |
| A list | A JSON array, items in their written order |
| A mapping | A JSON object, keys sorted |

### 1.2 Bytes

The canonical form follows RFC 8785 (JSON Canonicalization Scheme), restricted to the values above:

- **No whitespace** appears between tokens.
- **Object keys sort by their UTF-16 code units**, and no key appears twice.
- **A string escapes** `"` as `\"`, `\` as `\\`, and the control characters U+0008, U+000C, U+000A,
  U+000D and U+0009 as `\b`, `\f`, `\n`, `\r` and `\t`. Every other control character below U+0020
  is written `\u00xx` with lowercase hex. Every other character is written as itself.
- **The result is UTF-8.**

### 1.3 Values the canonical form refuses

The canonical form refuses a value that a reader could take two ways, instead of choosing one:

- **A word that some YAML reader takes as yes, no or nothing**, in any case: `yes`, `no`, `on`,
  `off`, `y`, `n`, `true`, `false`, `null` and `~`.
- **A word that some reader takes as a number**: a decimal with a point, an exponent, a leading `+`,
  a leading zero, and `.inf` or `.nan`. A word that starts with `0x`, `0o` or `0b` counts only when
  every character after the prefix is a digit of that base, or `_`. So `0b101` is refused, and a
  digest such as `0b5f68…` stays a word.
- **A whole number beyond ±(2^53 − 1)**, which some JSON readers do not keep exactly.

### 1.4 Reading canonical bytes

A reader parses the bytes, writes the value again in canonical form, and refuses the bytes unless
the two are identical. So no reader accepts two byte forms of one value.

### 1.5 Values at run time

A request or a reply at run time never passes through YAML, so its text has one reading. Its
canonical form writes the same bytes as §1.2, and refuses only a whole number beyond ±(2^53 − 1).
Every leaf and the root keep the refusals of §1.3.

## 2. The digest

A digest is the SHA-256 of some bytes, written as 64 lowercase hex characters. The digest of an
artifact is the digest of its machine block's canonical form. The block holds exactly `envelope`
and `declaration`, so prose, comments, formatting, file names and folders change no digest.

## 3. The snapshot

A snapshot is a Merkle tree. The root lists members, each member lists its parts, and each part
lists its leaves. The projections cover the whole snapshot, so the root lists them on their own.

### 3.1 Leaves

| Leaf type | Name | Bytes |
|---|---|---|
| `artifact` | The artifact's identity | The canonical form of its machine block |
| `projection` | The projection's name, such as `identity_index` | The canonical form of the projection |
| `component` | The component's identity | The component's bytes, as built |

**Each component the snapshot binds is a component leaf.** A realization binding (`PERB` or `DERB`)
names a capability and its component's digest, and the leaf takes the capability's identity. Construction reads
each component from the component store it is given, by digest, and refuses to seal one whose bytes
differ. A component leaf and an artifact leaf may share a name; the root keeps them apart by type.

The `canonical_form` projection adds no leaf: the artifact leaves are the canonical forms.

### 3.2 Projections

Each projection is a list in canonical form. A superseded artifact stays a leaf, for the record
and for inspection, and appears in no projection (SU-7):

- **`identity_index`**: one mapping per admitted artifact, `{identity, kind, canonical_form_digest}`,
  sorted by identity.
- **`kind_index`**: one mapping per kind that people author, `{kind, code, road, track, definition,
  identities}`, sorted by kind. `definition` is the registry's entry. `identities` lists the admitted
  artifacts of that kind, sorted. Runs produce the kinds at level 0, so the index leaves them out.
- **`store_index`**: one mapping per leaf digest, `{digest, size, leaf_type}`, sorted by digest. It
  lists every other leaf, and never itself.
- **`addresses`**: one mapping per address, `{address, name, range}`, sorted by address. Each
  identity in force takes an address from 1, in sorted order, in the range `identity`. Each word
  the execution plan uses takes an address from 100001, in sorted order, in the range `word`.
- **`execution_plan`**: a mapping `{debug_log, operations, workflows}`, every name written as its
  address and `0` for none (`platform::PPDV_EXECUTION_PLAN` gives its fields). `debug_log` names
  the debug log in force and the lines it keeps. Each operation lists the actors its namespace
  declares. Component digests stay as written. The runtime checks the plan's structure before it runs
  anything, and refuses a plan that fails the check.

### 3.3 The root

The root is the snapshot's self-description (SN-5, SN-6). It is a mapping in canonical form:

| Key | Holds |
|---|---|
| `format` | `pgc-ri2-snapshot-v1` |
| `name` | The seal's name (§3.5), such as `web_shop.0@signed_federated.0:policy` |
| `claimed_profile` | The identity of the platform profile the snapshot claims |
| `provenance` | `{proposal, baseline, baseline_name, proposed_by, seals}`, from the proposal. `baseline` is the identity of the snapshot the seal builds on, and `baseline_name` its name, or `none` for the first. `seals` lists each part the seal changed, as `<member>.<part>` |
| `members` | One `{member, parts}` per system, sorted by member. `parts` holds one `{part, digest, leaves}` per part the member holds, in the order `policy`, `behavior`, `binding`, `manifest` |
| `projections` | One leaf entry per projection, sorted by name |
| `integrity` | `{value: sha256_of_these_root_bytes, covers: [this_root, every_part_this_root_lists, every_leaf_this_root_lists]}` |

**A leaf entry** is `{type, name, digest}`. An artifact's entry also holds its `kind`, and a
superseded artifact's entry holds `superseded_by`: the identity of its successor. A part lists its
entries sorted by type, then name.

**Each leaf sits in one part of one member** (D41). The member is the namespace of the leaf's name,
such as `platform` or `web_shop`. An artifact sits in its kind's part: the
track the kind vocabulary names, `policy`, `behavior` or `binding`. A kind on the federation road
sits in the `manifest` part. A component sits in its member's `binding` part. A part with no
leaves is left out.

**A part's digest is the digest of the canonical form of its list of leaf entries.** So a seal fixes
each part by digest, and two snapshots that share a part show the same digest for it.

**Each seal changes the parts its proposal touches.** A genesis seals its parts one at a time:
policy, then behavior on it, then binding on that. Each step is a snapshot whose baseline is the
step before. A domain arrives in three proposals, one per part. A federation arrives in one proposal, which seals
its `manifest` part. **A snapshot is complete when every member holds the three runnable parts,
`policy`, `behavior` and `binding`, and no other. Only a complete snapshot runs.** A federation's
snapshot never runs.

**The snapshot's identity is the digest of the root's bytes.** The root lists every leaf's digest,
so the identity covers every constituent, the self-description included. The root names what its
identity covers and never holds the identity itself (SN-14). Provenance names the proposal, not the
digest of its file, so editing prose changes no snapshot identity.

### 3.4 On disk

A sealed snapshot is a folder named by its name (§3.5), in a store. In the RI-2 workspace,
construction writes it to the store `snapshots/` at the workspace's top, outside every repository. Nobody commits or edits it:
anyone can rebuild it from the proposal and the lanes, and get the same identity.

**Each system keeps one folder, and each leaf's file is named after the leaf's name**, so a person
finds a leaf by the identity its artifact declares. That name is also the stem of the artifact's
authored file:

```text
<store>/names.json                                    each name, bound to its identity
<store>/<platform>.<n>/genesis/                       the platform's own system
<store>/<platform>.<n>/<domain>/                      one folder per domain
<store>/federations/<federation>/                     one folder per federation; each system's folder holds:
  artifacts/<namespace>/<KIND>/<NAME>/<m>.json        each version of an artifact, under the release that first sealed it
  components/<namespace>/<NAME>/<m>.wasm              each version of a component, the same way
  releases/<m>/<part>/                                one seal of release <m>, holding:
    root.json                                         the root's bytes
    projections/<name>.json                           each projection leaf, named by its projection
```

**Each artifact and component is stored once** (D43). A seal's projections belong to it and sit in
its folder. Its artifact and component leaves sit in its system's folder, which every release of
the system shares. A seal stores a leaf under its own release number only when no release down its
baseline chain already keeps the same bytes. Acceptance finds a leaf the same way: under the seal's
own release number first, then under the release of each seal down its baseline chain, through the
store's names index, until the bytes match the listed digest. A domain seal's chain reaches the
genesis, so acceptance reads a platform leaf in the genesis folder. A seal folder therefore needs
its store; a release package carries its chain and its own names index, so it stands alone.

`<KIND>` is the artifact's kind in capitals, so the leaves of one kind sit together. For example,
the leaf of `platform::PPCN_SNAPSHOT`, a `platform_constitution`, sealed by the genesis of
`signed_federated.0`, is `artifacts/platform/PLATFORM_CONSTITUTION/PPCN_SNAPSHOT/0.json`. A namespace and a kind hold
lowercase letters, digits and underscores, and a name holds capitals, digits and underscores, so no
path can leave the folder.

**A file name proves nothing.** Acceptance reads each leaf at the path its listed name gives, and
trusts only the digest it recomputes from the bytes.

**Hidden files are not part of a snapshot.** A file or folder whose name starts with `.` holds what
an operating system or an editor keeps, such as `.DS_Store`. No leaf path starts with `.`, and
nothing reads a file the root does not list, so acceptance passes over hidden files.

**Totality covers the system's folder too.** Under its own release number, a system's folder keeps
only the artifact and component bytes a seal of that release lists. A file named by no release
number, such as `01.json`, belongs to no release, and acceptance refuses it.

Sealing writes the seal's folder under a temporary name and renames it when complete. It writes
the leaves it stores into the system's folder first, so a seal never names a leaf that is not on
disk. A development seal that replaces another removes the leaves only the replaced seal listed,
and an artifact's folder that keeps no version any more.

### 3.5 Names

**A snapshot carries a name for people and its identity for machines** (D42). A release name is
`<platform>.<n>` for a platform, or `<domain>.<m>@<platform>.<n>` for a domain on a platform. A
platform number counts that platform's releases. A domain number is the change request the release
builds: `0` for the full ledger, `n` for `CR_n`. A seal's name adds the part it seals:
`signed_federated.0:policy`, `web_shop.0@signed_federated.0:binding`. A proposal names its release, and each seal adds the
first part it changes.

**Each child of a platform release's folder holds one system.** `genesis/` holds the platform's
own, and `<domain>/` each domain's, with every release of it. So no domain may be named `genesis`.
A seal's folder is its system's folder, then `releases/<m>/<part>/`, where `<m>` is the number of
its release name: `signed_federated.0:policy` sits in `signed_federated.0/genesis/releases/0/policy/`, and
`web_shop.3@signed_federated.1:binding` in `signed_federated.1/web_shop/releases/3/binding/`.

**Federations sit beside the platforms, in `federations/`.** A federation's members may stand on
several platforms, so no platform folder holds it. A manifest's name gives the federation's release
and the platform whose policy judged it: `regression_suite.0@signed_federated.0:manifest` sits in
`federations/regression_suite/releases/0/manifest/`. Its chain reaches the genesis it sealed against,
so acceptance reads its platform leaves in the genesis folder.

**The store's names index binds each name to one identity.** `names.json` is a canonical list of
`{identity, name}`, sorted by name. A name on a platform at release 0 is development: sealing it
again with other content replaces its folder and its identity. A name on a released platform binds
one identity forever, and construction refuses a second.

## 4. Acceptance

Acceptance trusts no recorded value. It refuses the snapshot whole at the first failure (SN-9):

1. **Identity.** The root declares a name, the folder's path ends in the path that name gives, and
   the store's names index binds the name to the digest of `root.json`. `root.json` is canonical.
   Its members are sorted and distinct, each member's parts are in order and distinct, no part is
   empty, and each part's digest equals the digest of its leaf entries.
2. **Integrity.** Each listed leaf exists at the path its type and name give, in the seal's folder
   for a projection and, for an artifact or a component, in its system's folder under a release down
   its chain (§3.4),
   its digest equals its listed digest, and its bytes are canonical, except a component's. An artifact leaf
   declares the identity and the kind it is listed under.
3. **Totality.** The seal's folder holds `root.json` and its listed projections, and its release
   folder holds only artifacts and components that a seal of the release lists with those bytes,
   apart from hidden files (§3.4).
4. **Claimed profile.** The claimed profile is an artifact leaf of kind `platform_profile`.
5. **Store index.** The store index lists exactly the other leaves, with their sizes and types.
6. **What the profile requires.** Each projection the claimed profile selects is a projection leaf.
   The artifact leaves are themselves the `canonical_form` projection. Acceptance performs each
   check the profile's `genesis_discharge.discharged_by` names:
   - `integrity_recomputed_from_constituent_bytes` holds through checks 1 to 5.
   - `composition_conformance_rules_pass`: a checker runs the composition rules again over every
     artifact leaf, with the snapshot's own policy leaves as the closure.
   - `signed_manifest_verified_by_every_node`: the snapshot carries the operator's signature over
     its identity, made by the key the verifier trusts (§5).

   Acceptance also checks that each component the snapshot binds in force is a component leaf whose
   digest is the component digest its binding names. The runtime loads components only from these leaves.

   Acceptance refuses a snapshot whose profile names a check it cannot perform. It reports the
   items the profile lists as `pending`.

## 5. The signature

A profile whose `genesis_discharge.discharged_by` names `signed_manifest_verified_by_every_node`
has the operator sign every snapshot that claims it, and every node verify the signature before it
runs anything.

- **Where it lives.** The signature covers the identity, so it sits outside the snapshot, in the
  store that holds it: `<store>/signatures/<identity>.json`. The snapshot's name gives the store.
  Check 3 is unchanged.
- **What it holds.** The canonical JSON mapping `{"identity", "key", "signature"}`. `identity` is
  the snapshot's identity. `key` is the operator's Ed25519 public key, as 64 lowercase hex
  characters. `signature` is the Ed25519 signature (RFC 8032) over the identity's 64 ASCII hex
  characters, as 128 lowercase hex characters.
- **How a verifier checks it.** The verifier names the public key it trusts. It refuses a snapshot
  with no signature, a signature over another identity, a signature by another key, and a signature
  that does not hold.
- **Where each key lives.** The private key sits in `signer/<platform>.key`, in the folder that holds
  the store. The public key a node trusts sits in `data/keys/<platform>.pub`, in the same folder. A
  node looks there and nowhere else. `--trust <public key file>` names another key. A node with no trusted
  key refuses the snapshot, and never takes the key from the signature itself.
- **The private key.** It stays outside every snapshot, ledger, record and release package, and outside `data/`,
  the folder a worker reads.
  Ed25519 signs deterministically, so signing a snapshot again with the same key gives the same
  bytes. A new key needs no new profile, and leaves every snapshot identity as it was.

## 6. The condition language

A constitution states each cross-artifact rule as a condition in its `conditions` field. The
checker evaluates each condition and refuses a check that fails. A kind definition states the laws
for its kind in the same way. It uses `block` conditions over each artifact of that kind. This document defines a small subset of the
Common Expression Language (CEL). Every expression in the subset is valid CEL.

### 6.1 A condition

| Field | Required | Holds |
|---|---|---|
| `condition` | Yes | The condition the checker reports. A row's `refuses_when` names it |
| `over` | Yes | The scope and timing: `block` runs on each block in every admission round, `closure` runs once over the admitted closure, and `candidates` runs once over the admitted candidates |
| `kind` | No | The kind of artifact it ranges over. Without it, a `block` condition ranges over every block |
| `let` | No | Named expressions, evaluated in order. Each may use the ones before it |
| `when` | No | A precondition. The condition applies only where it is true |
| `each` | No | A list. The check runs once for each item, bound to `it` |
| `check` | Yes | What must hold. A false result gives one finding for each subject or item |
| `blame` | No | The identities the finding refuses. When omitted, the finding refuses the subject |
| `at` | Yes | The field path the finding names |
| `says` | Yes | An expression that builds the finding's message |

### 6.2 What an expression can read

| Name | Holds |
|---|---|
| `x` | The subject: the block or artifact the condition ranges over |
| `it` | The current item of `each` |
| `admitted` | The admitted artifacts, keyed by identity |
| `vocab` | The kind vocabulary's declaration |
| `vocabulary_id`, `profile_id` | The identities of the vocabulary and the claimed profile |
| `proposed` | Every candidate block the proposal lists, admitted or not |
| `proposer` | The principal the proposal names in `proposed_by` (SM-13) |
| `built_in` | The conditions that the reader's code reports: the field language and construction steps |

### 6.3 The subset

- **Values:** whole numbers, strings in single or double quotes, `true`, `false`, `null`, lists
  `[a, b]` and maps `{"k": v}`.
- **Reading:** a field `x.declaration`, an entry `list[0]` or `map[key]`, and `has(x.field)` to
  test that a field is present.
- **Operators:** `!`, `&&`, `||`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `+` on numbers, strings
  and lists, `-`, `*`, `/`, `%`, and `c ? a : b`.
- **Macros:** `list.all(v, e)`, `list.exists(v, e)`, `list.filter(v, e)` and `list.map(v, e)`.
- **Functions:** `size`, `string`, `get(v, "a.b")` reads a path and gives `null` where any step is
  absent, `lookup(list, key, value, field)` reads the last entry whose `key` equals `value`, `keys`,
  `values`, `as_list`, `join`, `sorted`, `distinct`, `duplicates`, `count`, `flatten`, `upper`,
  `starts_with`, `identity_name`, `identity_namespace`, `references(declaration, skip)`, `artifacts(kind)`, and
  `reachable(edges, starts)`, which gives every value reached from `starts` along a list of
  `[from, to]` pairs, the starts first.
- **Matching text:** `text.matches(pattern)`, with a pattern from the subset below. `blank_inside(text)`
  says whether white space of any kind stands inside a text, between two other characters. White space is what
  Unicode's property `White_Space` holds, so a tab, a line break and a no-break space count too.
- **Reading an expression without evaluating it:** `readable(text)` says whether an evaluator can run a text as
  an expression: it parses, each function in it exists and gets as many values as it takes, and each pattern
  written in it lies in the subset below. `names_in(text)` gives the names it takes from outside, sorted, and
  leaves out the name a comprehension binds.

### 6.4 Three rules of its own

- **`&&` and `||` evaluate left to right and stop early.** CEL lets an error on one side be
  absorbed by the other. This subset never needs that.
- **Any other error stops the checker as a fault.** A missing field, a wrong type or an unknown
  name never passes a check. A condition reads a block that may be malformed through `get`, which
  gives `null` instead of an error.
- **One evaluation runs at most 1,000,000 steps.** Each part of an expression that the evaluator reaches
  is one step. An evaluation that uses all of its steps faults, so no rule can run forever. Construction counts
  afresh for each subject a condition ranges over.

### 6.5 The pattern subset

**`matches` searches the text for the pattern, as RE2 does.** A pattern matches anywhere in the
text unless `^` anchors its start or `$` anchors its end. It holds:

| Part | Means |
|---|---|
| A character | That character |
| `.` | Any character but a new line |
| `[a-z0-9]`, `[^0-9]` | One character in, or not in, the listed characters and ranges |
| `*`, `+`, `?` after a part | Zero or more, one or more, or zero or one of it |

Every pattern in the subset is valid RE2 and keeps the same meaning. Other syntax, such as
groups, alternation, counts in braces, or a backslash, faults. Both readers implement the subset
themselves, with no regular expression library, so they cannot drift apart.

`matches` takes text on both sides. Anything else faults.

### 6.6 Domain rules

**A domain's rules use the same language.** The worker writes each rule in the ledger's `rule`
question, and the ledger checker (`tools/ledger/check_ledger.py`) checks it before anything is generated:

- **Typed inputs.** A rule reads only inputs its operation declares, and calls `matches` only on an
  input whose type is text.
- **One evaluator.** The run-case generator evaluates a domain rule against its cases, and the runtime
  evaluates it against each request. Construction and the runtime share one evaluator,
  `pgc-ri2-conditions` in `pgc-ri2-snapshot/crates/conditions` (D25). It is a door of the platform, with
  a realization binding of its own, and it realizes every check contract (D169).

### 6.7 The shared cases

`pgc-ri2-construction/tests/cel_cases.txt` holds the cases both readers must agree on: domain
rules, the pattern subset, faults and the budget. `cargo test` runs them through the Rust
reader, and `python3 -I tools/tests/cel_cases.py ../pgc-ri2-construction/tests/cel_cases.txt` through the
Python one.

## 7. The release package

A release package carries one domain release as a single folder. A person uses the inspector and
a conforming runtime to verify, inspect, and run it. This document defines the package contents, root
member names, build process, and verifier checks.

### 7.1 What the package holds

**The snapshot holds what runs, the package adds what proves it, and the inspector renders what
people read** (D63).

```text
<release identity>/
├── release.json        the package root
├── snapshots/          the chain of seals, each in the folder its name gives, and names.json
├── requirements/       the domain's dossier, and the ledger template it answers
├── verification/       the run cases, the derivation record and any planted module
├── evidence/           the record of each seal, component check and run
└── attestations/       each runtime the run cases ran on, with what it found
```

- **`snapshots/`** holds the chain from the head back to the genesis. A domain seals three times,
  for policy, behavior and binding, on the platform's genesis, which also seals three times. The
  package holds all six, so the domain runs without files outside the folder. Each sits in the folder
  its name gives (D42), such as `snapshots/signed_federated.0/web_shop/releases/0/binding/`, and
  `snapshots/names.json` binds each name to its identity. As in the store, each artifact and
  component sits once, in its governed unit's folder, under the release that first sealed it (D43, D61). The head, the binding seal, is the snapshot that
  runs. The others prove how the head was reached.
- **`requirements/`** holds the files that the domain's dossier index lists, byte for byte: its
  ledgers, decision log and change requests (D62). Beside them sits the index,
  cut at the release's change request, and the ledger template the ledger answers.
- **`verification/`** holds the domain's run cases and its derivation record, so anyone can rerun
  every case against the head. A run case that plants a defective component needs that component, so
  `verification/planted/` holds each one the build used, beside its case file.
- **`evidence/`** holds the construction record of each of the domain's three seals, the record of
  each component check, and the record of the run cases.

- **`attestations/`** holds one attestation per runtime, named by the SHA-256 of its binary
  (P6). It names the head the runtime ran, the record of the run cases by its determinative digest, and the
  record's result, such as `19_of_19_pass`. A runtime digest stays outside the snapshot, because one
  snapshot runs on many runtimes.

**The requirements stand at the release's change request.** A release for change request `n`
holds the index's files for each change request through `n`, plus the index's other files byte
for byte. It also holds the decision log as it stood at `n`. The log only grows, so it ends with
the last entry at or before change request `n`. The release's identity stays fixed as later change
requests arrive.

**The inspector draws reading views on demand.** `inspect --release <package> --view <identity>...` prints
the view of each artifact of the head, written from its leaf, as `tools/lanes/draw_reading_views.py`
writes it from the same block.

**The package holds only what people wrote and machines produced (RP9).** Operational records,
provider copies and credentials stay outside it: the builder copies only from the dossier, the store
and the evidence, and skips any file whose name starts with a dot, such as a Finder file. Acceptance
and the verifier skip the same files.

### 7.2 The package root

**`release.json` lists every member by digest (RP5).** It is a canonical JSON mapping, in the form
the snapshot format fixes:

| Field | Holds |
|---|---|
| `format` | `pgc-ri2-release-v0` |
| `domain` | the domain's namespace, such as `web_shop` |
| `name` | the release name, the head's name without its part, such as `web_shop.0@signed_federated.0` |
| `predecessor` | the previous release's identity, or `none` for the first |
| `predecessor_head` | the predecessor's head, only in a later release. The release's own chain passes through it |
| `head` | the identity of the snapshot that runs |
| `members` | one entry per file: `{path, digest}`, sorted by path |
| `changed` | the artifact identities that differ from the predecessor's head (RP14) |

**The release identity is the SHA-256 of the root's canonical bytes.** The folder takes that name.

**An evidence member's digest covers only the record's determinative part (RP6).** A record's
observational part holds the time and the machine, so it differs on every rebuild. The member's
file is named by that digest too. Two builds from the same proposals give the same release identity.

**The builder works out `changed` from two snapshot roots.** It compares each artifact's digest in
the new head with the predecessor's head, and lists each one added, removed or changed. The first
release lists every artifact of its head.

### 7.3 The builder

**The build packages a domain as its eighth stage.** `--package <dir>` writes the package into
`<dir>/<release identity>/` and prints `release <identity>`:

```text
python3 -I tools/build.py domain <domain folder> --platform <platform folder> --workspace <dir> --package <dir>
```

The build knows each record it caused, because construction and the checks print each one's digest.
It hands them to `tools/release/snapshot_to_package.py`, with the head, and the predecessor release when it
builds a change request (`--change`, `--predecessor`). The builder walks the chain from the head
through each root's `baseline`. Every other file follows from the domain's name. It reads only the
folders it was given, and writes `release.json` last.

### 7.4 The verifier

**The inspector verifies a package before anyone reads it.** `inspect --release <package>` checks,
in order:

1. **Identity.** The folder's name equals the SHA-256 of `release.json`, and those bytes are
   canonical.
2. **Members.** Each listed member exists, and its digest matches. An evidence member is digested
   on its determinative part.
3. **Totality.** The folder holds exactly the files the root lists.
4. **Snapshots.** Each snapshot the package's `names.json` lists passes acceptance checks 1 to 5.
   The root's `name` is the head's name without its part. The chain from `head` reaches each
   snapshot the package holds, and only those.
5. **Signatures.** On a platform whose profile asks for signed snapshots, each snapshot carries the
   operator's signature, in `snapshots/signatures/`, and one key signed them all. `--trust <public key
   file>` names the key the reader trusts. With none, the verifier prints the key that signed, for the
   reader to compare.
6. **Changed.** A first release lists every artifact of its head. A later release names its
   predecessor's head, which must lie on its own chain. It lists each artifact whose leaf differs
   between the two heads.
7. **Attestations.** The package attests at least one runtime. Each attestation is named by its
   runtime's digest, names the head, and names a record of the run cases that the package holds. That record ran
   against the head and found what the attestation says.
8. **Predecessor.** A later release needs the releases before it beside it, each in a folder named
   by its identity. The verifier verifies the predecessor first, and so the whole chain back to the
   first release. The predecessor releases the same domain, and its head is the one this release
   names. So altering any past release breaks every release after it (P5).

The verifier refuses at the first failure and names the check and the member. It only reads.

**A public copy may withhold the decision logs (RP12).** A decision log holds people's names and
their own words. `tools/release/package_to_public_copy.py` copies a package and removes each
requirement whose header declares a decision log. It lists the removed paths in `withheld.json`
beside the root.

The copy keeps `release.json` byte for byte, so it keeps the release identity. The root still lists
each withheld log by digest, so anyone holding the full package can show that a withheld log is the
one the release names.

The verifier accepts an absent member only when `withheld.json` names it, and only under
`requirements/`. A trace from a public copy still names each question, and says that its
confirmation is withheld.

**The inspector traces an artifact back to the ledger (P4).** `inspect --release <package> --trace
<identity>` verifies the package first. Then it reads the artifact's `provenance` in the head:
- for a domain artifact, each answer by question and digest;
- for a platform artifact, the seed and its items.

For each answer it shows:
- the question's heading in the packaged ledger;
- who confirmed the answer, and how;
- the designer's own words, from the packaged decision log.

It finds the ledger and the decision log by the identity each one's header declares. It refuses an
answer that no decision entry confirms. Every generated domain artifact carries its provenance, the
domain constitution included, which names one answer per rule of O-2.

### 7.5 What the tests show

`tools/tests/release_cases.py` runs on a package the regression builds:

- **The package verifies and runs from an empty folder.** The test copies the package into a new
  folder, verifies it, and reruns every run case against its head. Every case passes.
- **Verification refuses each altered member.** Each forged copy fails exactly one check:

  | Forged copy | Refused under |
  |---|---|
  | a member's bytes changed | members |
  | a member deleted | members |
  | an evidence record's determinative part changed | members |
  | a file the root does not list | totality |
  | the root's bytes changed | identity |
  | a snapshot of the chain removed, and the root rewritten without it | snapshots |
  | the root rewritten to leave an artifact out of `changed` | changed |

- **Every domain artifact traces to a confirmed answer.** The test traces each artifact of the
  domain in the head.
- **The package attests the runtime that reran it.** The attestation named by the `run-cases`
  binary's digest is in the package. A forged attestation that claims a result its record does not
  hold is refused under `attestations`.
- **A public copy verifies and keeps the identity.** Its trace names each question, with the
  confirmation withheld. A copy that withholds a snapshot file, or that names a log withheld and
  still holds it, is refused under `withheld`.
- **An evidence record's observational part may change.** A copy that changes a record's time still
  verifies.
- **A rebuild reproduces the identity.** A second build of a release into another
  folder gives the same release identity.

### 7.6 The published identity

**A signed tag publishes each release's identity outside the package (RP11).**
`tools/release/package_to_tag.py <release> <conformance repository>` checks that the folder carries its identity.
It prints one command, `git tag -s release/<domain>/cr-<n>`, whose message holds the release
identity and its predecessor. The owner runs it and signs with their own key. Anyone who rewrites a
past release changes its identity, so the published tag no longer matches.

### 7.7 Left for later stages

- **A platform's own release.** The platform's chain is its genesis alone. Its package and its own
  change requests wait for the platform to leave development.
- **A second runtime.** The package attests the one runtime it was built with. Another conforming
  runtime adds its own attestation once it exists.

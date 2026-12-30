# Component admission core

The OS041A host tool is an offline pre-admission checker for the fixed
profile-zero bundle selected by ADR-0008. It does not boot MakopaOS, compile or
instantiate a component, contact a network service, or grant workload
authority. A successful report has `admission_authority: false` until the
remaining OS041A fixture-producer, semantic-comparison, and containment
work is complete.

## Implemented feature set

This delivery adds ten bounded features:

1. checked explicit-offset parsing for the 288-byte
   `ComponentAdmissionV1` record;
2. checked explicit-offset parsing for the 224-byte `ExecutionProfileV1`
   record;
3. checked explicit-offset parsing for the 256-byte `BuildEvidenceV1` record;
4. exact length, digest, syntax, ordering, and public-evidence checks for the
   supporting documents;
5. SHA-256 binding for the component, optional executable, WIT, metadata
   records, source manifest, configuration, transcript, lock, and tool-version
   bytes;
6. domain-separated 16-byte signing-key identifiers;
7. strict Ed25519 verification of the exact 318-byte message, including weak
   key, wrong-key, key-ID, size, and mutation rejection;
8. the canonical `makopa-source-manifest-v1` parser plus independent staged-root
   path, mode, length, digest, missing-file, extra-file, and symlink checks;
9. independent final-byte validation with the exact WebAssembly 1.0 plus base
   Component Model mask and a raw top-level allowlist containing only
   `makopa:component/console@1.0.0` and
   `makopa:component/task@1.0.0`; and
10. deterministic single-line JSON success and failure reports with stable
    categorical error codes.

The implementation lives in its own locked host workspace under
`tools/component-admission`. The target runtime remains dependency-free and no
boot, kernel, QEMU, or runtime-execution path imports these crates.

## Command interface

Build or run the checker with Rust `1.97.1` and its committed lockfile:

```sh
cargo +1.97.1 run --locked --offline \
  --manifest-path tools/component-admission/Cargo.toml \
  --bin makopa-component-admission -- check \
  --admission component-admission-v1.bin \
  --signature component-admission-v1.sig \
  --public-key test-root.ed25519.pub \
  --component workload.component.wasm \
  --wit console-workload.wit \
  --execution-profile execution-profile-v1.bin \
  --target-triple target-triple.txt \
  --runtime-config runtime-config.txt \
  --compiler-config compiler-config.txt \
  --build-evidence build-evidence-v1.bin \
  --source-manifest source-manifest-v1.txt \
  --builder-identity builder-identity.txt \
  --command-transcript commands.txt \
  --dependency-lock Cargo.lock \
  --tool-versions tool-versions.txt \
  --source-root staged-source
```

`--executable FILE` is accepted only when the admission record declares a
nonzero executable length and digest. Every other input is required exactly
once. Unknown, duplicated, missing, non-file, symlinked, oversized, malformed,
or mismatched input fails closed. Input paths never appear in the JSON report.

A successful precheck emits this fixed field order:

```json
{"schema_version":1,"scope":"os041a-admission-core-v1","status":"pass","admission_authority":false,"component_id":7,"portable_sha256":"...","source_file_count":1,"source_byte_count":128,"section_count":4,"maximum_depth":0}
```

A failure is written to standard error and exits with status `2`:

```json
{"schema_version":1,"scope":"os041a-admission-core-v1","status":"fail","admission_authority":false,"error":"digest"}
```

## Verification

```sh
cargo +1.97.1 fmt \
  --manifest-path tools/component-admission/Cargo.toml --all -- --check
cargo +1.97.1 test --locked --offline \
  --manifest-path tools/component-admission/Cargo.toml
cargo +1.97.1 clippy --locked --offline \
  --manifest-path tools/component-admission/Cargo.toml \
  --all-targets -- -D warnings
```

The tests use one frozen public key and detached signature only. There is no
private seed, signing API, key generation, network lookup, component decoder,
runtime compiler, or execution engine in the repository.

## Remaining OS041A work

The source-reconstruction tool below now reconstructs declared committed trees.
The checker intentionally does not yet produce the pinned `wasm32v1-none` fixture, decode final
component metadata in a contained worker, compare raw, decoded, and supplied
WIT semantic graphs, run contained compile-only Wasmtime measurements, or
produce the specified link and disassembly evidence. Those gates remain on the
OS041A roadmap. Until they pass together, this tool is a deterministic
pre-admission check rather than authority to ship or execute component bytes.

## Committed source reconstruction

On Linux, build the independent read-back checker and reconstruct a source root
from an existing manifest and an explicit full commit ID:

```sh
cargo +1.97.1 build --locked --offline \
  --manifest-path tools/component-admission/Cargo.toml \
  --bin makopa-source-inventory
python3 scripts/reconstruct_component_source.py \
  --repository . --revision FULL_40_CHARACTER_COMMIT_ID \
  --manifest source-manifest-v1.txt --output staged-source \
  --checker tools/component-admission/target/debug/makopa-source-inventory
```

This consumes the existing ADR-0008 manifest grammar; it does not create or
sign a manifest. It requires the declared subtree's tree locator to match the
expected commit, enumerates all committed regular-file leaves, and checks modes,
lengths and SHA-256 contents before creating output. Symbolic revisions,
symlinks, gitlinks, non-canonical paths, `.git` path components and extra or
missing files are rejected. Empty regular files and executable files are
preserved. The source must already be available in the local Git object store;
lazy fetch and network protocols are disabled. No checkout filters are used.

The parent uses a trusted Git executable, trusted repository metadata and a
trusted checker binary. It clears inherited Git configuration and credentials,
disables replacement objects, and uses bounded read-only plumbing commands.
Git stdout is capped while reading (64 KiB metadata, declared length for each
blob); each command has a 10-second deadline and reconstruction has a 60-second
aggregate deadline. Git errors are categorical. This is not a sandbox for a
compromised Git or checker executable.

Output requires a stable caller-owned parent and an absent final path. Linux
directory descriptors, `O_NOFOLLOW`, exclusive creation and explicit modes
protect every newly staged child. An independently implemented Rust parser and
inventory checker reads the complete result back before success. Ordinary
failure removes only the newly owned root; existing output is never removed.
A killed process can leave an incomplete root, and the command does not claim
crash durability. Other operating systems fail with
`unsupported-staging-platform` rather than weakening these semantics.

Only exit 0 means reconstruction and independent read-back succeeded. Reports
contain no local paths and always say `admission_authority: false`. Staged
source still needs the signed full-bundle check and every remaining OS041A
gate; this command never compiles or executes component code.

Run the real Git and staging integration suite after building:

```sh
MAKOPA_SOURCE_CHECKER="$PWD/tools/component-admission/target/debug/makopa-source-inventory" \
  python3 -m unittest discover -s tests -p test_reconstruct_component_source.py -v
```

The suite includes modified/ignored/untracked checkout data, hostile inherited
Git variables, replacement refs, wrong commit/tree/size/mode/digest, extra
entries, symlinks/gitlinks, output/time bounds, nested empty files, executable
modes, existing-output preservation and independent-checker disagreement.

## Produce an unsigned source inventory

```sh
python scripts/create_source_manifest.py --repository . --revision "$(git rev-parse HEAD)" --subtree crates/boot-contract/src --output review.manifest
```

The producer reads committed Git blobs with replacement objects and lazy
fetching disabled. It sorts paths, records executable modes and SHA-256 digests,
and round-trips the canonical bytes through the existing parser before exclusive
creation. The output must be new. Use a stable, trusted directory supporting hard links.
The producer syncs a private same-directory temporary file before creating
the final name exclusively. An existing name always wins. A sync or link
failure leaves no partial manifest at the requested name. An interrupted run
or failed cleanup can leave an .inventory- file. Inspect leftovers separately.
This does not guarantee directory durability across power loss.
The repository and selected revision must be trusted separately. The fixed
repository label does not authenticate a clone. Review this unsigned candidate
against an independently selected revision and trusted signed evidence before
admission. Producing a manifest never grants execution or signature authority.

### Manifest binding during reconstruction

The Linux helper opens a regular file without following a final symlink.
Before staging it rechecks the full parsed manifest, including the tree ID
and subtree. A mismatch returns `manifest-changed`. The independent checker
reads those bytes from a private temporary directory alongside the output.
Later replacement of the input path cannot change the checker input.
Keep the parent directory stable and trusted. Ordinary exits clean up the
snapshot. A forced termination can leave temporary files for manual review.
This check confers no execution or signing authority.

### Reviewing a component update

Run `python scripts/compare_source_manifests.py old.manifest new.manifest`
on two unsigned local inventories of the same subtree. JSON reports the
declared tree change separately from sorted file changes. Content and
executable mode can both change on one path. Exit 0 means identical
inventories, 1 means differences and 2 means invalid or incomparable input.
No Git lookup or staging occurs. This comparison cannot establish that a
declared tree contains those entries or authorize component admission.

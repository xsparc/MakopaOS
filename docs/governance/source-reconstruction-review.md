# Source reconstruction review

The autonomous portfolio mandate selects the missing committed-object producer
step within OS041A. Baseline `2eb0a6a1edb314bbab03c74227f98c9d3e2119c4`
already had signed-record and staged-root checking, but no way to construct
that root independently of checkout changes. No open PR or issue superseded
this work. Runtime integration would skip unresolved OS041A/B gates, so the
source step has higher leverage. No runtime, dependency, phase or release
authority changes. The full audit also found a pre-existing RustSec failure;
the admission lockfile updates only `curve25519-dalek` 5.0.0 to 5.1.0 for
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620).
The advisory concerns the AVX-512 backend; this update does not claim an
observed exploit or that every backend is affected. Direct dependency and
toolchain pins remain unchanged.

## Research disposition review

The registry's 24 research dispositions and their local decision references were
reviewed on 2026-12-09. Their retained version pins are reproducibility/study
inputs, not claims about the newest release. Original observation dates remain.
This review changes no adopted API, kernel boundary or direct dependency pin.
The transitive cryptographic repair above is the sole lockfile change.

| Decision group | Review and disposition |
| --- | --- |
| Protocol baseline, WASI baseline, delegated-workload standards | Retain historical study versions and user-space placement. [MCP's pinned specification](https://blog.modelcontextprotocol.io/posts/2026-07-28/), [A2A's pinned release](https://github.com/a2aproject/A2A/releases/tag/v1.0.1), [WASI's pinned release](https://github.com/WebAssembly/WASI/releases/tag/v0.3.1) remain source references; no adapter is implemented. |
| Component admission, source manifest, toolchain refresh | Retain [wasm32v1-none](https://doc.rust-lang.org/rustc/platform-support/wasm32v1-none.html), strict [Ed25519 verification](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict) and signed SHA-256 inventory boundaries. [Git cat-file](https://git-scm.com/docs/git-cat-file) supports direct object reads; checkout conversion is unnecessary. The old Wasmtime 48.0.1 study input remains prohibited for future implementation pending patch review. |
| Agent security, policy approval, effect evidence | Retain scoped authority, deny-by-default policy and bounded redacted evidence, consistent with [NIST's identity/authorization work](https://www.nist.gov/artificial-intelligence/ai-agent-standards-initiative), [Cedar authorization](https://docs.cedarpolicy.com/auth/authorization.html) and [OWASP logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html). No external agent or policy service is added. |
| Evaluation evidence | Retain repo-native executable acceptance rather than benchmark-based feature claims; the [evaluation research](https://openai.com/index/separating-signal-from-noise-coding-evaluations/) remains supporting rationale. |
| Boot toolchain, maintained bootloader, boot harness, dependency audit | Retain the locked Rust/UEFI and snapshot packages. The alternative [bootloader](https://github.com/rust-osdev/bootloader) remains an architectural reconsideration, not an upgrade mandate. [QEMU read-only FAT](https://www.qemu.org/docs/master/system/images.html#virtual-fat-disk-images) and pinned [cargo-audit](https://github.com/rustsec/rustsec/releases/tag/cargo-audit%2Fv0.22.2) remain existing gates. |
| UEFI lifetime, final map, frame ownership, framebuffer | Retain the reviewed ownership/lifetime rules from [UEFI boot services](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html) and [graphics protocols](https://uefi.org/specs/UEFI/2.11/12_Protocols_Console_Support.html). One pinned docs.rs UEFI page was unavailable during refresh; the specification and existing executable tests are the available evidence, not a claim of reverified crate documentation. |
| Static storage, address-space lifecycle, cooperative IPC, capability handles | Retain [Rust 2024 static-mut restrictions](https://doc.rust-lang.org/edition-guide/rust-2024/static-mut-references.html), [TLB ordering](https://docs.kernel.org/core-api/cachetlb.html), fixed [IPC](https://docs.sel4.systems/Tutorials/ipc) and [capability rights](https://docs.sel4.systems/Tutorials/capabilities.html). No new synchronization, allocator, scheduler or capability model is introduced. |
| Supply chain, locked dependency boundary | Retain locked offline verification, read-only [Actions permissions](https://docs.github.com/en/actions/reference/security/secure-use) and future [SLSA provenance](https://slsa.dev/spec/v1.2/) consideration. There is no release or SLSA-level claim. |

This is a review of the retained decisions' applicability. It is not an audit
of every historical citation, every dependency or the latest protocol releases.
The next review is due 2027-01-09. Strict governance remains enabled.

## Verification boundary

Local Windows checks passed: 90 root Rust tests, 13 admission Rust tests,
configured Rust formatting and admission Clippy with warnings denied, and the
Python suite including real Git-object regressions. Three Linux staging tests
are explicitly skipped locally. The full Linux integration gate and the
unchanged UEFI/QEMU boot and RustSec gates run in the draft PR's existing CI.
No local Linux daemon or pinned QEMU/NASM installation was available.

The checked-in tests create disposable Git repositories and exercise real
objects and binaries. They never execute the staged fixture. The only added
Rust binary wraps the existing independent parser and inventory checker; the
Python producer has its own grammar and committed-object enumeration.

Hosted run [48322894564](https://github.com/xsparc/MakopaOS/actions/runs/48322894564)
passed all host contracts, all 12 reconstruction tests including Linux staging,
strict governance and both RustSec audits. The boot portion was blocked by
HTTP 502/503 responses from the pinned Ubuntu snapshot's Noble indexes.
Bounded APT retries also failed. Host gates now precede package provisioning so
this external outage does not hide their results. Exact NASM, OVMF and QEMU
package pins remain in force; boot/disassembly verification is not claimed for
this run. Retry when the snapshot service recovers, or separately review a
replacement reproducible package baseline.

The checker input now binds the selected tree and subtree with the file
entries. Tests change only provenance, replace the input at checker launch
and corrupt a staged file before the Rust read-back. The latter two run in
the Linux lane with the actual checker binary.

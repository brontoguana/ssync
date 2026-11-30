# SSync development file map

- `README.md` — native usage, passwords, installation, platform scope and verification entrypoints.
- `docs/CONTRACT.md` — native CLI/configuration API and intentional Java migration differences.
- `docs/PROTOCOL.md` — OPAQUE/Noise construction, authenticated transfer state machine, threat model and limits.
- `docs/CRYPTO_REVIEW.md` — cryptographic integration findings, construction analysis, multi-bay risks and repeatable validation.
- `src/auth_tests.rs` / `tests/podman/crypto.py` — authenticated record faults, key/context binding and real handshake-stage fault matrix.
- `docs/SECURITY_REVIEW.md` — security/correctness findings, fixes, remaining trust boundaries and review evidence.
- `tests/fs_durability.rs` / `tests/podman/review.py` — injected directory-sync failures and multi-user path-trust/DNS/comparison-disclosure regressions.
- `docs/VALIDATION.md` — concrete test evidence, efficiency, platform scope and completed public release verification.
- `IMPLEMENTATION_PLAN.md` — accepted requirements and historical implementation sequence; final contract is in docs/CONTRACT.md.
- `PORT_REVIEW.md` — original source assessment and Java reference verification history.
- `Cargo.toml` / `Cargo.lock` — Rust package, minimum toolchain and pinned dependencies.
- `src/main.rs` / `src/lib.rs` — executable dispatch and native library modules.
- `tests/podman/sharing.py` — shared-directory defaults, independent local `sole-owned` checks, backup preflight, shared-config warnings and strict/private config regressions.
- `src/links.rs` — bounded configuration-name projection, source-link planning, no-follow descriptions, hardlink relationships and projected-name collision checks.
- `tests/podman/links.py` — source symlink/hardlink descriptions, recreation, filters, collisions, mode override precedence and backups.
- `src/cli.rs` — local directory policy, qualifiers, Java-compatible aliases, password inputs, structured/topic help, guidance and local-only commands.
- `src/auth.rs` — unbiased Base58 generation, OPAQUE/Argon2id, Noise confirmation, shared transfer IDs, diagnostics negotiation and bounded framing.
- `src/fs.rs` — Linux openat2 capabilities, trusted write ancestry, device/mount-alias checks, reserved-state scan exclusions, configured-credential identity protection, durable directory operations, private receiving partials, receiver capacity checks, exact-root advisory locks and atomic replacement.
- `tests/podman/config_protection.py` — inert configuration copies, projected collisions, mirror preservation, reserved-state exclusions, password-file/alias protection, dry runs and backups.
- `tests/podman/permissions.py` — source file/directory modes, unchanged contents, failure finalization, per-entry error reports, read-only directories, dry runs, backup modes and legacy-peer refusal.
- `src/transfer.rs` — fixed 200,000-byte pipeline, verified resume, layouts, filters, verified-state deletion and authenticated per-entry failure reports.
- `src/backup.rs` — private line configs/templates, password-selected upload-only bays, bounded independent multi-server backup cycles.
- `install.sh` — checksum-verified latest Linux release bootstrap, then native installation.
- `tests/podman/bootstrap.py` — installer checksum/download failure preservation in a disposable peer.
- `tests/podman/compatibility.py` — ordinary/backup interoperability with 4.1.4 and later, plus older peer refusal before data changes.
- `tests/podman/backup.py` — real backup fanout, defaults, isolation, failures, encryption, resume and malicious peer tests.
- `src/runtime.rs` — listening/connecting independently of data direction, persistent operation, per-source handshake admission, authenticated transfer slots, cancellation and config failure reporting by line.
- `src/management.rs` — native local install/update/uninstall and ownership attached atomically to the executable.
- `tests/parsers.rs` — 20,000 seeded parser mutations and path-contract boundary tests.
- `tests/TEST_MATRIX.md` — required feature/security gate inventory and disposition references.
- `tests/podman/lab.py` / `tests/podman/README.md` — labelled rootless two-peer lifecycle, small/large profiles and procedures.
- `tests/podman/application.py` — actual transfers, layouts and measured delta cases.
- `tests/podman/security.py` / `tests/podman/proxy.py` — wrong-password, replay/tamper, metadata rejection, resume and scoped deletion tests.
- `tests/podman/lifecycle.py` — continuous/concurrent operations, mutation, races, disk-full and cancellation.
- `tests/podman/inputs.py` — PTY/password inputs, exact command pairs, config concurrency, throttling and IPv6.
- `tests/podman/oversized.py` — independent sender/receiver manifest limits, saved-command opt-in, verification, mirroring and oversized backups.
- `tests/podman/advanced.py` — many/deep/control-named files, link targets, rotation, private resume-state limits, insertion and killed/tampered resume.
- `tests/podman/management.py` — disposable release-server fixture and atomic native management failure tests.
- `tests/podman/large.py` — bounded multi-GiB profile, high-offset deltas and root-owned default installation.
- `tests/large_file_backup.py` — disk-backed backup over 16 GiB, interrupted resume, full checksum verification and ordinary-transfer comparison.
- `examples/adversary.rs` — test-only authenticated malicious peer; source is included but no helper executable is distributed.
- `scripts/notices.py` / `THIRD_PARTY_NOTICES.txt` / `LICENSE` — public dependency provenance/notices embedded in the binary and distributed with archives.
- `CHANGELOG.md` — tracked changes.
- `.gitignore` — prevents private references, logs and generated artifacts entering public history.
- `TRACKING.md` / `DEBUGLOG.md` — ignored recent analysis and raw run evidence.

Local private references, not published or needed for native builds:

- `ssync-codebase/sh-additional/Tools/src/main/java/com/shelp/ssync/SSync.java` — Java 3.3 CLI/alias/layout reference.
- `ssync-codebase/simplehelp_new/Utils_ExtendedCore/src/main/java/utils/files/FileMirror.java` — original 200,000-byte transfer/deletion/mtime behavior.
- `ssync-interop-kit/README.md` / `ssync-interop-kit/verify.py` — runnable Java behavior oracle for any further migration questions.
- `scripts/build-release.py` — versioned static Linux assets, source archive, dependency notices, source-commit manifest, tested-binary hash gate and SHA-256 checksums from committed source.
- `tests/podman/longrun.py` — encrypted progressing transfer beyond socket idle deadline, with deterministic byte-rate proxy delay.
- `tests/podman/public_smoke.py` — post-publication integrity/native install/update/uninstall smoke in the existing disposable peer, with scoped temporary egress and cleanup.

- `tests/podman/receiver_limits.py` — idle-handshake isolation, receiver lock, crash recovery, shared failure IDs, disk-cutoff messages and safe resume and backup headroom/concurrency regressions.
- `tests/podman/handles.py` — persistent send/receive/backup descriptor and disk-space regressions, with deleted-file positive control, interruptions, resume and external unlink races.

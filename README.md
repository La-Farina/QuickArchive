# QuickArchive 0.1.6

QuickArchive packs arbitrary file bytes and directory trees into one editable, password-protected Linux archive. The CLI, codecs, cryptography and embedded database use Rust implementations. Build on your machine for native AArch64 or x86-64. The release was exercised on x86-64 Linux.

## Build and install

Use Rust 1.89 or newer, Cargo and your normal system linker. Cargo downloads the locked dependencies on the first build.

```bash
cargo test --release --locked
cargo install --path . --locked
quickarchive --version
```

Cargo's default install directory is `~/.cargo/bin`. To run directly from the project, use `cargo build --release --locked` and `./target/release/quickarchive`.

New archives use the **.qa** extension. Both `create` and `tighten` append it when omitted. Open existing archives by their exact path. Existing .fold archives can be renamed to .qa without recompression. The original FOLDARC_PASSWORD_FILE and FOLDARC_NEW_PASSWORD_FILE variables are accepted as fallbacks.

## First archive

From a QuickArchive source checkout, the following commands archive the source tree, check its contents and restore it into a new directory. Use the same password at each prompt.

```bash
quickarchive create example.qa src
quickarchive stats example.qa
quickarchive verify example.qa
quickarchive extract example.qa example-restored
diff -qr src example-restored/src
```

## Commands

| Command | Result |
|---|---|
| `quickarchive create backup.qa project photos` | Create an archive containing both named roots. Prompts twice for the password. |
| `quickarchive add backup.qa notes.txt` | Add a file or directory at the root. Existing members with the same name cause the operation to fail. |
| `quickarchive add backup.qa --at project/notes.txt notes.txt` | Add one input at the named path inside an existing directory. |
| `quickarchive add backup.qa --strip-metadata clip.mp4` | Keep bytes, path, type and integrity information. Skip optional filesystem attributes for this input and its descendants. |
| `quickarchive replace backup.qa project/main.rs revised.rs` | Replace a file or subtree in place. Also accepts `--strip-metadata` before the member name. |
| `quickarchive remove backup.qa photos/old.jpg` | Remove a member or subtree. Drop unreferenced chunks and compact the archive. |
| `quickarchive delete backup.qa` | Permanently delete the entire archive after unlocking it. |
| `quickarchive list backup.qa` | Show type, content length and escaped member path. Directories and links have zero stored file-content length. |
| `quickarchive extract backup.qa restored` | Restore the whole archive into a new directory. Its parent must exist. |
| `quickarchive extract backup.qa single project/main.rs` | Restore only the selected file or subtree, keeping its archive-relative path. |
| `quickarchive stats backup.qa` | Show total regular-file bytes, complete archive length, and percentage saved. A negative value means expansion. |
| `quickarchive verify backup.qa` | Authenticate the catalog, read every member, decode its chunks and check file lengths and content hashes. |
| `quickarchive passwd backup.qa` | Change the password by rewriting the key header. |
| `quickarchive tighten old.qa compact.qa` | Read a legacy or compact archive, recompress its members, and verify a new compact archive under the same password. The destination must be new. |
| `quickarchive bench input.tar` | Compare the byte counts of all implemented compression pipelines on this input. Excludes deduplication, encryption and catalog overhead. |
| `quickarchive --help` | Show command syntax. |

Use `--` before source names that match an option. To mix metadata policies, create the archive with one group, then add the other group using the desired flag. An existing ZIP or TAR supplied as input is preserved byte for byte as one member. Pack the source directory to edit its individual files. Keep the output archive outside all input trees.

For unattended runs, set `QUICKARCHIVE_PASSWORD_FILE` to a protected one-line file outside the input tree. For password changes, also set `QUICKARCHIVE_NEW_PASSWORD_FILE`. Interactive prompts disable terminal echo.

## Compression and edits

Each regular file is read in blocks of 1,048,320 bytes. Fixed boundaries allow block sharing across files in the same archive. Inserting a byte near the start of a file may shift later boundaries. Each unique block runs through the pipeline registry in `src/codec.rs`. QuickArchive compares stored bytes, Brotli quality 11, best-level DEFLATE, pure-Rust LZMA2, bzip2, PPMd7 at orders 6, 10 and 16, byte deltas, a repeating-seed codec, a 16-bit delta and byte-plane transform, and selected two- and three-stage combinations. It counts pipeline framing, saves the smallest candidate, and checks its decoded bytes before storing it. The repeating-seed codec can encode a partial final repetition. To add a codec, assign a new stable stage ID, implement both directions, register the supported chains, and run the pipeline tests and bench. Readers need support for every ID used in their archives.

New archives store encrypted chunks back-to-back. Consecutive references to the same chunk are represented by a repeat count. The encrypted catalog uses variable-width integers and stores the smallest measured result across raw bytes, DEFLATE, Brotli (qualities 9 and 11), bzip2 and three PPMd7 orders. Up to 4 MiB of unique small chunks can share compression in the catalog. Binary chunks up to 1 KiB and NUL-free UTF-8 chunks up to 256 KiB qualify. The catalog groups bytes in pathname order, uses short local references, and derives inline identities and whole-inline-file hashes from authenticated content on read. Larger chunks have independent payload records. The two control regions reserve 432 bytes in total, and the second region sets a 4,312-byte minimum archive length. Edits append new chunks, sync a new catalog and publish its pointer. Automatic compaction fills holes with ciphertext from the tail, publishes the updated locations, then trims the file. Unaffected chunks stay in place. Two authenticated pointers in separate 4 KiB sectors provide checkpoints. An interruption after the first checkpoint can leave the edit committed with extra space, which the next edit reclaims.

For eligible chunks of at least 16 KiB, QuickArchive samples content near both ends to find candidate base chunks in the same archive. It tries prefix/suffix reuse, compressed XOR differences for equal lengths, and copy/literal instructions for moved or inserted ranges. It verifies a winning delta before storage. A delta references one independent base. Removing the last direct reference to a base promotes a surviving revision and rewrites the affected records as part of the edit. The comparisons and rebuilding can increase CPU time. Files that go through independent re-encoding may share too few exact byte ranges for this method to help.

QuickArchive 0.1.6 reads and edits archives created by versions 0.1.0 through 0.1.5 using their original layout and codec set. Use `tighten` to migrate a copy. Conversion streams and verifies each source member, generates fresh archive keys, checks every member of the new archive, then publishes the output. Archives created or tightened by this version require QuickArchive 0.1.6 or newer. All opens require write access and an exclusive file lock.

## Integrity and password changes

Argon2id v1.3 uses 64 MiB, three iterations, one lane and a fresh 16-byte salt to derive a wrapping key. The archive has a random 256-bit master key. HKDF-SHA-256 derives separate keys for payload encryption, catalog records and archive-local identifiers. XChaCha20-Poly1305 authenticates encrypted records using fresh random 24-byte nonces. Keyed BLAKE3 identifiers support archive-local deduplication. Each file also has an encrypted ordered-content hash.

Two aligned header slots support a recoverable password change. The new wrapped key is synced before the previous slot is cleared and synced. On reopening after interruption, the newest intact slot wins. A successful unlock also clears leftover inactive slot data. Previous archive copies or filesystem snapshots retain the keys they contained. Password rotation cannot revoke access for someone who already obtained the master key. Archive length and storage layout are observable. This is a new archive implementation without an independent security audit.

## Filesystem support and scale

Normal mode preserves raw Linux path bytes, directory structure including empty directories, link targets, ordinary permission bits, the sticky bit, access and modification times, and readable user.* extended attributes. Extraction uses a new private staging directory, writes files before creating symlinks, then publishes under a new name. Symlinks may point outside the archive when used later. Unsupported attributes on a destination can cause extraction to fail.

Owner/group IDs, ACLs, security attributes, setuid/setgid restoration, creation time, sparse extents, and hard-link identity are outside this version's metadata coverage. Hard-linked regular files share payload chunks and restore as separate files. Devices, sockets and FIFOs produce an error. For live databases, archive a consistent snapshot or export. QuickArchive detects ordinary changes to files during reading but provides no filesystem-wide snapshot.

Sizes and offsets use 64-bit values. The format has one volume and sets no user-configured total size cap. Filesystem, redb, available storage, RAM and runtime impose practical limits. File content is streamed. The compact catalog is held in RAM. Its memory requirement grows with the number of paths, distinct chunks and extent records. Encoding or decoding the catalog temporarily needs additional buffers. Terabyte and petabyte runs are unverified.

## Source compression in 0.1.6

The input was a nine-file Rust source snapshot totaling **86,943 bytes**. The sizes below include the complete archive. The Gentoo comparison used the same archived files before and after running `quickarchive tighten`.

| Run | Archive bytes | Space saved |
|---|---:|---:|
| Original Gentoo archive | 22,927 | 73.63% |
| QuickArchive 0.1.6 on Gentoo, verified after conversion | **17,068** | **80.37%** |
| QuickArchive 0.1.6 on the development machine | 17,006 | 80.44% |
| Encrypted solid 7z, maximum preset | 20,288 | 76.67% |
| tar.bz2, level 9 | 18,994 | 78.15% |

`stats` calculates savings as 100 × (1 − archive bytes / original regular-file bytes). To reproduce the Gentoo comparison on an existing archive, run `quickarchive tighten source-test.qa source-test-v016.qa` and compare the two `stats` outputs. Results depend on the input and stored metadata.

Source files up to 256 KiB can now share one compression context within the existing 4 MiB limit. Additional codec trials may take longer, particularly on incompressible data. Each PPMd trial uses its own 8 MiB model, with the trials run sequentially.

## Earlier format measurements (0.1.4)

Measured on x86-64 Linux. Original size sums the regular file contents. Archive size includes encryption, filenames, filesystem metadata and the index. All examples used normal metadata and were extracted and byte-compared.

| Input | Original bytes | Archive bytes | Space saved |
|---|---:|---:|---:|
| Test-pattern frame exported as BMP | 388,854 | 28,706 | 92.62% |
| 256 short JSON files | 24,320 | 4,312 | 82.27% |
| Four MP4 copies with distinct trailing metadata | 686,932 | 171,334 | 75.06% |
| FoldArc 0.1.3 Rust source directory | 68,597 | 18,688 | 72.76% |
| Same frame as PNG | 36,076 | 35,495 | 1.61% |
| One MP4 | 171,719 | 170,872 | 0.49% |
| Random bytes | 4,194,304 | 4,195,363 | −0.03% |

The JSON workload previously occupied 22,579 bytes under 0.1.3. The four MP4 variants previously occupied 681,859 bytes. Their encoded video streams are identical and the final MP4 boxes differ. These tests demonstrate shared-data savings. Independent videos generally have much less reusable data. Lossless compression cannot guarantee a positive reduction for every input. Small archives have a 4,312-byte minimum. Use `quickarchive stats ARCHIVE` for the actual result.

## License

QuickArchive is free software. You can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

The SPDX license identifier is `GPL-3.0-or-later`. The complete GNU GPL version 3 text is included in [LICENSE](LICENSE). Third-party dependencies retain their respective licenses.

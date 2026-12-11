---
title: Glossary
description: Canonical Bottomless domain vocabulary used across the CLI, documentation, and source code.
---

Bottomless uses a fixed canonical vocabulary (defined in `GLOSSARY.md` at the repository root) so CLI output, documentation, and code refer to each concept unambiguously.

| Term | Definition |
| --- | --- |
| **Volume** | A single virtual filesystem backed by one remote storage prefix and one local metadata store. |
| **Chunk** | An immutable, content-addressed slice of file bytes identified by its keyed BLAKE3 digest. |
| **Pack** | An immutable remote `.bpack` object combining one or more compressed, encrypted **Chunks**. |
| **Inline Payload** | Small file bytes (`<= 4 KiB`) stored directly inside SQLite metadata rather than as a **Chunk**. |
| **Local Cache** | The bounded local storage area on the host holding hydrated **Chunks** and uncommitted **Dirty Chunks** for a **Volume**. |
| **Dirty Chunk** | A locally written **Chunk** not yet durably committed to a remote **Pack**. |
| **Pin** | A user-declared rule anchored to an inode (a file or directory subtree) requiring its **Chunks** to remain in the **Local Cache** and exempting them from automatic eviction. |
| **Hydrate** | Materializing a remote **Chunk** into the **Local Cache**. |
| **Evict** | Removing a clean, remotely backed **Chunk** from the **Local Cache** while preserving its metadata in the **Volume**. |
| **Lease** | A monotonic fencing generation asserting that one host is the sole active writer for a **Volume**. |

# ADR 007 · Measured relay buffers and bounded clamd probes

Accepted for further preview testing. See [paired trials and caveats](../performance-analysis.md).

1. Increase only the opaque tunnel's upstream-to-client copy buffer from 8 to 32 KiB. Keep 8 KiB for uploads. Set inspected upstream read capacity to 16 KiB, up from 8. This spends an additional 24 KiB per tunnel or 8 KiB per inspected session. At 256 simultaneous sessions of one kind, the incremental capacities are 6 MiB or 2 MiB respectively, excluding allocator and kernel overhead. Retain the existing 32 KiB cleartext origin reader.
2. Poll PING and the first VERSION concurrently under one admission permit and the existing wall-clock deadline. At most two simultaneous client sockets per clamd permit. Each logical scan still uses four commands on fresh sockets when clean. Keep post-scan validation. Benchmark server queue occupancy before broad rollout.
3. Keep YARA fast mode off, a fresh scanner per blocking job, restrictive rules and selective caching. A one-literal scan beat a large warm-cache hit in this workload. Increasing the default cache threshold lacks evidence. Avoid persistent IDSESSION, cross-job scanner reuse, new allocators, hardware pinning and alternate reactors until their extra state and failure modes have supporting data.
4. Use bounded atomics and a local text conversion tool. Keep unauthenticated remote admin and metric listeners disabled. Treat sampled histogram totals as approximate during concurrent updates.

Revert the individual tuning if a dedicated test shows material regression, a capacity budget cannot absorb the buffers or concurrent clamd probes exhaust the daemon. Preserve every enforcement check on rollback.

# Frozen Binary Recovery Fixtures (v1 + v2 Full 8-Format ABI Matrix)

Compatibility-locked on-disk binary fixtures verified via live production loaders
by `ByteFuseTosFuseP28Test` and `ByteFuseTosFuseP57P62Test`:
- `framed_disk_cache_v1.bin`: Dual-CRC32C (Castagnoli) `DiskCachePageHeader` v1 pages.
- `unlink_wal_v1.wal`: `UnlinkIntentJournal` v1 PREPARE/COMMIT replay log.
- `mmap_node_table_v2.bin` (+ `mmap_node_table_v2.wal`): `MmapNodeTable` v2 binary node table + tombstones.
- `global_meta_store.bin`: `MmapFlatTable` fixed-VA dual-header v1 binary table (`reserved_va_size`).
- `oplog_store.bin`: `CrashSafeOpLog` binary PREPARE/COMMIT WAL.
- `persisted_dir_cursor.bin`: `PersistedDirCursorStore` tear-safe A/B dual-slot binary file.
- `persist_slot_table.bin`: `MmapPersistSlotTable` 2-phase binary slot table.
- `vhost_device_state.bin`: `VduseReconnectLog` v5 binary mmap state.

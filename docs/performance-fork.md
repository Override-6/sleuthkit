# Performance changes in this fork

This fork makes adding a disk image to a case, and reading it during analysis,
faster. This document explains each change: what was slow, what the
measurements showed, why it was done this way, what it costs, and what was
tried and dropped.

All measurements come from **one machine** (Intel i7-13700H, 20 logical
processors, 32 GB RAM, Windows 11) and **one image** (a 27 GB Windows NTFS disk
in E01 format, about 715,000 files), with one or two runs per setting. Take
them as a description of what was observed, not as a benchmark suite.

## Summary: adding an image to a case

| Version | Time |
|---|---|
| Before | 161.7 s |
| With bulk inserts and a writer thread | 107.7 s |
| ... and the image block cache | 70 to 83 s |
| ... and larger transactions with a larger SQLite page cache | 41.8 to 42.8 s |

## 1. Several threads can read one E01 image

**Problem.** `tsk_img_read()` held one lock per image while the image was read
and decompressed, and the EWF code used a single libewf handle. A random read
test gave about 180 MB/s with 1 thread and with 12 threads.

**Change.** Image types that do their own locking set `read_is_thread_safe`.
EWF images keep a pool of up to 64 libewf handles (a libewf handle must not be
used by two threads at once), opened when needed, each with its own lock.

**Cost.** Each additional handle has its own libewf state in memory.
`TSK_EWF_MAX_HANDLES=1` restores the single handle behavior.

## 2. Block cache for E01 images

**Problem.** Listing the files of the test image needs about 930 MB of
distinct data, but 20.3 GB were read and decompressed: each block about 22
times. Sleuth Kit asks for small scattered pieces (mostly 1 KB MFT records,
2.4 GB of requests in total), and the cache in `TSK_IMG_INFO` holds only 32
blocks of 64 KB (2 MB). About 78 s of the work went into reading and
decompressing.

**Choosing the design.** The read requests of a whole run (2.1 million) were
recorded and replayed against cache sizes:

| LRU cache | 64 KB blocks, read from image | 32 KB blocks, read from image |
|---|---|---|
| 2 MB (original size) | 18.9 GB | |
| 64 MB | 5.3 GB | 3.6 GB |
| 256 MB | 3.0 GB | 2.2 GB |
| 512 MB | 2.1 GB | 1.4 GB |
| 1 GB | 0.96 GB | 0.71 GB |

32 KB aligned blocks, the size that E01 files usually compress, waste much less
than 64 KB blocks starting at any sector. 256 MB removes most of the repeated
work; four times the memory would gain little more.

**Change** (`tsk/img/img_io.c`). For thread safe image types, reads of up to
64 KB are served from a cache that

- uses 32 KB blocks aligned on 32 KB,
- is 8-way set associative, so a block is found without scanning the cache,
- has 64 locks, and never holds one while reading the image,
- keeps all blocks in one allocation.

Other image types use the original cache and code. Larger reads bypass the
cache, as before.

**One allocation matters.** The first version allocated each block separately.
It was fine while adding an image, which uses one thread, but with 12 threads
it was *slower than no cache*. Random read test, 12 threads:

| Variant | Throughput |
|---|---|
| Block cache off | about 520 to 545 MB/s |
| 256 MB, one allocation per block | about 310 MB/s |
| 256 MB, one allocation for all blocks | about 735 to 745 MB/s |

**Cost.** Up to 256 MB of native memory per open image, outside the Java heap.
The block memory is reserved when the cache is created and not cleared, so the
operating system only provides what gets used. `TSK_IMG_CACHE_MB` sets the
size in MB; `0` disables the cache.

**Tried and dropped.** Only raising `TSK_IMG_INFO_CACHE_NUM`: that cache is
searched entry by entry, and with 1,024 entries (64 MB) 7.9 GB were still
read, without a measurable gain in total time.

## 3. Writing the case database while adding an image

All of this is in `TskCaseDbBridge` and applies to SQLite case databases.
PostgreSQL cases get the writer thread but otherwise behave as before.

**Fewer statements.** Each file used to take one statement per row, plus a
`SELECT last_insert_rowid()` for the object, the timeline description and each
timeline event. Object and description IDs are now assigned in Java and the
rows are inserted with JDBC batches. This is safe because the transaction holds
the case database write lock. If a batch fails, it is rolled back, the cached
directory IDs are restored, and the files are added one at a time as before, so
that a bad file does not lose the others.

**Writer thread.** The native code parses the file system while another thread
writes the previous files. At most 4 batches wait to be written. All other
database calls of the add image process wait for the writer first.

**Larger transactions and page cache.** SQLite writes a changed index page
once per transaction, and its default page cache is about 2 MB. Batches grew
from 500 to 10,000 files, and the writing connection gets a 64 MB page cache.

| Batch size, page cache | Total time |
|---|---|
| 500, default | 70.5 s |
| 500, 256 MB | 66.8 s |
| 5,000, default | 50.2 s |
| 5,000, 64 MB | 45.9 s |
| 20,000, 64 MB (or 256 MB) | 40.1 s |

10,000 was chosen over 20,000 because other database users have to wait while a
transaction is open, which matters when analysis runs while the image is still
being added. That waiting time was not measured.

**Cost.** New files reach the "files added" callback in groups of 10,000
instead of 500. The connections used for writing keep a page cache of up to
64 MB.

**Tried and dropped.** Creating the indexes after loading instead of updating
them on each insert saved about 4% (108.5 s to 103.9 s, before the larger
transactions). That is not worth the code needed to recreate indexes after a
crash.

## 4. Reading the case database while it is written

**Problem.** One read/write lock guards an SQLite case database. It is fair, so
while a writer waits, new readers queue behind it. During ingest, long file
searches and many small write transactions made quick reads, such as listing a
directory, wait for slow ones, and most ingest threads had nothing to do.

**Change.** SQLite case databases on local disks use write-ahead logging (WAL),
and readers no longer wait for writers. Writers still take turns on the same
lock. Readers only share a second lock, which closing the case and emptying the
log take.

**What made this safe.** The old lock protected more than SQL statements, so
its uses were reviewed (201 read sections, 96 write sections):

- `addReport()` and `deleteReport()` made two changes without a transaction,
  which readers could now have seen half done. Both use a transaction now.
- `copyCaseDB()` copies only the database file, so the log is written into it
  first.
- `CaseDbAccessManager.insert()` and `update()` with a prepared statement now
  take the write lock.
- A cache of frequently used content, filled by readers, is now a concurrent
  map.
- Some readers need a second connection while holding one, so the connection
  pool grew from 20 to 100 connections.

Some update loops that are not in a transaction can now be seen partly done,
each row being valid.

**The log has to be limited.** SQLite can only start its log again when no
reader uses it. With readers that keep overlapping, it grew to 2.3 GB in a
90 second stress test. Its size is now checked every second:

- Above the limit (256 MB), the log is written into the database, first while
  writers continue, then with writers held back for the rest.
- Above four times the limit, it is also emptied, with writers held back while
  SQLite waits for the reads that still use it.

Readers are never held back. Two earlier versions did hold them back, and
ingest froze whenever one read took long. The limit is therefore a target, not
a hard maximum; the largest size with the current version was not measured.

**Compatibility.** Network drives, where WAL does not work, keep the old
behavior (`\\server` paths and drives mapped with `net use` are detected). A
closed case goes back to a single database file in the usual journal mode,
unless something else still has it open. `-Dtsk.sqlite.concurrentReads=false`
turns the feature off; `-Dtsk.sqlite.logLimitMB` changes the log limit.
`Content.getChildren()` also queries artifacts; the new
`SleuthkitCase.getChildFiles()` returns only the files.

**Tested.** The 29 Sleuth Kit tests that need no disk image pass before and
after. A stress test ran 24 writing threads (artifacts, files, reports, custom
tables) and 24 reading threads for 90 s, checking that nothing half written is
visible, that every write is there afterwards, that a copy taken while open is
complete, and that the database passes `PRAGMA integrity_check` and reopens.
It passed with and without the feature, and with a low log limit that forces
frequent checkpoints.

| 90 s stress test | Reads | Writes (about) |
|---|---|---|
| Without | 2,844 | 25,000 |
| With | 94,565 | 39,000 |

## 5. Finding files by name

**Problem.** `FileManager.findFiles()` took 8 to 9 s per name on the test case
(about 734,000 files), even with a warm cache. Recent Activity looks up many
single files by name. For `data_source_obj_id = ?` SQLite chose an index on
that column, which on a case with one large data source means visiting almost
every row one by one through the index. Names were also compared with `LIKE`,
which cannot use an index.

**Change.**

- A name without wildcards is compared with `LOWER(name) = LOWER(?)`, and a
  new index on `lower(name)` serves it. New cases get the index when created,
  existing SQLite cases when opened.
- The data source column is written `+data_source_obj_id` in these searches,
  so that SQLite does not use its index.

| One search by name | Time |
|---|---|
| Before | 8 to 9 s |
| Without the data source index | 0.65 s |
| With the name index | under 1 ms |

**Cost.** Building the index took 1.8 s and added about 15 MB to the test
case. Existing cases are changed when this library opens them.

**Checked.** 426 searches with the new methods matched the same 1,277,447 files
as the previous rules. Searches with wildcards still scan the table (about
0.2 s on average over that comparison).

An existing limit is unchanged: `findFilesExactNameExactPath()` does not find
a directory whose name contains a dot, because it also requires the extension
taken from that name, and directories are stored without one.

## 6. Windows: use the segment heap

Many threads reading an E01 image wait on each other in the classic Windows
heap. A 20 thread read test went from about 380 MB/s to about 925 MB/s when the
program used the segment heap. This is a setting of the program that loads the
library, not of the library itself: see
[the Autopsy fork's notes](https://github.com/Override-6/autopsy/blob/develop/docs/performance-fork.md).

## 7. An unknown type no longer replaces a type

**Problem.** `AbstractFile.save()` writes the changed fields of an object that
may have been read long before. During ingest, Recent Activity saved
`application/x-brotli` on a file, and file type detection, holding an older
copy of the record, then saved `application/octet-stream` over it. In one test
run, 10 of 20 such files lost their type.

**Change.** Saving `application/octet-stream`, which means that the type is
unknown, only fills in a missing or empty MIME type. The database decides this
in the update itself, so the order and timing of the two saves do not matter.
Any other type is saved as before. A caller can no longer use `save()` to set a
typed file back to unknown.

**Checked.** A test saving through two copies of a record failed before the
change and passes after it, and the next complete run kept all 20 types.

## 8. Deleting a data source

**Problem.** Deleting a data source of a SQLite case, 714,000 files, took hours.
`DELETE FROM tsk_objects WHERE obj_id = <data source>` follows the foreign keys
with `ON DELETE CASCADE` one row at a time, and where the column that refers to
the deleted row has no index SQLite reads the whole table for each deleted row.
`tsk_events` (1.3 million rows) refers to `tsk_event_descriptions` (335,000 rows)
through `event_description_id`, and the only index that has that column has it
second, behind `event_type_id`, so it cannot be used to find the events of a
description: about 450 billion rows read.

**Change.**
- `ForeignKeyIndexes` makes, for the time of the delete transaction, an index
  for each single column foreign key that has none (an index that starts with
  the column, or the row id of the table, counts), in the tables that have rows,
  and drops them before the commit. The schema is not changed.
- `DataSourceDeletion` deletes in the order of the dependencies, with a statement
  for many rows each: the events of the timeline, their descriptions, the files
  in chunks of 50,000 (by deleting their objects, which deletes the files and
  everything that refers to them, and the files below a folder), and then what is
  left of the data source. It is one transaction. PostgreSQL keeps the single
  statement.
- `SleuthkitCaseAdminUtil.deleteDataSource(case, id, progress)` takes a
  `DataSourceDeletionProgress`, which is told the stage (`PREPARING`, `TIMELINE`,
  `FILES`, `FINISHING`) and, for the files, how many are done of how many. A
  receiver that throws does not stop the deletion.

**Measured** (714,000 files, deleted data source passes the integrity check):

| Way | Time |
|---|---|
| One statement | not finished after 10 minutes (stopped) |
| One statement, temporary indexes | 162 s |
| Steps, temporary indexes | 73 to 78 s |

The two ways that finished left the same case database, table by table (57
tables). `DataSourceDeletionTest` and `ForeignKeyIndexesTest` test it.

## 9. Progress of adding files

`AddDataSourceCallbacks.onProgress(filesAdded, estimatedFiles)` is called after
each batch of files is written; the default does nothing. The number of files is
not known in advance and is not the number of inodes (305,000 inodes of an NTFS
file system gave 715,000 files). `TskCaseDbBridge` keeps, for each file system, a
bit set of the inodes that were seen, and projects the number of files from the
files added per inode seen so far, for all of the inodes, once 1,000 inodes were
seen (the number of inodes before that). File systems of more than 64 million
inodes are not followed. In a run of 46 s the projection was within 4 % of the
real number at the end (`ProjectedFilesTest`).

## 10. Giving other writers a turn while adding files

A batch of 10,000 files is written in one transaction because that is the
fastest way (section 3). When other threads wait for the case database, as the
analysis of the files does while a data source is streamed into ingest, the
batch is written in transactions of 2,000 files, in order, and the writing stops
at the first part that fails. Without waiting threads there is one transaction as
before. The case databases of adding the same image with and without a thread
that asks for the lock all of the time are the same table by table (56 of 57
tables identical, the 57th has the time at which the data source was added). In
that test the other thread got the same number of turns per second (about 90)
with 2,000 and with 10,000, so the benefit of the smaller batches is not shown
by it.

## 11. `SleuthkitCase.java` is several files

`SleuthkitCase.java` had 17,000 lines. It is now 776 lines. Its methods, moved
unchanged, are in a chain of abstract classes that it extends, one per subject:
`CaseDbConnections`, `CaseDbManagers`, `CaseDbInitialization`,
`CaseDbSchemaUpgrades` (3 files), `CaseDbAccess`, `CaseDbDataSources`,
`CaseDbArtifactQueries` (2), `CaseDbArtifactAttributes`, `CaseDbArtifactCreation`,
`CaseDbContentQueries` (2), `CaseDbAddContent` (4), `CaseDbFileQueries` (2),
`CaseDbFileResults`, `CaseDbUpdates` (2), `CaseDbTags` (2),
`CaseDbReportsAndIngestJobs` and `CaseDbObserversAndDeprecated`, on top of
`SleuthkitCaseBase`, which has the fields. No file has 1,000 lines. The
connection classes, `PREPARED_STATEMENT`, `ObjectInfo`, `DbCommand`,
`CarvedFileDirInfo` and `RootDirectoryKey` are files of their own.
`SleuthkitCase.java` keeps the constructors and the nested types that are public
(`CaseDbTransaction`, `CaseDbQuery`, `ErrorObserver`, `NewFileSystemFileRequest`).

**API.** All of the 271 public and protected members, with their types, are the
same, checked by reflection on the compiled classes; the methods that come from
the layers are bridge methods in `SleuthkitCase`, so code that was built against
the old class is called the same way. Code in the package that imported
`SleuthkitCase.CaseDbConnection` imports the top level class.

**Behavior.** The case databases of adding an image (with and without waiting
threads) and of deleting a data source are the same, table by table, as before
the split. `SleuthkitCaseStructureTest` checks the public methods, the nested
types and the length of the files.

**Cost.** The layers are a chain, not independent parts: a method of one layer
calls those of others, and 98 abstract declarations in `SleuthkitCaseBase` let the
lower layers call methods defined higher up. A design with objects for the
subjects, which `SleuthkitCase` uses, would be cleaner and is a larger change.

## Verification

- **Same content.** The case database of the original code and of the new code
  were dumped with every object ID replaced by a description of the object it
  refers to. The two dumps (3.1 million records: files, objects and their
  parents, timeline, data block layout, partitions, OS accounts) were
  identical.
- **One difference: ID numbers.** Because up to 10,000 files may be waiting to
  be written when unallocated space files, volumes or OS accounts are added,
  those get lower object IDs than before. The names of unallocated space files
  contain an object ID (`Unalloc_<id>_<start>_<end>`), so they differ by that
  number.
- **Same data.** A test reading 6,000 random regions returned the same checksum
  as the original library with 1, 12 and 16 threads, with a 256 MB cache, a
  1 MB cache (constant replacement) and no cache.
- The Sleuth Kit's own test suites have not been run against these changes.

## Where time still goes

While adding the test image, the parsing thread used about 34 s of processor
time out of about 42 s, and the writer thread about 19 s. So the process is
limited by that single parsing thread. Ideas that have not been tried or
measured:

- decompressing ahead of the parser on other processors;
- `ntfs_get_sds()` searches the security ID table from the start for every
  file (its source comment notes the quadratic cost); remembering results
  could help;
- handing files from native code to Java in groups rather than one JNI call
  per file;
- walking several directories at once, which would need the file system code to
  be thread safe and would change the order of object IDs.

## 12. Reading APFS files with several threads

**Problem.** The APFS code of TSK is not thread-safe: a pool keeps a cache of
blocks (`APFSPool::_block_cache`, a plain `unordered_map`) shared by all that
read through it, and the blocks are shared with `lw_shared_ptr`, whose count is
not atomic. The data model made every read inside a pool take the exclusive
lock of `SleuthkitJNI`, so on a macOS image only one thread read at a time and
all the other threads of the analysis, and the reads of the whole image by the
integrity module, waited behind it (in a dump of the threads, 19 of 20 file
threads and the rest waited on that lock).

**Change.** `ApfsReplicas` opens the same chain of handles (image, pool, file
system) several times, the replicas, which share nothing in the native code.
A read of a file takes the shared lock of `SleuthkitJNI`, as the reads of other
file systems do, and the lock of one replica, the one that is free or the one
that the thread prefers; reads through different replicas run at the same time.
The files are opened in a replica when it first reads them. The replicas are
opened when first needed, and closed with the case. If one can't be opened, the
reads go through the others. The number is half of the processors, from 2 to 8;
`-Dtsk.apfs.replicas=1` gives the old way.

**Measured** (the macOS image of the case, 10.7 GB x 5 segments, with another
analysis running on the same computer; files sampled evenly, first 4 MB of each,
MD5 of what was read): 30,000 files, 768 MB.

| Way | Time |
|---|---|
| 1 replica (old), 8 threads | 25.5 s |
| 8 replicas, 16 threads | 13.4 s |
| 4 replicas, 16 threads | 11.7 s |

The MD5 of all of the reads is the same in the three runs (and in runs of 400
and 6,000 files). The speed is not that of the number of replicas, as the disk
and the other analysis were using the computer; no measurement of a full
analysis was done.

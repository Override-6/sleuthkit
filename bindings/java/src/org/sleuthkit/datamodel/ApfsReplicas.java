/*
 * Sleuth Kit Data Model
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.sleuthkit.datamodel;

import java.util.ArrayList;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Lets the files of an APFS file system be read by several threads at once.
 *
 * The APFS code of TSK is not thread-safe: a pool has a cache of blocks that
 * is not protected and that is shared by all that read through the pool. It
 * is not a problem of the image, which TSK reads with its own lock. So, rather
 * than reading with one thread at a time through the one pool, this class
 * opens the same chain of handles (image, pool, file system) several times,
 * which are the replicas. A replica shares nothing with another, and a thread
 * reads through one replica at a time, with the lock of that replica. Reads of
 * different replicas run in parallel. The data read is the same, since the
 * replicas open the same image, pool and file system.
 *
 * The first replica is the handles that the rest of the data model has. The
 * others are opened when needed, and closed when the case is closed. If one
 * can't be opened, reads go through the replicas that are open.
 *
 * Locking: a thread holds the JNI read lock of {@link SleuthkitJNI} and then
 * the lock of a replica, never the other way round, and never takes the lock
 * of the handle cache while it holds the lock of a replica.
 */
final class ApfsReplicas {

    private static final Logger logger = Logger.getLogger(ApfsReplicas.class.getName());

    /**
     * The number of replicas: the system property tsk.apfs.replicas, or half
     * of the processors, from 2 to 8. 1 means no replicas (the old, single
     * threaded way).
     */
    static final int REPLICA_COUNT = replicaCount();

    private static final Map<Long, ApfsReplicas> BY_FS_HANDLE = new ConcurrentHashMap<>();
    private static final Map<Long, PoolFile> BY_FILE_HANDLE = new ConcurrentHashMap<>();

    private static int replicaCount() {
        int count = Math.max(2, Math.min(8, Runtime.getRuntime().availableProcessors() / 2));
        String configured = System.getProperty("tsk.apfs.replicas"); //NON-NLS
        if (configured != null) {
            try {
                count = Math.max(1, Math.min(32, Integer.parseInt(configured.trim())));
            } catch (NumberFormatException ex) {
                logger.log(Level.WARNING, "Ignoring invalid tsk.apfs.replicas: {0}", configured); //NON-NLS
            }
        }
        return count;
    }

    /**
     * One replica: the handles of the chain, and the lock for reads through
     * it.
     */
    private static final class Slot {

        final ReentrantLock lock = new ReentrantLock();
        /** Handles of files to close, left by threads that did not want to wait for the lock. */
        final java.util.concurrent.ConcurrentLinkedQueue<Long> pendingClose = new java.util.concurrent.ConcurrentLinkedQueue<>();
        long imageHandle;
        long poolHandle;
        long poolImageHandle;
        long fsHandle;
        boolean open;
        boolean failed;
    }

    /**
     * A file of the file system, with its handle in each replica (0 if not
     * open yet).
     */
    static final class PoolFile {

        private final ApfsReplicas owner;
        private final long id;
        private final long fileId;
        private final int attrType;
        private final int attrId;
        private final java.util.concurrent.atomic.AtomicLongArray handles; // each is changed only with the lock of its replica

        private PoolFile(ApfsReplicas owner, int replicaCount, long fileHandle, long fileId, int attrType, int attrId) {
            this.owner = owner;
            this.id = fileHandle;
            this.fileId = fileId;
            this.attrType = attrType;
            this.attrId = attrId;
            this.handles = new java.util.concurrent.atomic.AtomicLongArray(replicaCount);
        }
    }

    private final String[] imagePaths;
    private final int sectorSize;
    private final long poolOffset;
    private final long poolBlock;
    private final long fsOffset;
    private final Slot[] slots;
    private final Set<PoolFile> files = ConcurrentHashMap.newKeySet();

    private ApfsReplicas(long fsHandle, String[] imagePaths, int sectorSize, long poolOffset, long poolBlock, long fsOffset) {
        this.imagePaths = imagePaths;
        this.sectorSize = sectorSize;
        this.poolOffset = poolOffset;
        this.poolBlock = poolBlock;
        this.fsOffset = fsOffset;
        this.slots = new Slot[REPLICA_COUNT];
        for (int i = 0; i < slots.length; i++) {
            slots[i] = new Slot();
        }
        slots[0].fsHandle = fsHandle;
        slots[0].open = true;
    }

    /**
     * Makes the replicas of a file system of a pool, whose handle is the
     * first. Does nothing if replicas are off.
     */
    static void register(long fsHandle, String[] imagePaths, int sectorSize, long poolOffset, long poolBlock, long fsOffset) {
        if (REPLICA_COUNT > 1 && imagePaths != null) {
            BY_FS_HANDLE.put(fsHandle, new ApfsReplicas(fsHandle, imagePaths.clone(), sectorSize, poolOffset, poolBlock, fsOffset));
        }
    }

    static ApfsReplicas forFileSystem(long fsHandle) {
        return BY_FS_HANDLE.get(fsHandle);
    }

    static ApfsReplicas replicasOfFile(long fileHandle) {
        PoolFile file = BY_FILE_HANDLE.get(fileHandle);
        return file == null ? null : file.owner;
    }

    static PoolFile forFile(long fileHandle) {
        return BY_FILE_HANDLE.get(fileHandle);
    }

    private static final java.util.concurrent.atomic.AtomicLong NEXT_FILE_HANDLE = new java.util.concurrent.atomic.AtomicLong(-1);

    /**
     * A handle for a file of the file system. It is not a native handle, as no
     * native file is opened until the file is read, and in the replica that
     * reads it: it is negative, and a native handle never is.
     */
    static long newFileHandle() {
        return NEXT_FILE_HANDLE.getAndDecrement();
    }

    /**
     * Saves the metadata text of a file, through a replica.
     */
    void saveMetaData(PoolFile file, String path) throws TskCoreException {
        int index = acquire();
        try {
            SleuthkitJNI.saveFileMetaDataTextNat(fileHandle(file, index), path);
        } finally {
            slots[index].lock.unlock();
        }
    }

    /**
     * Takes the lock of the first replica, for what uses the first handles
     * directly.
     */
    void lockFirst() {
        slots[0].lock.lock();
    }

    void unlockFirst() {
        slots[0].lock.unlock();
    }

    /**
     * Keeps a file that was opened in the first replica, whose lock the caller
     * holds, for the reads.
     */
    void addFile(long fileHandle, long fileId, int attrType, int attrId) {
        PoolFile file = new PoolFile(this, slots.length, fileHandle, fileId, attrType, attrId);
        files.add(file);
        BY_FILE_HANDLE.put(fileHandle, file);
    }

    /**
     * Reads a file through a replica that no other thread is using, or waits
     * for the one that the thread prefers.
     */
    int read(PoolFile file, byte[] buffer, long offset, long len) throws TskCoreException {
        int index = acquire();
        try {
            long handle = fileHandle(file, index);
            return SleuthkitJNI.readFileFromStart(handle, buffer, offset, len);
        } finally {
            slots[index].lock.unlock();
        }
    }

    /**
     * Reads the slack of a file through a replica.
     */
    int readSlack(PoolFile file, byte[] buffer, long offset, long len) throws TskCoreException {
        int index = acquire();
        try {
            return SleuthkitJNI.readFileFromSlack(fileHandle(file, index), buffer, offset, len);
        } finally {
            slots[index].lock.unlock();
        }
    }

    /**
     * Closes the handles of a file in all of the replicas.
     */
    void closeFile(PoolFile file) {
        files.remove(file);
        BY_FILE_HANDLE.remove(file.id);
        for (int i = 0; i < slots.length; i++) {
            if (file.handles.get(i) == 0) {
                continue; // not open in this replica: do not wait for the lock of a replica that is reading
            }
            Slot slot = slots[i];
            long handle = file.handles.getAndSet(i, 0);
            if (handle == 0) {
                continue;
            }
            if (slot.lock.tryLock()) {
                try {
                    SleuthkitJNI.closeFileNat(handle);
                } finally {
                    slot.lock.unlock();
                }
            } else {
                // The replica is reading: closing does not wait for it, the
                // next thread that holds its lock closes the handle.
                slot.pendingClose.add(handle);
            }
        }
    }

    /** Closes the handles that were left to close; the caller holds the lock of the slot. */
    private static void closePending(Slot slot) {
        Long handle;
        while ((handle = slot.pendingClose.poll()) != null) {
            SleuthkitJNI.closeFileNat(handle);
        }
    }

    /**
     * Returns the index of a replica, locked and open.
     */
    private int acquire() {
        int count = slots.length;
        int preferred = (int) (Thread.currentThread().threadId() % count);
        for (int i = 0; i < count; i++) {
            int index = (preferred + i) % count;
            Slot slot = slots[index];
            if (slot.failed) {
                continue;
            }
            if (slot.lock.tryLock()) {
                if (ensureOpen(slot)) {
                    closePending(slot);
                    return index;
                }
                slot.lock.unlock();
            }
        }
        // All are busy: wait for the preferred one, or the first, which is always open.
        int index = slots[preferred].failed ? 0 : preferred;
        slots[index].lock.lock();
        if (!ensureOpen(slots[index])) {
            slots[index].lock.unlock();
            index = 0;
            slots[0].lock.lock();
        }
        closePending(slots[index]);
        return index;
    }

    /**
     * Opens the chain of handles of a replica, with the lock of the replica
     * held.
     */
    private boolean ensureOpen(Slot slot) {
        if (slot.open) {
            return true;
        }
        if (slot.failed) {
            return false;
        }
        long image = 0;
        long pool = 0;
        long poolImage = 0;
        try {
            image = SleuthkitJNI.openImgNat(imagePaths, imagePaths.length, sectorSize);
            pool = SleuthkitJNI.openPoolNat(image, poolOffset);
            poolImage = SleuthkitJNI.getImgInfoForPoolNat(pool, poolBlock);
            slot.fsHandle = SleuthkitJNI.openFsNat(poolImage, fsOffset);
            slot.imageHandle = image;
            slot.poolHandle = pool;
            slot.poolImageHandle = poolImage;
            slot.open = true;
            return true;
        } catch (TskCoreException | RuntimeException ex) {
            logger.log(Level.WARNING, "Could not open a replica of an APFS file system, reads go through the others.", ex); //NON-NLS
            slot.failed = true;
            if (poolImage != 0) {
                SleuthkitJNI.closeImgNat(poolImage);
            }
            if (pool != 0) {
                SleuthkitJNI.closePoolNat(pool);
            }
            if (image != 0) {
                SleuthkitJNI.closeImgNat(image);
            }
            return false;
        }
    }

    private long fileHandle(PoolFile file, int index) throws TskCoreException {
        long handle = file.handles.get(index);
        if (handle == 0) {
            handle = SleuthkitJNI.openFileNat(slots[index].fsHandle, file.fileId, file.attrType, file.attrId);
            file.handles.set(index, handle);
        }
        return handle;
    }

    /**
     * Closes all of the replicas but the first, and what is open in them. The
     * first is closed with the rest of the handles of the case. The caller
     * holds the JNI write lock, so no thread is reading.
     */
    static void closeFor(long fsHandle) {
        ApfsReplicas replicas = BY_FS_HANDLE.remove(fsHandle);
        if (replicas == null) {
            return;
        }
        for (PoolFile file : new ArrayList<>(replicas.files)) {
            BY_FILE_HANDLE.remove(file.id);
            for (int i = 0; i < replicas.slots.length; i++) {
                if (file.handles.get(i) != 0) {
                    SleuthkitJNI.closeFileNat(file.handles.get(i));
                    file.handles.set(i, 0);
                }
            }
        }
        replicas.files.clear();
        for (Slot slot : replicas.slots) {
            closePending(slot);
        }
        for (int i = 1; i < replicas.slots.length; i++) {
            Slot slot = replicas.slots[i];
            if (slot.open) {
                SleuthkitJNI.closeFsNat(slot.fsHandle);
                SleuthkitJNI.closePoolNat(slot.poolHandle);
                SleuthkitJNI.closeImgNat(slot.poolImageHandle);
                SleuthkitJNI.closeImgNat(slot.imageHandle);
                slot.open = false;
            }
        }
    }
}

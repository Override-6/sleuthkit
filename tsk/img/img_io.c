/*
 * Brian Carrier [carrier <at> sleuthkit [dot] org]
 * Copyright (c) 2011 Brian Carrier.  All Rights reserved
 *
 * This software is distributed under the Common Public License 1.0
 */

/**
 * \file img_io.c
 * Contains the basic img reading API redirection functions.
 */

#include "tsk_img_i.h"

// This function assumes that we hold the cache_lock even though we're not modifying
// the cache.  This is because the lower-level read callbacks make the same assumption.
static ssize_t tsk_img_read_no_cache(TSK_IMG_INFO * a_img_info, TSK_OFF_T a_off,
    char *a_buf, size_t a_len)
{
    ssize_t nbytes;

    /* Some of the lower-level methods like block-sized reads.
        * So if the len is not that multiple, then make it. */
    if ((a_img_info->sector_size > 0) && (a_len % a_img_info->sector_size)) {
        char *buf2 = NULL;

        size_t len_tmp;
        len_tmp = roundup(a_len, a_img_info->sector_size);
        if ((buf2 = (char *) tsk_malloc(len_tmp)) == NULL) {
            return -1;
        }
        nbytes = a_img_info->read(a_img_info, a_off, buf2, len_tmp);
        if ((nbytes > 0) && (nbytes < (ssize_t) a_len)) {
            memcpy(a_buf, buf2, nbytes);
        }
        else {
            memcpy(a_buf, buf2, a_len);
            nbytes = (ssize_t)a_len;
        }
        free(buf2);
    }
    else {
        nbytes = a_img_info->read(a_img_info, a_off, a_buf, a_len);
    }
    return nbytes;
}

/*
 * Block cache for image types whose read function is thread safe (those that
 * set read_is_thread_safe).
 *
 * Walking a large file system asks for many small, scattered pieces (such as
 * 1 KB MFT entries) of a much larger area than the TSK_IMG_INFO cache holds,
 * which makes a compressed image format decompress the same data over and
 * over. This cache is much larger, uses aligned blocks of the size that the
 * EWF format compresses, finds a block without scanning the whole cache, and
 * has several locks so that threads do not wait for each other.
 *
 * Its size defaults to 256 MB per open image and can be set in MB with the
 * TSK_IMG_CACHE_MB environment variable (0 disables it). The blocks share one
 * allocation, which is not cleared, so that the operating system only has to
 * provide the memory that is used. (Allocating each block separately made
 * concurrent reads much slower on Windows.)
 */
#define BLOCK_CACHE_BLOCK_LEN 32768
#define BLOCK_CACHE_WAYS 8
#define BLOCK_CACHE_LOCKS 64
#define BLOCK_CACHE_DEFAULT_MB 256
#define BLOCK_CACHE_MAX_MB 16384

typedef struct {
    TSK_OFF_T off;              // image offset of the block
    size_t len;                 // bytes in the block, 0 if the slot is unused
    uint64_t used;              // when the slot was last used
    char *data;
} BLOCK_CACHE_SLOT;

typedef struct {
    size_t num_sets;
    BLOCK_CACHE_SLOT *slots;    // num_sets * BLOCK_CACHE_WAYS slots
    char *data;                 // the blocks of all of the slots
    tsk_lock_t locks[BLOCK_CACHE_LOCKS];        // each protects some of the sets
    uint64_t clocks[BLOCK_CACHE_LOCKS];
} BLOCK_CACHE;

/* Returns the block cache of an image, creating it on first use. Returns NULL
 * if it is disabled or cannot be allocated. */
static BLOCK_CACHE *
block_cache_get(TSK_IMG_INFO * a_img_info)
{
    BLOCK_CACHE *cache;

    tsk_take_lock(&(a_img_info->cache_lock));
    cache = (BLOCK_CACHE *) a_img_info->block_cache;
    if (cache == NULL) {
        long size_mb = BLOCK_CACHE_DEFAULT_MB;
        const char *setting = getenv("TSK_IMG_CACHE_MB");
        if (setting != NULL) {
            size_mb = strtol(setting, NULL, 10);
        }
        if (size_mb > BLOCK_CACHE_MAX_MB) {
            size_mb = BLOCK_CACHE_MAX_MB;
        }
        if (size_mb > 0
            && (cache = (BLOCK_CACHE *) tsk_malloc(sizeof(BLOCK_CACHE))) != NULL) {
            int i;
            cache->num_sets = (size_t) size_mb * (1024 * 1024 / BLOCK_CACHE_BLOCK_LEN) / BLOCK_CACHE_WAYS;
            cache->slots = (BLOCK_CACHE_SLOT *) tsk_malloc(cache->num_sets *
                BLOCK_CACHE_WAYS * sizeof(BLOCK_CACHE_SLOT));
            // Not tsk_malloc, which would clear, and so use, all of it.
            cache->data = (char *) malloc(cache->num_sets *
                BLOCK_CACHE_WAYS * (size_t) BLOCK_CACHE_BLOCK_LEN);
            if (cache->slots == NULL || cache->data == NULL) {
                free(cache->slots);
                free(cache->data);
                free(cache);
                cache = NULL;
            }
            else {
                size_t slot_index;
                for (slot_index = 0; slot_index < cache->num_sets * BLOCK_CACHE_WAYS; slot_index++) {
                    cache->slots[slot_index].data = &cache->data[slot_index * BLOCK_CACHE_BLOCK_LEN];
                }
                for (i = 0; i < BLOCK_CACHE_LOCKS; i++) {
                    tsk_init_lock(&(cache->locks[i]));
                }
                a_img_info->block_cache = cache;
            }
        }
    }
    tsk_release_lock(&(a_img_info->cache_lock));
    return cache;
}

void
tsk_img_free_block_cache(TSK_IMG_INFO * a_img_info)
{
    BLOCK_CACHE *cache = (BLOCK_CACHE *) a_img_info->block_cache;
    size_t i;

    if (cache == NULL) {
        return;
    }
    for (i = 0; i < BLOCK_CACHE_LOCKS; i++) {
        tsk_deinit_lock(&(cache->locks[i]));
    }
    free(cache->slots);
    free(cache->data);
    free(cache);
    a_img_info->block_cache = NULL;
}

/* Copies up to a_len bytes starting a_rel_off bytes into the block at
 * a_block_off, reading the block from the image if it is not cached. The image
 * is read without holding a lock. Returns the number of bytes copied, which is
 * less than a_len only at the end of the data, or -1 if the read failed. */
static ssize_t
block_cache_copy(TSK_IMG_INFO * a_img_info, BLOCK_CACHE * cache,
    TSK_OFF_T a_block_off, size_t a_rel_off, char *a_buf, size_t a_len)
{
    size_t set = (size_t) ((uint64_t) a_block_off / BLOCK_CACHE_BLOCK_LEN % cache->num_sets);
    int stripe = (int) (set % BLOCK_CACHE_LOCKS);
    BLOCK_CACHE_SLOT *slots = &cache->slots[set * BLOCK_CACHE_WAYS];
    BLOCK_CACHE_SLOT *slot = NULL;
    char *block = NULL;
    size_t read_size = BLOCK_CACHE_BLOCK_LEN;
    size_t copy_len = 0;
    ssize_t block_len;
    int i;

    tsk_take_lock(&(cache->locks[stripe]));
    for (i = 0; i < BLOCK_CACHE_WAYS; i++) {
        if (slots[i].len > 0 && slots[i].off == a_block_off) {
            slot = &slots[i];
            break;
        }
    }

    if (slot == NULL) {
        tsk_release_lock(&(cache->locks[stripe]));

        if ((block = (char *) malloc(BLOCK_CACHE_BLOCK_LEN)) == NULL) {
            return -1;
        }
        if ((a_block_off + (TSK_OFF_T) read_size) > a_img_info->size) {
            read_size = (size_t) (a_img_info->size - a_block_off);
        }
        block_len = a_img_info->read(a_img_info, a_block_off, block, read_size);
        if (block_len <= 0) {
            free(block);
            return -1;
        }

        // Replace the block itself if another thread cached it meanwhile,
        // else an unused slot, else the least recently used one.
        tsk_take_lock(&(cache->locks[stripe]));
        slot = &slots[0];
        for (i = 0; i < BLOCK_CACHE_WAYS; i++) {
            if (slots[i].len > 0 && slots[i].off == a_block_off) {
                slot = &slots[i];
                break;
            }
            if (slot->len > 0
                && (slots[i].len == 0 || slots[i].used < slot->used)) {
                slot = &slots[i];
            }
        }
        memcpy(slot->data, block, (size_t) block_len);
        slot->off = a_block_off;
        slot->len = (size_t) block_len;
    }

    slot->used = ++cache->clocks[stripe];
    if (a_rel_off < slot->len) {
        copy_len = slot->len - a_rel_off;
        if (copy_len > a_len) {
            copy_len = a_len;
        }
        memcpy(a_buf, &slot->data[a_rel_off], copy_len);
    }
    tsk_release_lock(&(cache->locks[stripe]));
    free(block);
    return (ssize_t) copy_len;
}

/* Serves a read, which must start inside the image, from the block cache. */
static ssize_t
block_cache_read(TSK_IMG_INFO * a_img_info, BLOCK_CACHE * cache,
    TSK_OFF_T a_off, char *a_buf, size_t a_len)
{
    size_t done = 0;

    if ((TSK_OFF_T) a_len > a_img_info->size - a_off) {
        a_len = (size_t) (a_img_info->size - a_off);
    }
    while (done < a_len) {
        TSK_OFF_T off = a_off + (TSK_OFF_T) done;
        size_t rel_off = (size_t) (off % BLOCK_CACHE_BLOCK_LEN);
        size_t wanted = BLOCK_CACHE_BLOCK_LEN - rel_off;
        ssize_t copied;

        if (wanted > a_len - done) {
            wanted = a_len - done;
        }
        copied = block_cache_copy(a_img_info, cache,
            off - (TSK_OFF_T) rel_off, rel_off, &a_buf[done], wanted);
        if (copied < 0) {
            // Something went wrong so let's try skipping the cache
            return tsk_img_read_no_cache(a_img_info, a_off, a_buf, a_len);
        }
        done += (size_t) copied;
        if ((size_t) copied < wanted) {
            break;
        }
    }
    return (ssize_t) done;
}

/**
 * \ingroup imglib
 * Reads data from an open disk image
 * @param a_img_info Disk image to read from
 * @param a_off Byte offset to start reading from
 * @param a_buf Buffer to read into
 * @param a_len Number of bytes to read into buffer
 * @returns -1 on error or number of bytes read
 */
ssize_t
tsk_img_read(TSK_IMG_INFO * a_img_info, TSK_OFF_T a_off,
    char *a_buf, size_t a_len)
{
#define CACHE_AGE   1000
    ssize_t read_count = 0;
    int cache_index = 0;
    int cache_next = 0;         // index to lowest age cache (to use next)
    size_t len2 = 0;

    if (a_img_info == NULL) {
        tsk_error_reset();
        tsk_error_set_errno(TSK_ERR_IMG_ARG);
        tsk_error_set_errstr("tsk_img_read: a_img_info: NULL");
        return -1;
    }

    // Do not allow a_buf to be NULL.
    if (a_buf == NULL) {
        tsk_error_reset();
        tsk_error_set_errno(TSK_ERR_IMG_ARG);
        tsk_error_set_errstr("tsk_img_read: a_buf: NULL");
        return -1;
    }

    // The function cannot handle negative offsets.
    if (a_off < 0) {
        tsk_error_reset();
        tsk_error_set_errno(TSK_ERR_IMG_ARG);
        tsk_error_set_errstr("tsk_img_read: a_off: %" PRIdOFF, a_off);
        return -1;
    }

    // Protect a_off against overflowing when a_len is added since TSK_OFF_T
    // maps to an int64 we prefer it over size_t although likely checking
    // for ( a_len > SSIZE_MAX ) is better but the code does not seem to
    // use that approach.

    if (a_len > (size_t) INT64_MAX) {
        tsk_error_reset();
        tsk_error_set_errno(TSK_ERR_IMG_ARG);
        tsk_error_set_errstr("tsk_img_read: a_len: %" PRIuSIZE, a_len);
        return -1;
    }

    /* cache_lock is used for both the cache in IMG_INFO and 
     * the shared variables in the img type specific INFO structs.
     * grab it now so that it is held before any reads.
     */
    // if they ask for more than the cache length, skip the cache
    if ((a_len + (a_off % 512)) > TSK_IMG_INFO_CACHE_LEN) {
        if (a_img_info->read_is_thread_safe) {
            // The image type does its own locking: read without holding
            // cache_lock, so that other threads can read concurrently.
            return tsk_img_read_no_cache(a_img_info, a_off, a_buf, a_len);
        }
        tsk_take_lock(&(a_img_info->cache_lock));
        read_count = tsk_img_read_no_cache(a_img_info, a_off, a_buf, a_len);
        tsk_release_lock(&(a_img_info->cache_lock));
        return read_count;
    }

    if (a_img_info->read_is_thread_safe && a_off < a_img_info->size) {
        BLOCK_CACHE *block_cache = block_cache_get(a_img_info);
        if (block_cache != NULL) {
            return block_cache_read(a_img_info, block_cache, a_off, a_buf, a_len);
        }
    }

    tsk_take_lock(&(a_img_info->cache_lock));

    // TODO: why not just return 0 here (and be POSIX compliant)?
    // and why not check earlier for this condition?
    if (a_off >= a_img_info->size) {
        tsk_release_lock(&(a_img_info->cache_lock));
        tsk_error_reset();
        tsk_error_set_errno(TSK_ERR_IMG_READ_OFF);
        tsk_error_set_errstr("tsk_img_read - %" PRIdOFF, a_off);
        return -1;
    }

    /* See if the requested length is going to be too long.
     * we'll use this length when checking the cache. */
    len2 = a_len;

    // Protect against INT64_MAX + INT64_MAX > value
    if (((TSK_OFF_T) len2 > a_img_info->size)
        || (a_off >= (a_img_info->size - (TSK_OFF_T)len2))) {
        len2 = (size_t) (a_img_info->size - a_off);
    }

    // check if it is in the cache
    for (cache_index = 0;
        cache_index < TSK_IMG_INFO_CACHE_NUM; cache_index++) {

        // Look into the in-use cache entries
        if (a_img_info->cache_len[cache_index] > 0) {

            // the read_count check makes sure we don't go back in after data was read
            if ((read_count == 0)
                && (a_img_info->cache_off[cache_index] <= a_off)
                && (a_img_info->cache_off[cache_index] +
                    a_img_info->cache_len[cache_index] >= a_off + len2)) {

                /*
                   if (tsk_verbose)
                   fprintf(stderr,
                   "tsk_img_read: Read found in cache %d\n",  cache_index );
                 */

                // We found it...
                memcpy(a_buf,
                    &a_img_info->cache[cache_index][a_off -
                        a_img_info->cache_off[cache_index]], len2);
                read_count = (ssize_t) len2;

                // reset its "age" since it was useful
                a_img_info->cache_age[cache_index] = CACHE_AGE;

                // we don't break out of the loop so that we update all ages
            }
            else {
                /* decrease its "age" since it was not useful.
                 * We don't let used ones go below 1 so that they are not
                 * confused with entries that have never been used. */
                a_img_info->cache_age[cache_index]--;

                // see if this is the most eligible replacement
                if ((a_img_info->cache_len[cache_next] > 0)
                    && (a_img_info->cache_age[cache_index] <
                        a_img_info->cache_age[cache_next]))
                    cache_next = cache_index;
            }
        }
        else {
            cache_next = cache_index;
        }
    }

    // if we didn't find it, then load it into the cache_next entry
    if (read_count == 0) {
        size_t read_size = 0;

        // round the offset down to a sector boundary
        a_img_info->cache_off[cache_next] = (a_off / 512) * 512;

        /*
           if (tsk_verbose)
           fprintf(stderr,
           "tsk_img_read: Loading data into cache %d (%" PRIdOFF
           ")\n", cache_next, a_img_info->cache_off[cache_next]);
         */

        // Read a full cache block or the remaining data.
        read_size = TSK_IMG_INFO_CACHE_LEN;

        if ((a_img_info->cache_off[cache_next] + (TSK_OFF_T)read_size) >
            a_img_info->size) {
            read_size =
                (size_t) (a_img_info->size -
                a_img_info->cache_off[cache_next]);
        }

        read_count = a_img_info->read(a_img_info,
            a_img_info->cache_off[cache_next],
            a_img_info->cache[cache_next], read_size);

        // if no error, then set the variables and copy the data
        // Although a read_count of -1 indicates an error,
        // since read_count is used in the calculation it may not be negative.
        // Also it does not make sense to copy data when the read_count is 0.
        if (read_count > 0) {

            TSK_OFF_T rel_off = 0;
            a_img_info->cache_age[cache_next] = CACHE_AGE;
            a_img_info->cache_len[cache_next] = read_count;

            // Determine the offset relative to the start of the cached data.
            rel_off = a_off - a_img_info->cache_off[cache_next];

            // Make sure we were able to read sufficient data into the cache.
            if (rel_off > (TSK_OFF_T) read_count) {
                len2 = 0;
            }
            // Make sure not to copy more than is available in the cache.
            else if ((rel_off + (TSK_OFF_T) len2) > (TSK_OFF_T) read_count) {
                len2 = (size_t) (read_count - rel_off);
            }
            // Only copy data when we have something to copy.
            if (len2 > 0) {
                memcpy(a_buf, &(a_img_info->cache[cache_next][rel_off]), len2);
            }
            read_count = (ssize_t) len2;
        }
        else {
            a_img_info->cache_len[cache_next] = 0;
            a_img_info->cache_age[cache_next] = 0;
            a_img_info->cache_off[cache_next] = 0;

            // Something went wrong so let's try skipping the cache
            read_count = tsk_img_read_no_cache(a_img_info, a_off, a_buf, a_len);
        }
    }

    tsk_release_lock(&(a_img_info->cache_lock));
    return read_count;
}

/**
 * \ingroup imglib
 * Verifies the integrity of an open disk image by recomputing its hash and
 * comparing it to the stored value.  Currently only EWF (E01) images with a
 * stored MD5 hash are supported.
 *
 * @param a_img_info Disk image to verify
 * @param cb     Optional callback (may be NULL). Called as cb(percent, NULL, ctx)
 *               for progress ticks 0-100, and cb(100, message, ctx) on FAIL or ERROR.
 * @param cb_ctx Opaque pointer forwarded to cb.
 * @returns TSK_IMG_VERIFY_RESULT value
 */
TSK_IMG_VERIFY_RESULT
tsk_img_verify(TSK_IMG_INFO * a_img_info,
    TSK_IMG_VERIFY_CB cb, void *cb_ctx)
{
    if (a_img_info == NULL || a_img_info->tag != TSK_IMG_INFO_TAG)
        return TSK_IMG_VERIFY_ERROR;

#if HAVE_LIBEWF
    if (TSK_IMG_TYPE_ISEWF(a_img_info->itype))
        return ewf_image_verify(a_img_info, cb, cb_ctx);
#endif

    return TSK_IMG_VERIFY_UNSUPPORTED;
}

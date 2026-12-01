/*
 * The Sleuth Kit - Add on for Expert Witness Compression Format (EWF) image support
 *
 * Copyright (c) 2006, 2011 Joachim Metz <jbmetz@users.sourceforge.net>
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Based on raw image support of the Sleuth Kit from
 * Brian Carrier.
 */

/* 
 * Header files for EWF-specific data structures and functions. 
 */

#ifndef _TSK_IMG_EWF_H
#define _TSK_IMG_EWF_H

#if HAVE_LIBEWF

#include <libewf.h>
#include <string>

// libewf version 2 no longer defines LIBEWF_HANDLE
#undef HAVE_LIBEWF_V2_API
#if !defined( LIBEWF_HANDLE )
#define HAVE_LIBEWF_V2_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

    extern TSK_IMG_INFO *ewf_open(int, const TSK_TCHAR * const images[],
        unsigned int a_ssize);

    /* Maximum number of libewf handles opened on the same image so that
     * several threads can read (and decompress) it concurrently. A libewf
     * handle is not thread safe, so each one has its own lock. Can be
     * lowered with the TSK_EWF_MAX_HANDLES environment variable (1 restores
     * the historical single handle behavior). */
#define TSK_EWF_MAX_READ_HANDLES 16

    typedef struct {
        TSK_IMG_INFO img_info;
        libewf_handle_t *handle;
        char md5hash[33];
        int md5hash_isset;
        char sha1hash[41];
        int sha1hash_isset;
        uint8_t used_ewf_glob;  // 1 if libewf_glob was used during open
        tsk_lock_t read_lock;   ///< Lock for reads with read_handles[0] (== handle) since libewf is not thread safe.

#if defined( HAVE_LIBEWF_V2_API )
        // Pool of read handles. read_handles[0] is handle. Additional handles
        // are opened on demand, when all of the existing ones are in use.
        libewf_handle_t *read_handles[TSK_EWF_MAX_READ_HANDLES];
        tsk_lock_t read_handle_locks[TSK_EWF_MAX_READ_HANDLES];
        int read_handle_users[TSK_EWF_MAX_READ_HANDLES];     ///< Threads using (or waiting for) each handle (protected by pool_lock)
        int num_read_handles;   ///< Number of opened read handles (protected by pool_lock)
        int max_read_handles;   ///< Maximum number of read handles
        int read_handle_open_failed;    ///< 1 if opening an additional handle failed (stop trying)
        tsk_lock_t pool_lock;   ///< Lock for the read handle pool bookkeeping
#endif
    } IMG_EWF_INFO;

    
#ifdef __cplusplus
}
#endif
    extern std::string ewf_get_details(IMG_EWF_INFO *);
#endif
#endif

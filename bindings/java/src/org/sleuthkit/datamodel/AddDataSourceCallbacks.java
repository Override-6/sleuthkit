/*
 * SleuthKit Java Bindings
 *
 * Copyright 2020 Basis Technology Corp.
 * Contact: carrier <at> sleuthkit <dot> org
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

import java.util.List;

/**
 * Provides callbacks at key points during the process of adding a data source to a case database.
 */
public interface AddDataSourceCallbacks {
    /**
     * Call to add a set of file object IDs that have been added to the database.
     * 
     * @param fileObjectIds List of file object IDs.
     */
    void onFilesAdded(List<Long> fileObjectIds);

    /**
     * Called after each batch of files is added, with how far the process is.
     * The number of files to add is not known before they are added, so it
     * is projected from the inodes of the file systems that were found: the
     * number of files added per inode seen so far, for all of the inodes. The
     * projection changes as the files are added, and the number of files added
     * can go over it. May be called from a thread
     * that holds the lock of the case database, so it should return quickly.
     *
     * @param filesAdded     The number of files added so far.
     * @param estimatedFiles The estimated number of files to add, or 0 if no
     *                       file system was found yet.
     */
    default void onProgress(long filesAdded, long estimatedFiles) {
    }
}

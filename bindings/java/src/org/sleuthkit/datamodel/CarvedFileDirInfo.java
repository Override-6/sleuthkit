/*
 * Sleuth Kit Data Model
 *
 * Copyright 2011-2023 Basis Technology Corp.
 * Contact: carrier <at> sleuthkit <dot> org
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *	 http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.sleuthkit.datamodel;

import java.util.concurrent.atomic.AtomicInteger;

/**
 * Utility class to hold the current subfolder being used for carved files
 * and a count of how many files are in the folder. Note that this count
 * will not be accurate if multiple nodes are writing carved files to the
 * same folder at once.
 */
class CarvedFileDirInfo {

	final VirtualDirectory currentFolder;
	AtomicInteger count;

	CarvedFileDirInfo(VirtualDirectory currentFolder) {
		this.currentFolder = currentFolder;
		count = new AtomicInteger(0);
	}

	CarvedFileDirInfo(VirtualDirectory currentFolder, int count) {
		this.currentFolder = currentFolder;
		this.count = new AtomicInteger(count);
	}

	/**
	 * Check if the folder is "full" and we should start a new subfolder.
	 *
	 * @return True if the maximum number of files have been written to the
	 *         folder, false otherwise.
	 */
	boolean isFull() {
		return count.get() >= SleuthkitCaseBase.MAX_CARVED_FILES_PER_FOLDER;
	}

	/**
	 * Increment the file counter.
	 */
	void incrementFileCounter() {
		count.incrementAndGet();
	}
}

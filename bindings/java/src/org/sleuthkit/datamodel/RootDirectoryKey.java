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

import java.util.Objects;

/**
 * Utility class to create keys for the cache used in isRootDirectory(). The
 * dataSourceId must be set but the fileSystemId can be null (for local
 * directories, for example).
 */
class RootDirectoryKey {

	private long dataSourceId;
	private Long fileSystemId;

	RootDirectoryKey(long dataSourceId, Long fileSystemId) {
		this.dataSourceId = dataSourceId;
		this.fileSystemId = fileSystemId;
	}

	@Override
	public int hashCode() {
		int hash = 7;
		hash = 41 * hash + Objects.hashCode(dataSourceId);
		hash = 41 * hash + Objects.hashCode(fileSystemId);
		return hash;
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (obj == null) {
			return false;
		}
		if (getClass() != obj.getClass()) {
			return false;
		}

		RootDirectoryKey otherKey = (RootDirectoryKey) obj;
		if (dataSourceId != otherKey.dataSourceId) {
			return false;
		}

		if (fileSystemId != null) {
			return fileSystemId.equals(otherKey.fileSystemId);
		}
		return (otherKey.fileSystemId == null);
	}
}

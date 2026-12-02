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

import com.mchange.v2.c3p0.PooledDataSource;
import java.sql.SQLException;

/**
 * A class for the connection pool. This class will hand out connections of
 * the appropriate type based on the subclass that is calling
 * getPooledConnection();
 */
abstract class ConnectionPool {

	private PooledDataSource pooledDataSource;

	public ConnectionPool() {
		pooledDataSource = null;
	}

	CaseDbConnection getConnection() throws TskCoreException {
		if (pooledDataSource == null) {
			throw new TskCoreException("Error getting case database connection - case is closed");
		}
		try {
			return getPooledConnection();
		} catch (SQLException exp) {
			throw new TskCoreException(exp.getMessage());
		}
	}

	void close() throws TskCoreException {
		if (pooledDataSource != null) {
			try {
				pooledDataSource.close();
			} catch (SQLException exp) {
				throw new TskCoreException(exp.getMessage());
			} finally {
				pooledDataSource = null;
			}
		}
	}

	abstract CaseDbConnection getPooledConnection() throws SQLException;

	public PooledDataSource getPooledDataSource() {
		return pooledDataSource;
	}

	public void setPooledDataSource(PooledDataSource pooledDataSource) {
		this.pooledDataSource = pooledDataSource;
	}
}

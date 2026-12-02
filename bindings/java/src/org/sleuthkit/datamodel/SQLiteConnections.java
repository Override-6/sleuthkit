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

import com.mchange.v2.c3p0.DataSources;
import com.mchange.v2.c3p0.PooledDataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Map;
import java.util.logging.Level;
import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteDataSource;

/**
 * Handles the initial setup of SQLite database connections, as well as
 * overriding getPooledConnection()
 */
final class SQLiteConnections extends ConnectionPool {

	private static final java.util.logging.Logger logger = java.util.logging.Logger.getLogger(SleuthkitCase.class.getName());

	private final Map<String, String> configurationOverrides = new HashMap<String, String>();

	SQLiteConnections(String dbPath, boolean useWAL) throws SQLException {
		configurationOverrides.put("acquireIncrement", "2");
		configurationOverrides.put("initialPoolSize", "5");
		configurationOverrides.put("minPoolSize", "5");
		/*
		 * NOTE: max pool size and max statements are related. If you
		 * increase max pool size, then also increase statements.
		 */
		configurationOverrides.put("maxPoolSize", "100");
		configurationOverrides.put("maxStatements", "1000");
		configurationOverrides.put("maxStatementsPerConnection", "20");

		SQLiteConfig config = new SQLiteConfig();
		config.setSynchronous(SQLiteConfig.SynchronousMode.OFF); // Reduce I/O operations, we have no OS crash recovery anyway.
		config.setReadUncommitted(true);
		config.enforceForeignKeys(true); // Enforce foreign key constraints.
		// 256 MiB page cache per connection (a negative size is in KiB). With SQLite's default of about
		// 2 MiB, a large case's file inserts keep re-reading index pages from disk.
		config.setCacheSize(-262144);
		if (useWAL) {
			config.setJournalMode(SQLiteConfig.JournalMode.WAL);
			// Shortens the log file when it is started again.
			config.setJournalSizeLimit((int) Math.min(Integer.MAX_VALUE, SqliteConcurrentReads.logSizeLimit()));
		}
		SQLiteDataSource unpooled = new SQLiteDataSource(config);
		unpooled.setUrl("jdbc:sqlite:" + dbPath);
		setPooledDataSource((PooledDataSource) DataSources.pooledDataSource(unpooled, configurationOverrides));
	}

	@Override
	public CaseDbConnection getPooledConnection() throws SQLException {
		// If the requesting thread already has an open transaction, the new connection may get SQLITE_BUSY errors. 
		if (SleuthkitCase.CaseDbTransaction.hasOpenTransaction(Thread.currentThread().getId())) {
			// Temporarily filter out Image Gallery threads
			if (!Thread.currentThread().getName().contains("ImageGallery")) {
				logger.log(Level.WARNING, String.format("Thread %s (ID = %d) already has an open transaction.  New connection may encounter SQLITE_BUSY error. ", Thread.currentThread().getName(), Thread.currentThread().getId()), new Throwable());
			}
		}
		java.sql.Connection conn = getPooledDataSource().getConnection();
		CaseDbConnection caseDbConn = new SQLiteConnection(conn);
		return caseDbConn;
	}
}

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

import java.sql.Connection;
import java.sql.SQLException;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * A connection to an SQLite case database.
 */
final class SQLiteConnection extends CaseDbConnection {

	@Override
	TskData.DbType getDatabaseType() {
		return TskData.DbType.SQLITE;
	}

	private static final int DATABASE_LOCKED_ERROR = 0; // This should be 6 according to documentation, but it has been observed to be 0.
	private static final int SQLITE_BUSY_ERROR = 5;

	SQLiteConnection(Connection conn) {
		super(conn);
	}

	@Override
	void executeCommand(DbCommand command) throws SQLException {
		int retryCounter = 0;
		while (true) {
			try {
				command.execute(); // Perform the operation
				break;
			} catch (SQLException ex) {
				if ((ex.getErrorCode() == SQLITE_BUSY_ERROR || ex.getErrorCode() == DATABASE_LOCKED_ERROR) && retryCounter < MAX_RETRIES) {
					try {

						// We do not notify of error here, as this is not an
						// error condition. It is likely a temporary busy or
						// locked issue and we will retry.
						retryCounter++;
						Thread.sleep(SLEEP_LENGTH_IN_MILLISECONDS);
					} catch (InterruptedException exp) {
						Logger.getLogger(SleuthkitCase.class.getName()).log(Level.WARNING, "Unexpectedly unable to wait for database.", exp);
					}
				} else {
					throw ex;
				}
			}
		}
	}
}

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
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.postgresql.util.PSQLState;

/**
 * A connection to a PostgreSQL case database.
 */
final class PostgreSQLConnection extends CaseDbConnection {

	@Override
	TskData.DbType getDatabaseType() {
		return TskData.DbType.POSTGRESQL;
	}

	private final String COMMUNICATION_ERROR = PSQLState.COMMUNICATION_ERROR.getState();
	private final String SYSTEM_ERROR = PSQLState.SYSTEM_ERROR.getState();
	private final String UNKNOWN_STATE = PSQLState.UNKNOWN_STATE.getState();
	private static final int MAX_RETRIES = 3;

	PostgreSQLConnection(Connection conn) {
		super(conn);
	}

	@Override
	void executeUpdate(Statement statement, String update, int generateKeys) throws SQLException {
		CaseDbConnection.ExecuteStatementUpdateGenerateKeys executeStatementUpdateGenerateKeys = new CaseDbConnection.ExecuteStatementUpdateGenerateKeys(statement, update, generateKeys);
		executeCommand(executeStatementUpdateGenerateKeys);
	}

	@Override
	PreparedStatement prepareStatement(String sqlStatement, int generateKeys) throws SQLException {
		CaseDbConnection.PrepareStatementGenerateKeys prepareStatementGenerateKeys = new CaseDbConnection.PrepareStatementGenerateKeys(this.getConnection(), sqlStatement, generateKeys);
		executeCommand(prepareStatementGenerateKeys);
		return prepareStatementGenerateKeys.getPreparedStatement();
	}

	@Override
	void executeCommand(DbCommand command) throws SQLException {
		SQLException lastException = null;
		for (int retries = 0; retries < MAX_RETRIES; retries++) {
			try {
				command.execute();
				lastException = null; // reset since we had a successful execution
				break;
			} catch (SQLException ex) {
				lastException = ex;
				String sqlState = ex.getSQLState();
				if (sqlState == null || sqlState.equals(COMMUNICATION_ERROR) || sqlState.equals(SYSTEM_ERROR) || sqlState.equals(UNKNOWN_STATE)) {
					try {
						Thread.sleep(SLEEP_LENGTH_IN_MILLISECONDS);
					} catch (InterruptedException exp) {
						Logger.getLogger(SleuthkitCase.class.getName()).log(Level.WARNING, "Unexpectedly unable to wait for database.", exp);
					}
				} else {
					throw ex;
				}
			}
		}

		// rethrow the exception if we bailed because of too many retries
		if (lastException != null) {
			throw lastException;
		}
	}
}

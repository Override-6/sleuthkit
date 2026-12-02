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

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.logging.Level;

/**
 * The connections to the case database.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class CaseDbConnections extends SleuthkitCaseBase {

	/**
	 * Get a case database connection.
	 *
	 * @return The case database connection.
	 *
	 * @throws TskCoreException
	 */
	CaseDbConnection getConnection() throws TskCoreException {
		return connections.getConnection();
	}

	static void closeResultSet(ResultSet resultSet) {
		if (resultSet != null) {
			try {
				resultSet.close();
			} catch (SQLException ex) {
				logger.log(Level.SEVERE, "Error closing ResultSet", ex); //NON-NLS
			} catch (InternalError ex) {
				// C3P0 0.12.0+ throws InternalError ("Marking a ResultSet inactive
				// that we did not know was opened") when closing a ResultSet that was
				// produced by a cached PreparedStatement, because those statements
				// bypass C3P0's proxy tracking layer. The query itself completed
				// successfully; this error is C3P0 confusion during cleanup. Log as
				// WARNING rather than SEVERE — data integrity is not affected, but
				// the connection may not be cleaned up perfectly before pool return.
				logger.log(Level.WARNING, "Non-SQL error closing ResultSet (C3P0 proxy tracking mismatch)", ex); //NON-NLS
			} catch (VirtualMachineError | ThreadDeath | LinkageError ex) {
				throw ex;
			}
		}
	}

	static void closeStatement(Statement statement) {
		if (statement != null) {
			try {
				statement.close();
			} catch (SQLException ex) {
				logger.log(Level.SEVERE, "Error closing Statement", ex); //NON-NLS

			}
		}
	}

	static void closeConnection(CaseDbConnection connection) {
		if (connection != null) {
			connection.close();
		}
	}

	static void rollbackTransaction(CaseDbConnection connection) {
		if (connection != null) {
			connection.rollbackTransaction();
		}
	}

}

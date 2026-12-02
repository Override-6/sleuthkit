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
import java.util.logging.Level;
import java.util.logging.Logger;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.Map;
import java.util.logging.Level;
import static org.sleuthkit.datamodel.TskData.DbType.POSTGRESQL;
import static org.sleuthkit.datamodel.TskData.DbType.SQLITE;

/**
 * An abstract base class for case database connection objects.
 */
abstract class CaseDbConnection implements AutoCloseable {

	private static final Logger logger = Logger.getLogger(SleuthkitCase.class.getName());

	/**
	 * @return The type of the database of the connection.
	 */
	abstract TskData.DbType getDatabaseType();

	static final int SLEEP_LENGTH_IN_MILLISECONDS = 5000;
	static final int MAX_RETRIES = 20; //MAX_RETRIES * SLEEP_LENGTH_IN_MILLESECONDS = max time to hang attempting connection

	class CreateStatement implements DbCommand {

		private final Connection connection;
		private Statement statement = null;

		CreateStatement(Connection connection) {
			this.connection = connection;
		}

		Statement getStatement() {
			return statement;
		}

		@Override
		public void execute() throws SQLException {
			statement = connection.createStatement();
		}
	}

	class SetAutoCommit implements DbCommand {

		private final Connection connection;
		private final boolean mode;

		SetAutoCommit(Connection connection, boolean mode) {
			this.connection = connection;
			this.mode = mode;
		}

		@Override
		public void execute() throws SQLException {
			connection.setAutoCommit(mode);
		}
	}

	class Commit implements DbCommand {

		private final Connection connection;

		Commit(Connection connection) {
			this.connection = connection;
		}

		@Override
		public void execute() throws SQLException {
			connection.commit();
		}
	}

	/**
	 * Obtains a write lock on tsk_aggregate_score table. Only PostgreSQL is
	 * supported.
	 *
	 * NOTE: We run into deadlock risks when we start to lock multiple
	 * tables. If that need arises, consider changing to opportunistic
	 * locking and single-step transactions.
	 */
	class AggregateScoreTablePostgreSQLWriteLock implements DbCommand {

		private final Connection connection;

		AggregateScoreTablePostgreSQLWriteLock(Connection connection) {
			this.connection = connection;
		}

		@Override
		public void execute() throws SQLException {
			try (PreparedStatement preparedStatement = 
					connection.prepareStatement("LOCK TABLE ONLY tsk_aggregate_score in SHARE ROW EXCLUSIVE MODE")) {
				preparedStatement.execute();
			}
		}
	}

	class ExecuteQuery implements DbCommand {

		private final Statement statement;
		private final String query;
		private ResultSet resultSet;

		ExecuteQuery(Statement statement, String query) {
			this.statement = statement;
			this.query = query;
		}

		ResultSet getResultSet() {
			return resultSet;
		}

		@Override
		public void execute() throws SQLException {
			resultSet = statement.executeQuery(query);
		}
	}

	class ExecutePreparedStatementQuery implements DbCommand {

		private final PreparedStatement preparedStatement;
		private ResultSet resultSet;

		ExecutePreparedStatementQuery(PreparedStatement preparedStatement) {
			this.preparedStatement = preparedStatement;
		}

		ResultSet getResultSet() {
			return resultSet;
		}

		@Override
		public void execute() throws SQLException {
			resultSet = preparedStatement.executeQuery();
		}
	}

	class ExecutePreparedStatementUpdate implements DbCommand {

		private final PreparedStatement preparedStatement;

		ExecutePreparedStatementUpdate(PreparedStatement preparedStatement) {
			this.preparedStatement = preparedStatement;
		}

		@Override
		public void execute() throws SQLException {
			preparedStatement.executeUpdate();
		}
	}

	class ExecuteStatementUpdate implements DbCommand {

		private final Statement statement;
		private final String updateCommand;

		ExecuteStatementUpdate(Statement statement, String updateCommand) {
			this.statement = statement;
			this.updateCommand = updateCommand;
		}

		@Override
		public void execute() throws SQLException {
			statement.executeUpdate(updateCommand);
		}
	}

	class ExecuteStatementUpdateGenerateKeys implements DbCommand {

		private final Statement statement;
		private final int generateKeys;
		private final String updateCommand;

		ExecuteStatementUpdateGenerateKeys(Statement statement, String updateCommand, int generateKeys) {
			this.statement = statement;
			this.generateKeys = generateKeys;
			this.updateCommand = updateCommand;
		}

		@Override
		public void execute() throws SQLException {
			statement.executeUpdate(updateCommand, generateKeys);
		}
	}

	class PrepareStatement implements DbCommand {

		private final Connection connection;
		private final String input;
		private PreparedStatement preparedStatement = null;

		PrepareStatement(Connection connection, String input) {
			this.connection = connection;
			this.input = input;
		}

		PreparedStatement getPreparedStatement() {
			return preparedStatement;
		}

		@Override
		public void execute() throws SQLException {
			preparedStatement = connection.prepareStatement(input);
		}
	}

	class PrepareStatementGenerateKeys implements DbCommand {

		private final Connection connection;
		private final String input;
		private final int generateKeys;
		private PreparedStatement preparedStatement = null;

		PrepareStatementGenerateKeys(Connection connection, String input, int generateKeysInput) {
			this.connection = connection;
			this.input = input;
			this.generateKeys = generateKeysInput;
		}

		PreparedStatement getPreparedStatement() {
			return preparedStatement;
		}

		@Override
		public void execute() throws SQLException {
			preparedStatement = connection.prepareStatement(input, generateKeys);
		}
	}

	abstract void executeCommand(DbCommand command) throws SQLException;

	private final Connection connection;
	private final Map<PREPARED_STATEMENT, PreparedStatement> preparedStatements;
	private final Map<String, PreparedStatement> adHocPreparedStatements;

	CaseDbConnection(Connection connection) {
		this.connection = connection;
		preparedStatements = new EnumMap<PREPARED_STATEMENT, PreparedStatement>(PREPARED_STATEMENT.class);
		adHocPreparedStatements = new HashMap<>();
	}

	boolean isOpen() {
		return this.connection != null;
	}

	PreparedStatement getPreparedStatement(PREPARED_STATEMENT statementKey) throws SQLException {
		return getPreparedStatement(statementKey, Statement.NO_GENERATED_KEYS);
	}

	PreparedStatement getPreparedStatement(PREPARED_STATEMENT statementKey, int generateKeys) throws SQLException {
		// Lazy statement preparation.
		// TODO: Consider replacing this custom PreparedStatement cache with C3P0's
		// built-in statement caching (maxStatements / maxStatementsPerConnection).
		// The current approach bypasses C3P0's proxy layer, so ResultSets produced
		// by cached statements are not tracked by C3P0. In C3P0 0.12.0+, calling
		// close() on such a ResultSet throws InternalError from NewProxyResultSet
		// because C3P0 cannot find the ResultSet in its internal tracking map.
		// C3P0's own cache would keep statements inside its proxy, avoiding this.
		PreparedStatement statement;
		if (this.preparedStatements.containsKey(statementKey)) {
			statement = this.preparedStatements.get(statementKey);
		} else {
			statement = prepareStatement(statementKey.getSQL(), generateKeys);
			this.preparedStatements.put(statementKey, statement);
		}
		return statement;
	}

	/**
	 * Get a prepared statement for the given input. Will cache the prepared
	 * statement for this connection.
	 *
	 * @param sqlStatement The SQL for the prepared statement.
	 * @param generateKeys The generate keys enum from Statement.
	 *
	 * @return The prepared statement
	 *
	 * @throws SQLException
	 */
	PreparedStatement getPreparedStatement(String sqlStatement, int generateKeys) throws SQLException {
		PreparedStatement statement;
		String statementKey = "SQL:" + sqlStatement + " Key:" + generateKeys;
		if (adHocPreparedStatements.containsKey(statementKey) && !adHocPreparedStatements.get(statementKey).isClosed()) {
			statement = this.adHocPreparedStatements.get(statementKey);
		} else {
			statement = prepareStatement(sqlStatement, generateKeys);
			this.adHocPreparedStatements.put(statementKey, statement);
		}
		return statement;
	}

	PreparedStatement prepareStatement(String sqlStatement, int generateKeys) throws SQLException {
		PrepareStatement prepareStatement = new PrepareStatement(this.getConnection(), sqlStatement);
		executeCommand(prepareStatement);
		return prepareStatement.getPreparedStatement();
	}

	Statement createStatement() throws SQLException {
		CreateStatement createStatement = new CreateStatement(this.connection);
		executeCommand(createStatement);
		return createStatement.getStatement();
	}

	void beginTransaction() throws SQLException {
		SetAutoCommit setAutoCommit = new SetAutoCommit(connection, false);
		executeCommand(setAutoCommit);
	}

	void commitTransaction() throws SQLException {
		Commit commit = new Commit(connection);
		executeCommand(commit);
		// You must turn auto commit back on when done with the transaction.
		SetAutoCommit setAutoCommit = new SetAutoCommit(connection, true);
		executeCommand(setAutoCommit);
	}

	/**
	 * A rollback that logs exceptions and does not throw, intended for
	 * "internal" use in SleuthkitCase methods where the exception that
	 * motivated the rollback is the exception to report to the client.
	 */
	void rollbackTransaction() {
		try {
			connection.rollback();
		} catch (SQLException e) {
			logger.log(Level.SEVERE, "Error rolling back transaction", e);
		}
		try {
			connection.setAutoCommit(true);
		} catch (SQLException e) {
			logger.log(Level.SEVERE, "Error restoring auto-commit", e);
		}
	}

	/**
	 * A rollback that throws, intended for use by the CaseDbTransaction
	 * class where client code is managing the transaction and the client
	 * may wish to know that the rollback failed.
	 *
	 * @throws SQLException
	 */
	void rollbackTransactionWithThrow() throws SQLException {
		try {
			connection.rollback();
		} finally {
			connection.setAutoCommit(true);
		}
	}

	/**
	 * Blocks until a write lock can be obtained on the tsk_aggregate_score
	 * table. Used to ensure only one thread/client is updating the score at
	 * a time. Can be called multiple times on the same transaction.
	 *
	 * @throws SQLException
	 * @throws TskCoreException
	 */
	void getAggregateScoreTableWriteLock() throws SQLException, TskCoreException {
		switch (getDatabaseType()) {
			case POSTGRESQL:
				AggregateScoreTablePostgreSQLWriteLock tableWriteLock = new AggregateScoreTablePostgreSQLWriteLock(connection);
				executeCommand(tableWriteLock);
				break;
			case SQLITE:
				// We do nothing here because we assume the entire SQLite DB is already locked from
				// when the analysis results were added/deleted in the same transaction. 
				break;
			default:
				throw new TskCoreException("Unknown DB Type: " + getDatabaseType().name());
		}
	}

	ResultSet executeQuery(Statement statement, String query) throws SQLException {
		ExecuteQuery queryCommand = new ExecuteQuery(statement, query);
		executeCommand(queryCommand);
		return queryCommand.getResultSet();
	}

	/**
	 *
	 * @param statement The SQL statement to execute
	 *
	 * @return returns the ResultSet from the execution of the query
	 *
	 * @throws SQLException \ref query_database_page \ref
	 *                      insert_and_update_database_page
	 */
	ResultSet executeQuery(PreparedStatement statement) throws SQLException {
		ExecutePreparedStatementQuery executePreparedStatementQuery = new ExecutePreparedStatementQuery(statement);
		executeCommand(executePreparedStatementQuery);
		return executePreparedStatementQuery.getResultSet();
	}

	void executeUpdate(Statement statement, String update) throws SQLException {
		executeUpdate(statement, update, Statement.NO_GENERATED_KEYS);
	}

	void executeUpdate(Statement statement, String update, int generateKeys) throws SQLException {
		ExecuteStatementUpdate executeStatementUpdate = new ExecuteStatementUpdate(statement, update);
		executeCommand(executeStatementUpdate);
	}

	void executeUpdate(PreparedStatement statement) throws SQLException {
		ExecutePreparedStatementUpdate executePreparedStatementUpdate = new ExecutePreparedStatementUpdate(statement);
		executeCommand(executePreparedStatementUpdate);
	}

	/**
	 * Close the connection to the database.
	 */
	@Override
	public void close() {
		try {
			for (PreparedStatement stmt : preparedStatements.values()) {
				SleuthkitCase.closeStatement(stmt);
			}
			for (PreparedStatement stmt : adHocPreparedStatements.values()) {
				SleuthkitCase.closeStatement(stmt);
			}
			connection.close();
		} catch (SQLException ex) {
			logger.log(Level.SEVERE, "Unable to close connection to case database", ex);
		}
	}

	Connection getConnection() {
		return this.connection;
	}
}

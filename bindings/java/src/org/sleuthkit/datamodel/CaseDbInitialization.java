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

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Level;
import org.sleuthkit.datamodel.TskData.DbType;
import static org.sleuthkit.datamodel.TskData.DbType.POSTGRESQL;
import static org.sleuthkit.datamodel.TskData.DbType.SQLITE;
import org.sleuthkit.datamodel.TskData.ObjectType;
import org.sqlite.SQLiteJDBCLoader;

/**
 * Part of the methods of a case database: CaseDbInitialization.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class CaseDbInitialization extends CaseDbManagers {

	/**
	 * Get the object id of the case object, creating it if this is the first
	 * open since the case was created or upgraded to 9.7.
	 *
	 * This runs on every open rather than only at creation because it has to.
	 * On PostgreSQL two clients can open the same case at the same time and
	 * both find it missing, and acquireSingleUserCaseWriteLock() would not help
	 * because it is a JVM lock that is real only for single-user SQLite. The
	 * primary key on tsk_db_info_extended.name settles the race instead: both
	 * insert, one wins, and both then read back the same id.
	 *
	 * @throws SQLException
	 * @throws TskCoreException
	 */
	void initCaseObject(CaseDbConnection connection) throws SQLException, TskCoreException {
		acquireSingleUserCaseWriteLock();
		try {
			Long existingId = getCaseObjectId(connection);
			if (existingId != null) {
				caseObjectId = existingId;
				return;
			}

			// The object row and the row naming it have to land together. This
			// connection is otherwise in autocommit, so without a transaction a failure
			// after the first insert would leave a parentless CASE object behind that
			// nothing points at, and the next open would make another one.
			connection.beginTransaction();
			try {
				// A null parent, not a self reference. AbstractContent walks up the
				// parent chain in four places and stops only when getParent() returns
				// null, and getContentById() hands back an UnsupportedContent for a type
				// it does not know, so a self-referencing parent would recurse forever
				// in anything generic that touched this object.
				long newObjId = addObject(0, TskData.ObjectType.CASE.getObjectType(), connection);

				String insertSql = String.format("INTO tsk_db_info_extended (name, value) VALUES ('%s', '%d')",
						CASE_OBJECT_ID_KEY, newObjId);
				switch (getDatabaseType()) {
					case POSTGRESQL:
						insertSql = "INSERT " + insertSql + " ON CONFLICT DO NOTHING"; // NON-NLS
						break;
					case SQLITE:
						insertSql = "INSERT OR IGNORE " + insertSql;
						break;
					default:
						throw new TskCoreException("Unknown DB Type: " + getDatabaseType().name());
				}
				try (Statement statement = connection.createStatement()) {
					statement.execute(insertSql);
				}

				Long storedId = getCaseObjectId(connection);
				if (storedId == null) {
					throw new TskCoreException("Error reading back the case object id from tsk_db_info_extended");
				}
				// If another client won the race its object is the case object and the
				// row just added to tsk_objects is an orphan. Remove it rather than
				// leave a second parentless CASE row behind.
				if (storedId.longValue() != newObjId) {
					try (Statement statement = connection.createStatement()) {
						statement.executeUpdate("DELETE FROM tsk_objects WHERE obj_id = " + newObjId);
					}
				}

				connection.commitTransaction();
				caseObjectId = storedId;
			} catch (SQLException | TskCoreException ex) {
				rollbackTransaction(connection);
				throw ex;
			}
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Read the recorded case object id.
	 *
	 * @param connection A case database connection.
	 *
	 * @return The case object id, or null if it has not been recorded yet.
	 *
	 * @throws SQLException
	 */
	Long getCaseObjectId(CaseDbConnection connection) throws SQLException {
		try (Statement statement = connection.createStatement();
				ResultSet resultSet = connection.executeQuery(statement,
						"SELECT value FROM tsk_db_info_extended WHERE name = '" + CASE_OBJECT_ID_KEY + "'")) {

			if (resultSet.next()) {
				return Long.valueOf(resultSet.getString("value"));
			}
			return null;
		}
	}

	/**
	 * Records the current examiner name in the tsk_examiners table
	 *
	 * @param CaseDbConnection
	 *
	 * @throws SQLException
	 * @throws TskCoreException
	 */
	void updateExaminers(CaseDbConnection connection) throws SQLException, TskCoreException {

		String loginName = System.getProperty("user.name");
		if (loginName.isEmpty()) {
			logger.log(Level.SEVERE, "Cannot determine logged in user name");
			return;
		}

		acquireSingleUserCaseWriteLock();
		try {
			PreparedStatement statement;
			switch (getDatabaseType()) {
				case POSTGRESQL:
					statement = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_EXAMINER_POSTGRESQL);
					break;
				case SQLITE:
					statement = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_EXAMINER_SQLITE);
					break;
				default:
					throw new TskCoreException("Unknown DB Type: " + getDatabaseType().name());
			}
			statement.clearParameters();
			statement.setString(1, loginName);
			connection.executeUpdate(statement);
		} catch (SQLException ex) {
			throw new TskCoreException("Error inserting row in tsk_examiners. login name: " + loginName, ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Set up or update the hasChildren map using the tsk_objects table.
	 * 
	 * @throws TskCoreException
	 */
	void populateHasChildrenMap(boolean async) throws TskCoreException {
		if (async) {
			throw new TskCoreException("populateHasChildrenMap: async loading is not supported");
		}

		Runnable childrenBitSetLockInitRunnable = () -> {

			long timestamp = System.currentTimeMillis();

			// Phase 1: hold the write lock only long enough to snapshot all
			// parent IDs from the DB. childrenBitSetLock is NOT held here.
			// Holding both locks simultaneously caused a deadlock: this thread
			// would block on the write lock while an ingest thread held the
			// write lock (via SleuthkitCase.CaseDbTransaction) and blocked on
			// childrenBitSetLock inside setHasChildren().
			List<Long> parentIds = new ArrayList<>();
			Statement statement = null;
			ResultSet resultSet = null;
			acquireSingleUserCaseWriteLock();
			try (CaseDbConnection neoConnection = connections.getConnection()) {
				statement = neoConnection.createStatement();
				String query = "select distinct par_obj_id from tsk_objects"; //NON-NLS
				if (dbType == DbType.POSTGRESQL) {
					query = "select distinct ON (par_obj_id) par_obj_id from tsk_objects"; //NON-NLS
				}
				resultSet = statement.executeQuery(query);
				while (resultSet.next()) {
					parentIds.add(resultSet.getLong("par_obj_id")); //NON-NLS
				}
			} catch (SQLException ex) {
				logger.log(Level.SEVERE, "Error populating parent node cache", ex); //NON-NLS
				throw new AssertionError("Error populating parent node cache", ex); //NON-NLS
			} catch (TskCoreException ex) {
				logger.log(Level.SEVERE, "Error acquiring connection", ex); //NON-NLS
				throw new AssertionError("Error acquiring connection", ex); //NON-NLS
			} finally {
				closeResultSet(resultSet);
				closeStatement(statement);
				releaseSingleUserCaseWriteLock();
			}

			// Phase 2: update the in-memory map under its own lock. The write
			// lock is no longer held so ingest threads can proceed. Any object
			// inserted between phase 1 and phase 2 will have setHasChildren()
			// called by addObject(), so the map stays consistent (bits are
			// only ever set, never cleared).
			childrenBitSetLock.lock();
			try {
				for (Long parentId : parentIds) {
					setHasChildren(parentId, true);
				}
				long delay = System.currentTimeMillis() - timestamp;
				logger.log(Level.INFO, "Time to initialize parent node cache: {0} ms", delay); //NON-NLS
			} finally {
				childrenBitSetLock.unlock();
				//childrenBitSetInitLatch.countDown();
			}
		};

		if (async) {
			CompletableFuture.runAsync(childrenBitSetLockInitRunnable);
		} else {
			childrenBitSetLockInitRunnable.run();
		}
	}

	/**
	 * Add the object IDs for a new data source to the has children map. At
	 * present, we simply reload the entire table.
	 *
	 * @throws TskCoreException
	 */
	void addDataSourceToHasChildrenMap() throws TskCoreException {
		//try {
			// Await initialization. ensure no async version of the init is still running.
			// @@@ UPDATE - REMOVED because everything is now sync
			//childrenBitSetInitLatch.await();
		//} catch (InterruptedException ex) {
		//	throw new AssertionError("Interrupted Exception awaiting Children bit set initialization", ex); //NON-NLS
		//}
		populateHasChildrenMap(false);		 
	}

	/**
	 * Modify the case database to bring it up-to-date with the current version
	 * of the database schema.
	 *
	 * @param dbPath Path to the db file. If dbPath is null, no backup will be
	 *               made.
	 *
	 * @throws Exception
	 */
	void updateDatabaseSchema(String dbPath) throws Exception {
		CaseDbConnection connection = null;
		ResultSet resultSet = null;
		Statement statement = null;
		acquireSingleUserCaseWriteLock();
		try {
			connection = connections.getConnection();
			connection.beginTransaction();

			boolean hasMinorVersion = false;
			ResultSet columns = connection.getConnection().getMetaData().getColumns(null, null, "tsk_db_info", "schema%");
			while (columns.next()) {
				if (columns.getString("COLUMN_NAME").equals("schema_minor_ver")) {
					hasMinorVersion = true;
				}
			}

			// Get the schema version number of the case database from the tsk_db_info table.
			int dbSchemaMajorVersion;
			int dbSchemaMinorVersion = 0; //schemas before 7 have no minor version , default it to zero.

			statement = connection.createStatement();
			resultSet = connection.executeQuery(statement, "SELECT schema_ver"
					+ (hasMinorVersion ? ", schema_minor_ver" : "")
					+ " FROM tsk_db_info"); //NON-NLS
			if (resultSet.next()) {
				dbSchemaMajorVersion = resultSet.getInt("schema_ver"); //NON-NLS
				if (hasMinorVersion) {
					//if there is a minor version column, use it, else default to zero.
					dbSchemaMinorVersion = resultSet.getInt("schema_minor_ver"); //NON-NLS
				}
			} else {
				throw new TskCoreException();
			}
			CaseDbSchemaVersionNumber dbSchemaVersion = new CaseDbSchemaVersionNumber(dbSchemaMajorVersion, dbSchemaMinorVersion);

			resultSet.close();
			resultSet = null;
			statement.close();
			statement = null;
			//check schema compatibility
			if (false == CURRENT_DB_SCHEMA_VERSION.isCompatible(dbSchemaVersion)) {
				//we cannot open a db with a major schema version higher than the current one.
				throw new TskUnsupportedSchemaVersionException(
						"Unsupported DB schema version " + dbSchemaVersion + ", the highest supported schema version is " + CURRENT_DB_SCHEMA_VERSION.getMajor() + ".X");
			} else if (dbSchemaVersion.compareTo(CURRENT_DB_SCHEMA_VERSION) < 0) {
				//The schema version is compatible,possibly after upgrades.

				if (null != dbPath) {
					// Make a backup copy of the database. Client code can get the path of the backup
					// using the getBackupDatabasePath() method.
					String backupFilePath = dbPath + ".schemaVer" + dbSchemaVersion.toString() + ".backup"; //NON-NLS
					copyCaseDB(backupFilePath);
					dbBackupPath = backupFilePath;
				}

				// ***CALL SCHEMA UPDATE METHODS HERE***
				// Each method should examine the schema version passed to it and either:
				//    a. do nothing and return the schema version unchanged, or
				//    b. upgrade the database and return the schema version that the db was upgraded to.
				dbSchemaVersion = updateFromSchema2toSchema3(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema3toSchema4(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema4toSchema5(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema5toSchema6(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema6toSchema7(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema7toSchema7dot1(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema7dot1toSchema7dot2(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema7dot2toSchema8dot0(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema8dot0toSchema8dot1(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema8dot1toSchema8dot2(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema8dot2toSchema8dot3(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema8dot3toSchema8dot4(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema8dot4toSchema8dot5(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema8dot5toSchema8dot6(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema8dot6toSchema9dot0(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema9dot0toSchema9dot1(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema9dot1toSchema9dot2(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema9dot2toSchema9dot3(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema9dot3toSchema9dot4(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema9dot4toSchema9dot5(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema9dot5toSchema9dot6(dbSchemaVersion, connection);
				dbSchemaVersion = updateFromSchema9dot6toSchema9dot7(dbSchemaVersion, connection);

				statement = connection.createStatement();
				connection.executeUpdate(statement, "UPDATE tsk_db_info SET schema_ver = " + dbSchemaVersion.getMajor() + ", schema_minor_ver = " + dbSchemaVersion.getMinor()); //NON-NLS
				connection.executeUpdate(statement, "UPDATE tsk_db_info_extended SET value = " + dbSchemaVersion.getMajor() + " WHERE name = '" + SCHEMA_MAJOR_VERSION_KEY + "'"); //NON-NLS
				connection.executeUpdate(statement, "UPDATE tsk_db_info_extended SET value = " + dbSchemaVersion.getMinor() + " WHERE name = '" + SCHEMA_MINOR_VERSION_KEY + "'"); //NON-NLS
				statement.close();
				statement = null;
			}

			connection.commitTransaction();
		} catch (Exception ex) { // Cannot do exception multi-catch in Java 6, so use catch-all.
			rollbackTransaction(connection);
			throw ex;
		} finally {
			closeResultSet(resultSet);
			closeStatement(statement);
			closeConnection(connection);
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Get the database schema creation version from database. This must be
	 * called after the database upgrades or the tsk_db_info_extended table may
	 * not exist.
	 *
	 * @throws SQLException
	 */
	void initDBSchemaCreationVersion(CaseDbConnection connection) throws SQLException {

		Statement statement = null;
		ResultSet resultSet = null;
		String createdSchemaMajorVersion = "0";
		String createdSchemaMinorVersion = "0";
		acquireSingleUserCaseReadLock();
		try {
			statement = connection.createStatement();
			resultSet = connection.executeQuery(statement, "SELECT name, value FROM tsk_db_info_extended");
			while (resultSet.next()) {
				String name = resultSet.getString("name");
				if (name.equals(CREATION_SCHEMA_MAJOR_VERSION_KEY) || name.equals("CREATED_SCHEMA_MAJOR_VERSION")) {
					createdSchemaMajorVersion = resultSet.getString("value");
				} else if (name.equals(CREATION_SCHEMA_MINOR_VERSION_KEY) || name.equals("CREATED_SCHEMA_MINOR_VERSION")) {
					createdSchemaMinorVersion = resultSet.getString("value");
				}
			}

		} finally {
			closeResultSet(resultSet);
			closeStatement(statement);
			releaseSingleUserCaseReadLock();
		}

		caseDBSchemaCreationVersion = new CaseDbSchemaVersionNumber(Integer.parseInt(createdSchemaMajorVersion), Integer.parseInt(createdSchemaMinorVersion));
	}

	/**
	 * Make a duplicate / backup copy of the current case database. Makes a new
	 * copy only, and continues to use the current connection.
	 *
	 * @param newDBPath Path to the copy to be created. File will be overwritten
	 *                  if it exists.
	 *
	 * @throws IOException if copying fails.
	 */
	public void copyCaseDB(String newDBPath) throws IOException {
		if (dbPath.isEmpty()) {
			throw new IOException("Copying case database files is not supported for this type of case database"); //NON-NLS
		}

		acquireSingleUserCaseWriteLock();
		if (concurrentReads) {
			try (CaseDbConnection connection = connections.getConnection()) {
				SqliteConcurrentReads.checkpoint(connection.getConnection());
			} catch (SQLException | TskCoreException ex) {
				releaseSingleUserCaseWriteLock();
				throw new IOException("Failed to write the database log to the database file before copying it", ex);
			}
		}
		try(InputStream inFile = new FileInputStream(dbPath);
			InputStream in = new BufferedInputStream(inFile);
			OutputStream outFile = new FileOutputStream(newDBPath);
			OutputStream out = new BufferedOutputStream(outFile);) {
			
			int bytesRead = in.read();
			while (bytesRead != -1) {
				out.write(bytesRead);
				bytesRead = in.read();
			}
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Write some SQLite JDBC driver details to the log file.
	 */
	void logSQLiteJDBCDriverInfo() {
		try {
			SleuthkitCase.logger.info(String.format("sqlite-jdbc version %s loaded in %s mode", //NON-NLS
					SQLiteJDBCLoader.getVersion(), SQLiteJDBCLoader.isNativeMode()
					? "native" : "pure-java")); //NON-NLS
		} catch (Exception ex) {
			SleuthkitCase.logger.log(Level.SEVERE, "Error querying case database mode", ex);
		}
	}

}

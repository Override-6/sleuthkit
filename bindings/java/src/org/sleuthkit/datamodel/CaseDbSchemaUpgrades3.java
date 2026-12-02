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

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.sleuthkit.datamodel.TskData.DbType;
import static org.sleuthkit.datamodel.TskData.DbType.POSTGRESQL;
import static org.sleuthkit.datamodel.TskData.DbType.SQLITE;

/**
 * Part of the methods of a case database: CaseDbSchemaUpgrades3.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class CaseDbSchemaUpgrades3 extends CaseDbSchemaUpgrades2 {

	CaseDbSchemaVersionNumber updateFromSchema9dot0toSchema9dot1(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException {
		if (schemaVersion.getMajor() != 9) {
			return schemaVersion;
		}

		if (schemaVersion.getMinor() != 0) {
			return schemaVersion;
		}

		Statement statement = connection.createStatement();
		ResultSet results = null;
		acquireSingleUserCaseWriteLock();
		try {
			// The 9.0 schema contained method_category columns that were renamed to priority.
			switch (getDatabaseType()) {
				case POSTGRESQL:
					// Check if the misnamed column is present. We'll assume here that the column will exist
					// in both tables if present in one.
					results = statement.executeQuery("SELECT column_name FROM information_schema.columns "
							+ "WHERE table_name='tsk_analysis_results' and column_name='method_category'");
					if (results.next()) {
						// In PostgreSQL we can delete the column
						statement.execute("ALTER TABLE tsk_analysis_results "
								+ "DROP COLUMN method_category");
						statement.execute("ALTER TABLE tsk_aggregate_score "
								+ "DROP COLUMN method_category");
					}
					break;
				case SQLITE:
					// Check if the misnamed column is present. We'll assume here that the column will exist
					// in both tables if present in one.
					boolean hasMisnamedColumn = false;
					results = statement.executeQuery("pragma table_info('tsk_analysis_results')");
					while (results.next()) {
						if (results.getString("name") != null && results.getString("name").equals("method_category")) {
							hasMisnamedColumn = true;
							break;
						}
					}

					if (hasMisnamedColumn) {
						// Since we can't rename the column we'll need to make a new table and copy the data.
						// We'll add the priority column later.
						statement.execute("CREATE TABLE temp_tsk_analysis_results (artifact_obj_id INTEGER PRIMARY KEY, "
								+ "conclusion TEXT, "
								+ "significance INTEGER NOT NULL, "
								+ "configuration TEXT, justification TEXT, "
								+ "ignore_score INTEGER DEFAULT 0 " // boolean	
								+ ")");
						statement.execute("CREATE TABLE temp_tsk_aggregate_score( obj_id INTEGER PRIMARY KEY, "
								+ "data_source_obj_id INTEGER, "
								+ "significance INTEGER NOT NULL, "
								+ "UNIQUE (obj_id),"
								+ "FOREIGN KEY(obj_id) REFERENCES tsk_objects(obj_id) ON DELETE CASCADE, "
								+ "FOREIGN KEY(data_source_obj_id) REFERENCES tsk_objects(obj_id) ON DELETE CASCADE "
								+ ")");

						// Copy the data
						statement.execute("INSERT INTO temp_tsk_analysis_results(artifact_obj_id, "
								+ "conclusion, justification, significance, configuration, ignore_score) "
								+ "SELECT artifact_obj_id, conclusion, justification, significance, configuration, ignore_score FROM tsk_analysis_results");
						statement.execute("INSERT INTO temp_tsk_aggregate_score(obj_id, "
								+ "data_source_obj_id, significance) "
								+ "SELECT obj_id, data_source_obj_id, significance FROM tsk_aggregate_score");

						// Drop the old tables
						statement.execute("DROP TABLE tsk_analysis_results");
						statement.execute("DROP TABLE tsk_aggregate_score");

						// Rename the new tables
						statement.execute("ALTER TABLE temp_tsk_analysis_results RENAME TO tsk_analysis_results");
						statement.execute("ALTER TABLE temp_tsk_aggregate_score RENAME TO tsk_aggregate_score");

					}
					break;
				default:
					throw new TskCoreException("Unsupported database type: " + getDatabaseType().toString());
			}

			// add an index on tsk_file_attributes table.
			statement.execute("CREATE INDEX tsk_file_attributes_obj_id ON tsk_file_attributes(obj_id)");

			statement.execute("ALTER TABLE tsk_analysis_results ADD COLUMN priority INTEGER NOT NULL DEFAULT " + Score.Priority.NORMAL.getId());
			statement.execute("ALTER TABLE tsk_aggregate_score ADD COLUMN priority INTEGER NOT NULL DEFAULT " + Score.Priority.NORMAL.getId());

			statement.execute("UPDATE blackboard_artifact_types SET category_type = 1 WHERE artifact_type_id = 16");

			return new CaseDbSchemaVersionNumber(9, 1);
		} finally {
			closeResultSet(results);
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Upgrade the database schema from 9.1 to 9.2 This upgrade includes: -
	 * modify the UNIQUE constraint on tsk_os_account_instances to include the
	 * instance_type column.
	 *
	 * @param schemaVersion Current schema version - must be 9.1
	 * @param connection    Database connection to use.
	 *
	 * @return New schema version
	 *
	 * @throws SQLException
	 * @throws TskCoreException
	 */
	CaseDbSchemaVersionNumber updateFromSchema9dot1toSchema9dot2(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException {
		if (schemaVersion.getMajor() != 9) {
			return schemaVersion;
		}

		if (schemaVersion.getMinor() != 1) {
			return schemaVersion;
		}

		Statement updateSchemaStatement = connection.createStatement();
		ResultSet results = null;
		acquireSingleUserCaseWriteLock();
		try {

			String bigIntDataType = "BIGINT";
			String primaryKeyType = "BIGSERIAL";

			if (this.dbType.equals(DbType.SQLITE)) {
				bigIntDataType = "INTEGER";
				primaryKeyType = "INTEGER";
			}

			// In 9.2 we modified the UNIQUE constraint on tsk_os_account_instances to include instance_type column.
			// Since SQLite does not allow to drop or alter constraints, we will create a new table, copy the data and delete the old table.
			// Rename existing table
			updateSchemaStatement.execute("ALTER TABLE tsk_os_account_instances RENAME TO old_tsk_os_account_instances");

			// New table
			updateSchemaStatement.execute("CREATE TABLE tsk_os_account_instances (id " + primaryKeyType + " PRIMARY KEY, "
					+ "os_account_obj_id " + bigIntDataType + " NOT NULL, "
					+ "data_source_obj_id " + bigIntDataType + " NOT NULL, "
					+ "instance_type INTEGER NOT NULL, " // PerformedActionOn/ReferencedOn
					+ "UNIQUE(os_account_obj_id, data_source_obj_id, instance_type), "
					+ "FOREIGN KEY(os_account_obj_id) REFERENCES tsk_os_accounts(os_account_obj_id) ON DELETE CASCADE, "
					+ "FOREIGN KEY(data_source_obj_id) REFERENCES tsk_objects(obj_id) ON DELETE CASCADE ) ");

			// Copy the data from old table, order by id preserves the primary key. 
			updateSchemaStatement.execute("INSERT INTO tsk_os_account_instances(os_account_obj_id, "
					+ "data_source_obj_id, instance_type) SELECT os_account_obj_id, data_source_obj_id, instance_type FROM old_tsk_os_account_instances ORDER BY id ASC");

			// delete old table
			updateSchemaStatement.execute("DROP TABLE old_tsk_os_account_instances");

			return new CaseDbSchemaVersionNumber(9, 2);
		} finally {
			closeResultSet(results);
			closeStatement(updateSchemaStatement);
			releaseSingleUserCaseWriteLock();
		}
	}

	CaseDbSchemaVersionNumber updateFromSchema9dot2toSchema9dot3(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException {
		if (schemaVersion.getMajor() != 9) {
			return schemaVersion;
		}

		if (schemaVersion.getMinor() != 2) {
			return schemaVersion;
		}

		Statement statement = connection.createStatement();
		acquireSingleUserCaseWriteLock();
		try {
			// add a new column 'sha1' to tsk_files
			statement.execute("ALTER TABLE tsk_files ADD COLUMN sha1 TEXT");

			return new CaseDbSchemaVersionNumber(9, 3);

		} finally {
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	CaseDbSchemaVersionNumber updateFromSchema9dot3toSchema9dot4(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException {
		if (schemaVersion.getMajor() != 9) {
			return schemaVersion;
		}

		if (schemaVersion.getMinor() != 3) {
			return schemaVersion;
		}

		Statement statement = connection.createStatement();
		acquireSingleUserCaseWriteLock();
		try {
			// Add file_collection_status_types table
			statement.execute("CREATE TABLE file_collection_status_types (collection_status_type INTEGER PRIMARY KEY, name TEXT NOT NULL);");
			initCollectedStatusTypes(connection);
			
			// add a new column 'collected' to tsk_files
			statement.execute("ALTER TABLE tsk_files ADD COLUMN collected INTEGER NOT NULL DEFAULT " + 
					TskData.CollectedStatus.UNKNOWN.getType() + ";");

			return new CaseDbSchemaVersionNumber(9, 4);

		} finally {
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	CaseDbSchemaVersionNumber updateFromSchema9dot4toSchema9dot5(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException {
		if (schemaVersion.getMajor() != 9) {
			return schemaVersion;
		}

		if (schemaVersion.getMinor() != 4) {
			return schemaVersion;
		}

		Statement statement = connection.createStatement();
		acquireSingleUserCaseWriteLock();
		try { 
			// Adding indexes to the os account table
			statement.execute("CREATE INDEX tsk_os_accounts_login_name_idx  ON tsk_os_accounts(login_name, db_status, realm_id)");
			statement.execute("CREATE INDEX tsk_os_accounts_addr_idx  ON tsk_os_accounts(addr, db_status, realm_id)");
			statement.execute("CREATE INDEX tsk_os_account_realms_realm_name_idx  ON tsk_os_account_realms(realm_name)");
			statement.execute("CREATE INDEX tsk_os_account_realms_realm_addr_idx  ON tsk_os_account_realms(realm_addr)");
			
			return new CaseDbSchemaVersionNumber(9, 5);

		} finally {
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	CaseDbSchemaVersionNumber updateFromSchema9dot5toSchema9dot6(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException {
		if (schemaVersion.getMajor() != 9) {
			return schemaVersion;
		}

		if (schemaVersion.getMinor() != 5) {
			return schemaVersion;
		}
		
		String insertSQL = "";
		switch (getDatabaseType()) {
			case POSTGRESQL:
				insertSQL = "CREATE INDEX tsk_files_datasrc_md5_size_partial_index ON tsk_files(data_source_obj_id, md5, size) WHERE md5 IS NOT NULL AND size > 0"; //NON-NLS
				break;
			case SQLITE:
				insertSQL = "CREATE INDEX tsk_files_datasrc_md5_size_index ON tsk_files(data_source_obj_id, md5, size)";
				break;
			default:
				throw new TskCoreException("Unknown DB Type: " + getDatabaseType().name());
		}

		Statement statement = connection.createStatement();
		acquireSingleUserCaseWriteLock();
		try { 
			// Adding index to the tsk_files table
			statement.execute(insertSQL);
			
			return new CaseDbSchemaVersionNumber(9, 6);

		} finally {
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * 9.6 is the schema of the 4.15.0 release; everything added since is in this
	 * one step, in four parts.
	 */
	CaseDbSchemaVersionNumber updateFromSchema9dot6toSchema9dot7(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException {
		if (schemaVersion.getMajor() != 9) {
			return schemaVersion;
		}

		if (schemaVersion.getMinor() != 6) {
			return schemaVersion;
		}

		String bigIntDataType = "BIGINT";
		String primaryKeyType = "BIGSERIAL";
		if (this.dbType.equals(DbType.SQLITE)) {
			bigIntDataType = "INTEGER";
			primaryKeyType = "INTEGER";
		}

		// Part 1 - Add indexes on os_account_obj_id for tsk_files and tsk_data_artifacts. The OS-account merge
		// (mergeOsAccounts) rewrites this column via "WHERE os_account_obj_id = ?"; without an index those
		// UPDATEs force sequential scans of these large tables.
		String filesIndexSQL;
		String dataArtifactsIndexSQL;
		switch (getDatabaseType()) {
			case POSTGRESQL:
				// Partial so the index stays tiny - the vast majority of rows have no OS account.
				filesIndexSQL = "CREATE INDEX tsk_files_os_account_obj_id_partial_index ON tsk_files(os_account_obj_id) WHERE os_account_obj_id IS NOT NULL"; //NON-NLS
				dataArtifactsIndexSQL = "CREATE INDEX tsk_data_artifacts_os_account_obj_id_partial_index ON tsk_data_artifacts(os_account_obj_id) WHERE os_account_obj_id IS NOT NULL"; //NON-NLS
				break;
			case SQLITE:
				// SQLite cannot use an "IS NOT NULL" partial predicate, so these are full indexes.
				filesIndexSQL = "CREATE INDEX tsk_files_os_account_obj_id_index ON tsk_files(os_account_obj_id)"; //NON-NLS
				dataArtifactsIndexSQL = "CREATE INDEX tsk_data_artifacts_os_account_obj_id_index ON tsk_data_artifacts(os_account_obj_id)"; //NON-NLS
				break;
			default:
				throw new TskCoreException("Unknown DB Type: " + getDatabaseType().name());
		}

		// Composite covering index for grouping and lookups of files by (name, size) within a data source -
		// e.g. duplicate-filename aggregates (sort-free GroupAggregate) and known-file name lookups. extension is
		// carried as a payload column so extension filters are satisfied without a heap fetch. Not partial, so it
		// covers files of any size; the SQL is identical on PostgreSQL and SQLite.
		String nameSizeIndexSQL = "CREATE INDEX tsk_files_datasrc_name_size_index ON tsk_files(data_source_obj_id, name, size, extension)"; //NON-NLS

		Statement statement = connection.createStatement();
		acquireSingleUserCaseWriteLock();
		try {
			statement.execute(filesIndexSQL);
			statement.execute(dataArtifactsIndexSQL);
			statement.execute(nameSizeIndexSQL);

			// Part 2 - Alternate/secondary names for an OS account (UPN, down-level SAM name, object id, ...),
			// beyond the single login_name/addr on tsk_os_accounts, so an account can be resolved by any
			// observed name form. See OsAccount.OsAccountNameType.
			statement.execute("CREATE TABLE tsk_os_account_names (id " + primaryKeyType + " PRIMARY KEY, "
					+ "os_account_obj_id " + bigIntDataType + " NOT NULL, "
					+ "host_id " + bigIntDataType + ", "
					+ "name TEXT NOT NULL, "
					+ "name_type INTEGER NOT NULL, "
					+ "UNIQUE(os_account_obj_id, name, name_type, host_id), "
					+ "FOREIGN KEY(os_account_obj_id) REFERENCES tsk_os_accounts(os_account_obj_id) ON DELETE CASCADE, "
					+ "FOREIGN KEY(host_id) REFERENCES tsk_hosts(id) ON DELETE CASCADE )");

			statement.execute("CREATE INDEX tsk_os_account_names_name_idx ON tsk_os_account_names(name, host_id)");

			// Part 3 - Notes: text about an object in the case that has no score and can change after
			// it is written. See CaseDatabaseFactory.createNoteTables() for the same DDL with
			// the full column commentary, and NoteManager for the API over it.
			//
			// There is no table for the case object. Its id is a database-level singleton
			// fact, which is what tsk_db_info_extended already is, and that table exists in
			// every 9.x database. The row is written by initCaseObject() on the first open
			// after this upgrade, so this method creates the tables and nothing else.
			statement.execute("CREATE TABLE tsk_note_types (note_type_id " + primaryKeyType + " PRIMARY KEY, "
					+ "type_name TEXT NOT NULL UNIQUE, "
					+ "note_type_display_name TEXT, "
					+ "description TEXT)");

			statement.execute("CREATE TABLE tsk_authors (author_id " + primaryKeyType + " PRIMARY KEY, "
					+ "author_type INTEGER NOT NULL, "
					+ "author_name TEXT NOT NULL, "
					+ "author_display_name TEXT NOT NULL, "
					+ "UNIQUE(author_type, author_name))");

			statement.execute("CREATE TABLE tsk_notes (note_id " + primaryKeyType + " PRIMARY KEY, "
					+ "obj_id " + bigIntDataType + " NOT NULL, "
					+ "data_source_obj_id " + bigIntDataType + ", "
					+ "note_type_id " + bigIntDataType + " NOT NULL, "
					+ "body TEXT NOT NULL, "
					+ "payload TEXT, "
					+ "author_id " + bigIntDataType + " NOT NULL, "
					+ "configuration TEXT, "
					+ "created_time " + bigIntDataType + " NOT NULL, "
					+ "modified_time " + bigIntDataType + ", "
					+ "parent_note_id " + bigIntDataType + ", "
					+ "root_note_id " + bigIntDataType + ", "
					+ "is_deleted INTEGER NOT NULL DEFAULT 0, "
					+ "analysis_result_id " + bigIntDataType + ", "
					+ "FOREIGN KEY(obj_id) REFERENCES tsk_objects(obj_id) ON DELETE CASCADE, "
					+ "FOREIGN KEY(data_source_obj_id) REFERENCES tsk_objects(obj_id) ON DELETE CASCADE, "
					+ "FOREIGN KEY(note_type_id) REFERENCES tsk_note_types(note_type_id), "
					+ "FOREIGN KEY(author_id) REFERENCES tsk_authors(author_id), "
					+ "FOREIGN KEY(parent_note_id) REFERENCES tsk_notes(note_id) ON DELETE CASCADE, "
					+ "FOREIGN KEY(root_note_id) REFERENCES tsk_notes(note_id), "
					+ "FOREIGN KEY(analysis_result_id) REFERENCES tsk_analysis_results(artifact_obj_id) ON DELETE SET NULL)");

			statement.execute("CREATE INDEX tsk_notes_obj_id_created_index ON tsk_notes(obj_id, created_time)");
			statement.execute("CREATE INDEX tsk_notes_datasrc_type_index ON tsk_notes(data_source_obj_id, note_type_id)");
			statement.execute("CREATE INDEX tsk_notes_root_index ON tsk_notes(root_note_id)");

			if (this.dbType.equals(DbType.SQLITE)) {
				statement.execute("CREATE INDEX tsk_notes_ar_index ON tsk_notes(analysis_result_id)");
			} else {
				statement.execute("CREATE INDEX tsk_notes_ar_partial_index ON tsk_notes(analysis_result_id) WHERE analysis_result_id IS NOT NULL");
			}

			// Part 4 - An account's attributes are read by account, once or twice for every account
			// added; without this index each read scans the table, which holds every host's accounts.
			statement.execute("CREATE INDEX tsk_os_account_attributes_os_account_obj_id_idx ON tsk_os_account_attributes(os_account_obj_id)");

			return new CaseDbSchemaVersionNumber(9, 7);
		} finally {
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

}

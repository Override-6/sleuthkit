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

import com.zaxxer.sparsebits.SparseBitSet;
import java.io.IOException;
import java.net.InetAddress;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Collection;
import java.util.Collections;
import java.util.MissingResourceException;
import java.util.Set;
import org.sleuthkit.datamodel.IngestJobInfo.IngestJobStatusType;
import org.sleuthkit.datamodel.IngestModuleInfo.IngestModuleType;
import org.sleuthkit.datamodel.TskData.DbType;
import static org.sleuthkit.datamodel.TskData.DbType.POSTGRESQL;
import static org.sleuthkit.datamodel.TskData.DbType.SQLITE;

/**
 * Part of the methods of a case database: CaseDbManagers.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class CaseDbManagers extends CaseDbConnections {

	public void registerForEvents(Object listener) {
		eventBus.register(listener);
	}

	public void unregisterForEvents(Object listener) {
		eventBus.unregister(listener);
	}

	void fireTSKEvent(Object event) {
		eventBus.post(event);
	}

	/**
	 * Attempts to connect to the database with the passed in settings, throws
	 * if the settings are not sufficient to connect to the database type
	 * indicated. Only attempts to connect to remote databases.
	 *
	 * When issues occur, it attempts to diagnose them by looking at the
	 * exception messages, returning the appropriate user-facing text for the
	 * exception received. This method expects the Exceptions messages to be in
	 * English and compares against English text.
	 *
	 * @param info The connection information
	 *
	 * @throws org.sleuthkit.datamodel.TskCoreException
	 */
	public static void tryConnect(CaseDbConnectionInfo info) throws TskCoreException {
		// Check if we can talk to the database.
		if (info.getHost() == null || info.getHost().isEmpty()) {
			throw new TskCoreException(bundle.getString("DatabaseConnectionCheck.MissingHostname")); //NON-NLS
		} else if (info.getPort() == null || info.getPort().isEmpty()) {
			throw new TskCoreException(bundle.getString("DatabaseConnectionCheck.MissingPort")); //NON-NLS
		} else if (info.getUserName() == null || info.getUserName().isEmpty()) {
			throw new TskCoreException(bundle.getString("DatabaseConnectionCheck.MissingUsername")); //NON-NLS
		} else if (info.getPassword() == null || info.getPassword().isEmpty()) {
			throw new TskCoreException(bundle.getString("DatabaseConnectionCheck.MissingPassword")); //NON-NLS
		}

		try {
			Class.forName("org.postgresql.Driver"); //NON-NLS
			String connectionURL = "jdbc:postgresql://" + info.getHost() + ":" + info.getPort() + "/postgres";
			if (info.isSslEnabled()) {				
				if (info.isSslVerify()) {
					if (info.getCustomSslValidationClassName().isBlank()) {
						connectionURL += CaseDatabaseFactory.SSL_VERIFY_DEFAULT_URL;
					} else {
						// use custom SSL certificate validation class
						connectionURL += CaseDatabaseFactory.getCustomPostrgesSslVerificationUrl(info.getCustomSslValidationClassName());
					}
				} else {
					connectionURL += CaseDatabaseFactory.SSL_NONVERIFY_URL;
				}
			}
			Connection conn = DriverManager.getConnection(connectionURL, info.getUserName(), info.getPassword()); //NON-NLS
			if (conn != null) {
				conn.close();
			}
		} catch (SQLException ex) {
			String result;
			String sqlState = ex.getSQLState().toLowerCase();
			if (sqlState.startsWith(SQL_ERROR_CONNECTION_GROUP)) {				
				if (SQL_CONNECTION_REJECTED.equals(ex.getSQLState())) {
					if (info.isSslEnabled()) {
						result = "Server rejected the SSL connection attempt. Check SSL configuration.";
					} else {
						result = "Server rejected the connection attempt. Check server configuration.";
					}					
				} else if (UNABLE_TO_VERIFY_SSL.equals(ex.getSQLState())) {
					result = "Unable to verify SSL certificates. Check SSL configuration.";
				} else {
					try {
						if (InetAddress.getByName(info.getHost()).isReachable(IS_REACHABLE_TIMEOUT_MS)) {
							// if we can reach the host, then it's probably port problem
							result = bundle.getString("DatabaseConnectionCheck.Port"); //NON-NLS
						} else {
							result = bundle.getString("DatabaseConnectionCheck.HostnameOrPort"); //NON-NLS
						}
					} catch (IOException | MissingResourceException any) {
						// it may be anything
						result = bundle.getString("DatabaseConnectionCheck.Everything"); //NON-NLS
					}
				}
			} else if (sqlState.startsWith(SQL_ERROR_AUTHENTICATION_GROUP)) {
				result = bundle.getString("DatabaseConnectionCheck.Authentication"); //NON-NLS
			} else if (sqlState.startsWith(SQL_ERROR_PRIVILEGE_GROUP)) {
				result = bundle.getString("DatabaseConnectionCheck.Access"); //NON-NLS
			} else if (sqlState.startsWith(SQL_ERROR_RESOURCE_GROUP)) {
				result = bundle.getString("DatabaseConnectionCheck.ServerDiskSpace"); //NON-NLS
			} else if (sqlState.startsWith(SQL_ERROR_LIMIT_GROUP)) {
				result = bundle.getString("DatabaseConnectionCheck.ServerRestart"); //NON-NLS
			} else if (sqlState.startsWith(SQL_ERROR_INTERNAL_GROUP)) {
				result = bundle.getString("DatabaseConnectionCheck.InternalServerIssue"); //NON-NLS
			} else {
				result = bundle.getString("DatabaseConnectionCheck.Connection"); //NON-NLS
			}
			throw new TskCoreException(result);
		} catch (ClassNotFoundException ex) {
			throw new TskCoreException(bundle.getString("DatabaseConnectionCheck.Installation")); //NON-NLS
		}
	}

	/**
	 * Frees a case handle after the SleuthkitCase constructor it was passed to failed to
	 * complete, so the native handle / HandleCache entry doesn't leak - the caller (one of the
	 * openCase()/newCase() factory methods) creates this handle before calling the
	 * constructor, so the constructor itself has no opportunity to release it on its own
	 * failure. Never throws - any failure freeing the handle is attached to the original
	 * exception as a suppressed exception rather than replacing it.
	 *
	 * @param caseHandle The handle to free.
	 * @param originalEx The exception that motivated freeing the handle.
	 */
	static void freeCaseHandleQuietly(SleuthkitJNI.CaseDbHandle caseHandle, Throwable originalEx) {
		try {
			caseHandle.free();
		} catch (TskCoreException freeEx) {
			originalEx.addSuppressed(freeEx);
		}
	}

	void init() throws Exception {
		blackboard = new Blackboard((SleuthkitCase) this);
		updateDatabaseSchema(null); 
		try (CaseDbConnection connection = connections.getConnection()) {
			blackboard.initBlackboardArtifactTypes(connection);
			blackboard.initBlackboardAttributeTypes(connection);
			initNextArtifactId(connection);
			initIngestModuleTypes(connection);
			initIngestStatusTypes(connection);
			initReviewStatuses(connection);
			initEncodingTypes(connection);
			initCollectedStatusTypes(connection);
			initNoteTypes(connection);
			initCaseObject(connection);
			// @@@ UPDATE TO ALLOW CT TO BE ASYNC
			populateHasChildrenMap(false);
			updateExaminers(connection);
			initDBSchemaCreationVersion(connection);
		}

		fileManager = new FileManager((SleuthkitCase) this);
		communicationsMgr = new CommunicationsManager((SleuthkitCase) this);
		timelineMgr = new TimelineManager((SleuthkitCase) this);
		dbAccessManager = new CaseDbAccessManager((SleuthkitCase) this);
		taggingMgr = new TaggingManager((SleuthkitCase) this);
		scoringManager = new ScoringManager((SleuthkitCase) this);
		osAccountRealmManager = new OsAccountRealmManager((SleuthkitCase) this);
		osAccountManager = new OsAccountManager((SleuthkitCase) this);
		hostManager = new HostManager((SleuthkitCase) this);
		personManager = new PersonManager((SleuthkitCase) this);
		hostAddressManager = new HostAddressManager((SleuthkitCase) this);
		authorManager = new AuthorManager((SleuthkitCase) this);
		noteManager = new NoteManager((SleuthkitCase) this);
	}

	/**
	 * Returns the custom content provider for this case if one exists.
	 * Otherwise, returns null.
	 *
	 * @return The custom content provider for this case if one exists.
	 *         Otherwise, returns null.
	 */
	ContentStreamProvider getContentProvider() {
		return this.contentProvider;
	}

	/**
	 * Returns a set of core table names in the SleuthKit Case database.
	 *
	 * @return set of core table names
	 */
	static Set<String> getCoreTableNames() {
		return Collections.unmodifiableSet(CORE_TABLE_NAMES);
	}

	/**
	 * Returns a set of core index names in the SleuthKit case database.
	 *
	 * @return set of core index names
	 */
	static Set<String> getCoreIndexNames() {
		return Collections.unmodifiableSet(CORE_INDEX_NAMES);
	}

	/**
	 * Use the internal map to determine whether the content object has children
	 * (of any type).
	 *
	 * @param content
	 *
	 * @return true if the content has children, false otherwise
	 */
	boolean getHasChildren(Content content) {
		
		//try {
			// Await initialization 
			// @@@ UPDATE - REMOVED because everything is now sync
			//childrenBitSetInitLatch.await();
		//} catch (InterruptedException ex) {
		//	throw new AssertionError("Interrupted Exception awaiting Children bit set initialization", ex); //NON-NLS
		//}
		childrenBitSetLock.lock();
		try {
			long objId = content.getId();
			long mapIndex = objId / Integer.MAX_VALUE;
			int mapValue = (int) (objId % Integer.MAX_VALUE);

			if (hasChildrenBitSetMap.containsKey(mapIndex)) {
				return hasChildrenBitSetMap.get(mapIndex).get(mapValue);
			}
			return false;

		} finally {
			childrenBitSetLock.unlock();
		}
	}

	/**
	 * Add this objId to the list of objects that have children (of any type).
	 *
	 * Callers must NOT hold a database lock when calling this
	 * method. It can cause a deadlock if the async task to load it hasn't 
	 * started yet. 
	 *
	 * @param objId
	 */
	void setHasChildren(Long objId) {
		setHasChildren(objId, false);
	}

	/**
	 * Add this objId to the list of objects that have children (of any type).
	 *
	 * See the no-arg overload for the constraint on not holding the DB 
	 * lock when initializing is false.
	 *
	 * @param objId
	 * @param initializing set to true if invoked from initialization
	 */
	void setHasChildren(Long objId, boolean initializing) {
		//try {
			//if (!initializing) {
				// If the current thread holds the write lock and initialization has
				// not completed, populateHasChildrenMap cannot have run its DB query
				// yet (it acquires the write lock first). Calling await() here would
				// deadlock because populateHasChildrenMap is blocked waiting for the
				// same write lock this thread holds. Return early — the parent will
				// be captured by populateHasChildrenMap when the write lock releases.
				
				// @@@ UPDATE - REMOVED because everything is now sync
				///if (rwLock.isWriteLockedByCurrentThread() && childrenBitSetInitLatch.getCount() > 0) {
				//	return;
				//}
				//childrenBitSetInitLatch.await();
			//}
		//} catch (InterruptedException ex) {
	//		throw new AssertionError("Interrupted Exception awaiting Children bit set initialization",ex); //NON-NLS
		//}

		childrenBitSetLock.lock();
		try {
			long mapIndex = objId / Integer.MAX_VALUE;
			int mapValue = (int) (objId % Integer.MAX_VALUE);

			if (hasChildrenBitSetMap.containsKey(mapIndex)) {
				hasChildrenBitSetMap.get(mapIndex).set(mapValue);
			} else {
				SparseBitSet bitSet = new SparseBitSet();
				bitSet.set(mapValue);
				hasChildrenBitSetMap.put(mapIndex, bitSet);
			}
		} finally {
			childrenBitSetLock.unlock();
		}
	}

	/**
	 * Marks each non-zero parent id in the collection as having children.
	 * Memory-only update; safe to call from any thread.
	 *
	 * Used by the batched artifact-creation path to amortize the parent
	 * has-children bookkeeping across a chunk of newly-created artifacts.
	 *
	 * @param parentIds Parent obj_ids; nulls and zeros are ignored to mirror
	 *                  the single-row {@code addObject} semantics.
	 */
	void markParentsHaveChildren(Collection<Long> parentIds) {
		if (parentIds == null || parentIds.isEmpty()) {
			return;
		}
		for (Long parentId : parentIds) {
			if (parentId != null && parentId != 0L) {
				setHasChildren(parentId);
			}
		}
	}

	/**
	 * Gets the communications manager for this case.
	 *
	 * @return The per case CommunicationsManager object.
	 *
	 * @throws org.sleuthkit.datamodel.TskCoreException
	 */
	public CommunicationsManager getCommunicationsManager() throws TskCoreException {
		return communicationsMgr;
	}

	/**
	 * Gets the artifacts blackboard for this case.
	 *
	 * @return The per case Blackboard object.
	 */
	public Blackboard getBlackboard() {
		return blackboard;
	}

	/**
	 * Gets the file manager for this case.
	 *
	 * @return The per case FileManager object.
	 */
	public FileManager getFileManager() {
		return fileManager;
	}

	/**
	 * Gets the communications manager for this case.
	 *
	 * @return The per case TimelineManager object.
	 *
	 * @throws org.sleuthkit.datamodel.TskCoreException
	 */
	public TimelineManager getTimelineManager() throws TskCoreException {
		return timelineMgr;
	}

	/*
	 * Gets the case database access manager for this case.
	 *
	 * @return The per case CaseDbAccessManager object.
	 *
	 * @throws org.sleuthkit.datamodel.TskCoreException
	 */
	public CaseDbAccessManager getCaseDbAccessManager() throws TskCoreException {
		return dbAccessManager;
	}

	/**
	 * Get the case database TaggingManager object.
	 *
	 * @return The per case TaggingManager object.
	 */
	public TaggingManager getTaggingManager() {
		return taggingMgr;
	}

	/**
	 * Gets the scoring manager for this case.
	 *
	 * @return The per case ScoringManager object.
	 *
	 * @throws org.sleuthkit.datamodel.TskCoreException
	 */
	public ScoringManager getScoringManager() throws TskCoreException {
		return scoringManager;
	}

	/**
	 * Gets the OS account realm manager for this case.
	 *
	 * @return The per case OsAccountRealmManager object.
	 *
	 * @throws TskCoreException
	 */
	public OsAccountRealmManager getOsAccountRealmManager() throws TskCoreException {
		return osAccountRealmManager;
	}

	/**
	 * Gets the OS account manager for this case.
	 *
	 * @return The per case OsAccountManager object.
	 *
	 * @throws TskCoreException
	 */
	public OsAccountManager getOsAccountManager() throws TskCoreException {
		return osAccountManager;
	}

	/**
	 * Gets the Hosts manager for this case.
	 *
	 * @return The per case HostManager object.
	 *
	 * @throws TskCoreException
	 */
	public HostManager getHostManager() throws TskCoreException {
		return hostManager;
	}

	/**
	 * Gets the Person manager for this case.
	 *
	 * @return The per case PersonManager object.
	 *
	 * @throws TskCoreException
	 */
	public PersonManager getPersonManager() throws TskCoreException {
		return personManager;
	}

	/**
	 * Gets the HostAddress manager for this case.
	 *
	 * @return The per case HostAddressManager object.
	 *
	 * @throws TskCoreException
	 */
	public HostAddressManager getHostAddressManager() throws TskCoreException {
		return hostAddressManager;
	}

	/**
	 * Gets the note manager for this case.
	 *
	 * @return The per case NoteManager object.
	 *
	 * @throws TskCoreException
	 */
	public NoteManager getNoteManager() throws TskCoreException {
		return noteManager;
	}

	/**
	 * Gets the author manager for this case.
	 *
	 * @return The per case AuthorManager object.
	 *
	 * @throws TskCoreException
	 */
	public AuthorManager getAuthorManager() throws TskCoreException {
		return authorManager;
	}

	/**
	 * Gets the object id of the row in tsk_objects that stands for the case
	 * itself. It is a root level object, a sibling of the data sources rather
	 * than their parent, and it exists so that case level content such as a
	 * summary of the whole incident has an object to hang from.
	 *
	 * The case is not exposed as a Content: it is not forensic content, and a
	 * new Content subtype would mean a new method on the public ContentVisitor
	 * and SleuthkitItemVisitor interfaces and a coordinated release with every
	 * implementor. It is a plain object id instead.
	 *
	 * @return The object id of the case object.
	 */
	public long getCaseObjectId() {
		return caseObjectId;
	}

	/**
	 * Initializes the next artifact id. If there are entries in the
	 * blackboard_artifacts table we will use max(artifact_id) + 1 otherwise we
	 * will initialize the value to 0x8000000000000000 (the maximum negative
	 * signed long).
	 *
	 * @throws SQLException Thrown if there is an error querying the
	 *                      blackboard_artifacts table.
	 */
	void initNextArtifactId(CaseDbConnection connection) throws SQLException {
		acquireSingleUserCaseReadLock();
		try (Statement statement = connection.createStatement()) {
			ResultSet resultSet = connection.executeQuery(statement, "SELECT MAX(artifact_id) AS max_artifact_id FROM blackboard_artifacts"); //NON-NLS
			resultSet.next();
			nextArtifactId = resultSet.getLong("max_artifact_id") + 1;
			if (nextArtifactId == 1) {
				nextArtifactId = BASE_ARTIFACT_ID;
			}
		} finally {
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Initialize ingest module types by adding them into the
	 * ingest_module_types database.
	 *
	 * @throws SQLException
	 * @throws TskCoreException
	 */
	void initIngestModuleTypes(CaseDbConnection connection) throws SQLException, TskCoreException {
		Statement statement = null;
		ResultSet resultSet = null;
		acquireSingleUserCaseWriteLock();
		try {
			statement = connection.createStatement();
			for (IngestModuleType type : IngestModuleType.values()) {
				try {
					String query = "INSERT INTO ingest_module_types (type_id, type_name) VALUES (" + type.ordinal() + ", '" + type.toString() + "')"; // NON-NLS
					if (getDatabaseType().equals(DbType.POSTGRESQL)) {
						query += " ON CONFLICT ON CONSTRAINT ingest_module_types_pkey DO NOTHING"; // NON-NLS
					}
					statement.execute(query);
				} catch (SQLException ex) {
					resultSet = connection.executeQuery(statement, "SELECT COUNT(*) as count FROM ingest_module_types WHERE type_id = " + type.ordinal() + ";"); //NON-NLS
					resultSet.next();
					if (resultSet.getLong("count") == 0) {
						throw ex;
					}
					resultSet.close();
					resultSet = null;
				}
			}
		} finally {
			closeResultSet(resultSet);
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Initialize ingest status types by adding them into the
	 * ingest_job_status_types database.
	 *
	 * @throws SQLException
	 * @throws TskCoreException
	 */
	void initIngestStatusTypes(CaseDbConnection connection) throws SQLException, TskCoreException {
		Statement statement = null;
		ResultSet resultSet = null;
		acquireSingleUserCaseWriteLock();
		try {
			statement = connection.createStatement();
			for (IngestJobStatusType type : IngestJobStatusType.values()) {
				try {
					String query = "INSERT INTO ingest_job_status_types (type_id, type_name) VALUES (" + type.ordinal() + ", '" + type.toString() + "')"; // NON-NLS
					if (getDatabaseType().equals(DbType.POSTGRESQL)) {
						query += " ON CONFLICT ON CONSTRAINT ingest_job_status_types_pkey DO NOTHING"; // NON-NLS
					}
					statement.execute(query);
				} catch (SQLException ex) {
					resultSet = connection.executeQuery(statement, "SELECT COUNT(*) as count FROM ingest_job_status_types WHERE type_id = " + type.ordinal() + ";"); //NON-NLS
					resultSet.next();
					if (resultSet.getLong("count") == 0) {
						throw ex;
					}
					resultSet.close();
					resultSet = null;
				}
			}
		} finally {
			closeResultSet(resultSet);
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Initialize the review statuses lookup table from the ReviewStatus enum.
	 *
	 * @throws SQLException
	 * @throws TskCoreException if there is an error initializing the table.
	 */
	void initReviewStatuses(CaseDbConnection connection) throws SQLException, TskCoreException {
		Statement statement = null;
		ResultSet resultSet = null;
		acquireSingleUserCaseWriteLock();
		try {
			statement = connection.createStatement();
			for (BlackboardArtifact.ReviewStatus status : BlackboardArtifact.ReviewStatus.values()) {
				try {
					String query = "INSERT INTO review_statuses (review_status_id, review_status_name, display_name) " //NON-NLS
							+ "VALUES (" + status.getID() + ",'" + status.getName() + "','" + status.getDisplayName() + "')";
					if (getDatabaseType().equals(DbType.POSTGRESQL)) {
						query += " ON CONFLICT ON CONSTRAINT review_statuses_pkey DO NOTHING"; // NON-NLS
					}
					statement.execute(query);
				} catch (SQLException ex) {
					resultSet = connection.executeQuery(statement, "SELECT COUNT(*) as count FROM review_statuses WHERE review_status_id = " + status.getID()); //NON-NLS
					resultSet.next();
					if (resultSet.getLong("count") == 0) {
						throw ex;
					}
					resultSet.close();
					resultSet = null;
				}
			}
		} finally {
			closeResultSet(resultSet);
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Put the file encoding types into the table. This must be called after the
	 * database upgrades or the encoding_types table will not exist.
	 *
	 * @throws SQLException
	 * @throws TskCoreException
	 */
	void initEncodingTypes(CaseDbConnection connection) throws SQLException, TskCoreException {
		Statement statement = null;
		ResultSet resultSet = null;
		acquireSingleUserCaseWriteLock();
		try {
			statement = connection.createStatement();
			for (TskData.EncodingType type : TskData.EncodingType.values()) {
				try {
					String query = "INSERT INTO file_encoding_types (encoding_type, name) VALUES (" + type.getType() + " , '" + type.name() + "')"; // NON-NLS
					if (getDatabaseType().equals(DbType.POSTGRESQL)) {
						query += " ON CONFLICT ON CONSTRAINT file_encoding_types_pkey DO NOTHING"; // NON-NLS
					}
					statement.execute(query);
				} catch (SQLException ex) {
					resultSet = connection.executeQuery(statement, "SELECT COUNT(*) as count FROM file_encoding_types WHERE encoding_type = " + type.getType()); //NON-NLS
					resultSet.next();
					if (resultSet.getLong("count") == 0) {
						throw ex;
					}
					resultSet.close();
					resultSet = null;
				}
			}
		} finally {
			closeResultSet(resultSet);
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Put the collected status types into the table. This must be called after the
	 * database upgrades or the file_collection_status_types table will not exist.
	 *
	 * @throws SQLException
	 * @throws TskCoreException
	 */
	void initCollectedStatusTypes(CaseDbConnection connection) throws SQLException, TskCoreException {
		Statement statement = null;
		ResultSet resultSet = null;
		acquireSingleUserCaseWriteLock();
		try {
			statement = connection.createStatement();
			for (TskData.CollectedStatus type : TskData.CollectedStatus.values()) {
				try {
					String query = "INSERT INTO file_collection_status_types (collection_status_type, name) VALUES (" + type.getType() + " , '" + type.name() + "')"; // NON-NLS
					if (getDatabaseType().equals(DbType.POSTGRESQL)) {
						query += " ON CONFLICT ON CONSTRAINT file_collection_status_types_pkey DO NOTHING"; // NON-NLS
					}
					statement.execute(query);
				} catch (SQLException ex) {
					resultSet = connection.executeQuery(statement, "SELECT COUNT(*) as count FROM file_collection_status_types WHERE collection_status_type = " + type.getType()); //NON-NLS
					resultSet.next();
					if (resultSet.getLong("count") == 0) {
						throw ex;
					}
					resultSet.close();
					resultSet = null;
				}
			}
		} finally {
			closeResultSet(resultSet);
			closeStatement(statement);
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Put the built-in note types into the table. Note types are open, so this
	 * seeds the ones The Sleuth Kit ships with and leaves consumers to add
	 * their own by name at runtime through NoteManager.
	 *
	 * On PostgreSQL two clients can open the same case at once and both run
	 * this, so the insert leans on the UNIQUE constraint on type_name rather
	 * than checking first.
	 *
	 * @throws SQLException
	 * @throws TskCoreException
	 */
	void initNoteTypes(CaseDbConnection connection) throws SQLException, TskCoreException {
		// The display names and descriptions are prose, so they are bound rather than
		// interpolated. An apostrophe in one of them would otherwise fail every case
		// open, and this runs on every open.
		String query = "INTO tsk_note_types (type_name, note_type_display_name, description) VALUES (?, ?, ?)";
		switch (getDatabaseType()) {
			case POSTGRESQL:
				query = "INSERT " + query + " ON CONFLICT DO NOTHING"; // NON-NLS
				break;
			case SQLITE:
				query = "INSERT OR IGNORE " + query;
				break;
			default:
				throw new TskCoreException("Unknown DB Type: " + getDatabaseType().name());
		}

		acquireSingleUserCaseWriteLock();
		try {
			PreparedStatement statement = connection.getPreparedStatement(query, Statement.NO_GENERATED_KEYS);
			for (NoteType.BuiltIn type : NoteType.BuiltIn.values()) {
				statement.clearParameters();
				statement.setString(1, type.getTypeName());
				statement.setString(2, type.getDisplayName());
				statement.setString(3, type.getDescription());
				connection.executeUpdate(statement);
			}
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

}

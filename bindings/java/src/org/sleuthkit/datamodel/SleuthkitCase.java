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

import com.google.common.collect.ImmutableSet;
import java.io.File;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Level;
import java.util.stream.Collectors;
import org.sleuthkit.datamodel.TimelineManager.TimelineEventAddedEvent;
import org.sleuthkit.datamodel.TskData.DbType;
import org.sleuthkit.datamodel.TskData.TSK_FS_ATTR_TYPE_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_NAME_FLAG_ENUM;

/**
 * Represents the case database with methods that provide abstractions for
 * database operations.
 */
public class SleuthkitCase extends CaseDbObserversAndDeprecated {

	/**
	 * Private constructor, clients must use newCase() or openCase() method to
	 * create an instance of this class.
	 *
	 * @param dbPath                 The full path to a SQLite case database
	 *                               file.
	 * @param caseHandle             A handle to a case database object in the
	 *                               native code SleuthKit layer.
	 * @param dbType                 The type of database we're dealing with
	 * @param contentProvider        Custom provider for file content (can be
	 *                               null).
	 * @param lockingApplicationName The name of the application locking the
	 *                               case database (null value prevents
	 *                               locking; 500 character maximum).
	 * 
	 * @param useWAL				 Flag to set journal_mode=WAL. WAL does not 
	 *								 work over a network file system. For more 
	 *								 details @see <a href="https://www.sqlite.org/wal.html">https://www.sqlite.org/wal.html</a> 
	 *
	 * @throws Exception
	 */
	SleuthkitCase(String dbPath, SleuthkitJNI.CaseDbHandle caseHandle, DbType dbType, ContentStreamProvider contentProvider, String lockingApplicationName, boolean useWAL) throws Exception {
		Class.forName("org.sqlite.JDBC");
		this.dbPath = dbPath;
		this.dbType = dbType;
		File dbFile = new File(dbPath);
		this.caseDirPath = dbFile.getParentFile().getAbsolutePath();
		this.databaseName = dbFile.getName();

		LockResources lockResources = lockingApplicationName == null
				? null
				: LockResources.tryAcquireFileLock(this.caseDirPath, this.databaseName, lockingApplicationName);

		this.concurrentReads = SqliteConcurrentReads.isSupported(dbFile);
		this.restoreRollbackJournal = concurrentReads && !useWAL;

		// If anything below fails, this object never finishes constructing and its own
		// close() - which would normally release the lock and the connection pool - never
		// gets called. Release, in reverse acquisition order, whatever was already acquired,
		// or the file lock (and, once acquired, the pool) leaks for the life of the JVM. A
		// leaked file lock is what previously caused OverlappingFileLockException on every
		// later attempt to open this same case in this process.
		ConnectionPool connections = null;
		boolean success = false;
		try {
			connections = new SQLiteConnections(dbPath, useWAL || concurrentReads);
			this.lockResources = lockResources;
			this.connections = connections;
			this.caseHandle = caseHandle;
			this.caseHandleIdentifier = caseHandle.getCaseDbIdentifier();
			this.contentProvider = contentProvider;
			init();
			logSQLiteJDBCDriverInfo();
			createFileNameIndex();
			if (concurrentReads) {
				startLogSizeMonitor();
			}
			success = true;
		} finally {
			if (!success) {
				if (connections != null) {
					try {
						connections.close();
					} catch (Exception closeEx) {
						logger.log(Level.WARNING, "Error closing connection pool while cleaning up after a failed case open", closeEx);
					}
				}
				if (lockResources != null) {
					try {
						lockResources.close();
					} catch (Exception closeEx) {
						logger.log(Level.WARNING, "Error releasing case lock while cleaning up after a failed case open", closeEx);
					}
				}
			}
		}
	}

	/**
	 * Private constructor, clients must use newCase() or openCase() method to
	 * create an instance of this class.
	 * 
	 * @param info		  CaseDbConnectionInfo object with database connection info
	 * @param dbName      The name of the case database.
	 * @param caseHandle  A handle to a case database object in the native code
	 * @param caseDirPath The path to the root case directory.
	 * @param contentProvider Custom provider for file content (can be null).
	 * @throws Exception 
	 */
	SleuthkitCase(CaseDbConnectionInfo info, String dbName, SleuthkitJNI.CaseDbHandle caseHandle, String caseDirPath, ContentStreamProvider contentProvider) throws Exception {
		this.dbPath = "";
		this.databaseName = dbName;
		this.dbType = info.getDbType();
		this.caseDirPath = caseDirPath;
		this.concurrentReads = false;
		this.lockResources = null;

		// See the SQLite constructor for why this needs manual cleanup on failure: this
		// object never finishes constructing, so its own close() never runs to release the
		// pool.
		ConnectionPool connections = new PostgreSQLConnections(info, dbName);
		boolean success = false;
		try {
			this.connections = connections;
			this.caseHandle = caseHandle;
			this.caseHandleIdentifier = caseHandle.getCaseDbIdentifier();
			this.contentProvider = contentProvider;
			init();
			success = true;
		} finally {
			if (!success) {
				try {
					connections.close();
				} catch (Exception closeEx) {
					logger.log(Level.WARNING, "Error closing connection pool while cleaning up after a failed case open", closeEx);
				}
			}
		}
	}

	/**
	 * Per-row request data for {@link SleuthkitCase#addFileSystemFiles}.
	 *
	 * <p>Field semantics match the parameters of the 25-arg single-row
	 * {@link SleuthkitCase#addFileSystemFile(long, long, String, long, int,
	 * TSK_FS_ATTR_TYPE_ENUM, int, TSK_FS_NAME_FLAG_ENUM, short, long, long,
	 * long, long, long, String, String, String, String, boolean, Content,
	 * String, OsAccount, TskData.CollectedStatus, List, CaseDbTransaction)}
	 * with two differences:</p>
	 *
	 * <ul>
	 *   <li>The parent is supplied via exactly one of {@link #parent} (an
	 *       in-memory {@link Content} the caller already holds, typically from
	 *       a committed prior batch) or {@link #inBatchParentPath} (parent is
	 *       added earlier in the same batch and does not yet exist as a
	 *       {@link Content}). Exactly one of these MUST be non-null; the
	 *       constructor enforces this.</li>
	 *   <li>The {@code parent_path} column value is derived from the parent's
	 *       topology (identical to the single-row path), not supplied by the
	 *       caller.</li>
	 * </ul>
	 *
	 * <p>The {@link #normalizedFullPath} field is the caller's chosen unique
	 * key for this row when referenced by other rows in the same batch via
	 * {@code inBatchParentPath}. Used ONLY for in-batch parent resolution;
	 * not stored in the database. For file rows it may be {@code null}; for
	 * directory rows it MUST be unique within a single batch.</p>
	 */
	public static final class NewFileSystemFileRequest {

		public final long dataSourceObjId;
		public final long fsObjId;
		public final String name;
		public final long metaAddr;
		public final int metaSeq;
		public final TSK_FS_ATTR_TYPE_ENUM attrType;
		public final int attrId;
		public final TSK_FS_NAME_FLAG_ENUM dirFlag;
		public final short metaFlags;
		public final long size;
		public final long ctime;
		public final long crtime;
		public final long atime;
		public final long mtime;
		public final String md5Hash;
		public final String sha256Hash;
		public final String sha1Hash;
		public final String mimeType;
		public final boolean isFile;
		public final Content parent;
		public final String inBatchParentPath;
		public final String normalizedFullPath;
		public final String ownerUid;
		public final OsAccount osAccount;
		public final TskData.CollectedStatus collected;
		public final List<Attribute> fileAttributes;

		public NewFileSystemFileRequest(
				long dataSourceObjId,
				long fsObjId,
				String name,
				long metaAddr,
				int metaSeq,
				TSK_FS_ATTR_TYPE_ENUM attrType,
				int attrId,
				TSK_FS_NAME_FLAG_ENUM dirFlag,
				short metaFlags,
				long size,
				long ctime,
				long crtime,
				long atime,
				long mtime,
				String md5Hash,
				String sha256Hash,
				String sha1Hash,
				String mimeType,
				boolean isFile,
				Content parent,
				String inBatchParentPath,
				String normalizedFullPath,
				String ownerUid,
				OsAccount osAccount,
				TskData.CollectedStatus collected,
				List<Attribute> fileAttributes) {
			if ((parent == null) == (inBatchParentPath == null)) {
				throw new IllegalArgumentException("Exactly one of parent or inBatchParentPath must be non-null (got parent="
						+ (parent == null ? "null" : "id=" + parent.getId())
						+ ", inBatchParentPath=" + inBatchParentPath + ")");
			}
			if (attrType == null) {
				throw new IllegalArgumentException("attrType is required");
			}
			if (dirFlag == null) {
				throw new IllegalArgumentException("dirFlag is required");
			}
			if (collected == null) {
				throw new IllegalArgumentException("collected is required");
			}
			if (fileAttributes == null) {
				throw new IllegalArgumentException("fileAttributes must not be null; use Collections.emptyList()");
			}
			if (!isFile && normalizedFullPath == null) {
				throw new IllegalArgumentException("normalizedFullPath is required for directory rows (isFile=false)");
			}
			this.dataSourceObjId = dataSourceObjId;
			this.fsObjId = fsObjId;
			this.name = name;
			this.metaAddr = metaAddr;
			this.metaSeq = metaSeq;
			this.attrType = attrType;
			this.attrId = attrId;
			this.dirFlag = dirFlag;
			this.metaFlags = metaFlags;
			this.size = size;
			this.ctime = ctime;
			this.crtime = crtime;
			this.atime = atime;
			this.mtime = mtime;
			this.md5Hash = md5Hash;
			this.sha256Hash = sha256Hash;
			this.sha1Hash = sha1Hash;
			this.mimeType = mimeType;
			this.isFile = isFile;
			this.parent = parent;
			this.inBatchParentPath = inBatchParentPath;
			this.normalizedFullPath = normalizedFullPath;
			this.ownerUid = ownerUid;
			this.osAccount = osAccount;
			this.collected = collected;
			this.fileAttributes = fileAttributes;
		}
	}

	/**
     * Allows callers to execute multiple database operations in a single
     * transaction.  The usual motivations for this are for speed and
     * atomicity. 
     *
     * WARNING: You need to be very careful when using this because it is
     * easy to get the system into a deadlock when using a SQLite database. 
     * For example, if you get this transaction, perform some inserts 
     * (and you therefore have a write lock on the DB), and then need to
     * query the database from the same thread.  If your query does not use
     * this transaction, then it will get a new connection and will be 
     * blocked by the connection that is held by the transaction. 
     *
     * If you are using CaseDbTransaction, you need to use only DB methods
     * that also take in a transaction. We recommend that you preprocess
     * as much as possible before getting the transaction to:
     * - prevent deadlocks
     * - hold on to the transaction for as little time as possible. 
     *
     * 
	 * Note that this class does not implement the
	 * Transaction interface because that sort of flexibility and its associated
	 * complexity is not needed. Also, TskCoreExceptions are thrown to be
	 * consistent with the outer SleuthkitCase class.
	 *
	 * This class will automatically acquire the single user case write lock and
	 * release it when the transaction is closed. Otherwise we risk deadlock
	 * because this transaction can lock up SQLite and make it "busy" and
	 * another thread may get a write lock to the DB, but not be able to do
	 * anything because the DB is busy.
	 */
	public static final class CaseDbTransaction {

		private final CaseDbConnection connection;
		private final boolean readOnlyTransaction;
		private SleuthkitCase sleuthkitCase;

		// Guards against a second commit()/rollback() call double-releasing the lock. close()
		// unconditionally released it with no guard; a second release from the same thread throws
		// IllegalMonitorStateException, masking whatever exception motivated the redundant call.
		private boolean closed = false;

        /* This class can store information about what was
         * inserted as part of the transaction so that we can
         * fire events after the data has been persisted. */

		// Score changes are stored as a map keyed by objId to prevent duplicates.
		private Map<Long, ScoreChange> scoreChangeMap = new HashMap<>();
		private List<Host> hostsAdded = new ArrayList<>();
		private List<TimelineEventAddedEvent> timelineEvents = new ArrayList<>();
		private List<OsAccount> accountsChanged = new ArrayList<>();
		private List<OsAccount> accountsAdded = new ArrayList<>();
		private List<TskEvent.MergedAccountsPair> accountsMerged = new ArrayList<>();

		private List<Note> notesAdded = new ArrayList<>();
		private List<Note> notesUpdated = new ArrayList<>();
		private List<Note> notesDeleted = new ArrayList<>();

		private List<Long> deletedOsAccountObjectIds = new ArrayList<>();
		private List<Long> deletedResultObjectIds = new ArrayList<>();
		
    // Keep track of which threads have connections to debug deadlocks
    private static Set<Long> threadsWithOpenTransaction = new HashSet<>();
    private static final Object threadsWithOpenTransactionLock = new Object();

		/**
		 * Constructor for a case database transaction.
		 *
		 * @param sleuthkitCase       The TSK case.
		 * @param readOnlyTransaction True if the transaction will not make any
		 *                            writes to the database and therefore does
		 *                            not need the write lock.
		 *
		 * @throws TskCoreException
		 */
		CaseDbTransaction(SleuthkitCase sleuthkitCase, boolean readOnlyTransaction) throws TskCoreException {
			this.sleuthkitCase = sleuthkitCase;
			this.readOnlyTransaction = readOnlyTransaction;

			if (readOnlyTransaction) {
				sleuthkitCase.acquireSingleUserCaseReadLock();
			} else {
				sleuthkitCase.acquireSingleUserCaseWriteLock();
			}

			boolean success = false;
			CaseDbConnection conn = null;
			try {
				conn = sleuthkitCase.getConnection();
				synchronized (threadsWithOpenTransactionLock) {
					conn.beginTransaction();
					threadsWithOpenTransaction.add(Thread.currentThread().getId());
				}
				this.connection = conn;
				success = true;
			} catch (SQLException ex) {
				throw new TskCoreException("Failed to create transaction on case database", ex);
			} finally {
				// On success, ownership of both the connection and the lock transfers to this
				// transaction - released later by commit()/rollback()/close(). Any failure here,
				// checked or unchecked (getConnection() is declared to throw TskCoreException,
				// which this catch does not cover, on purpose - it must still release the lock
				// before propagating), must undo both immediately: restore the connection to
				// auto-commit and return it to the pool (rollbackTransaction()/close() are both
				// safe to call even if beginTransaction() never got that far), then release the
				// lock, or every future reader/writer against this case blocks forever.
				if (!success) {
					if (conn != null) {
						conn.rollbackTransaction();
						conn.close();
					}
					if (readOnlyTransaction) {
						sleuthkitCase.releaseSingleUserCaseReadLock();
					} else {
						sleuthkitCase.releaseSingleUserCaseWriteLock();
					}
				}
			}
		}

		/**
		 * The implementations of the public APIs that take a CaseDbTransaction
		 * object need access to the underlying CaseDbConnection.
		 *
		 * @return The CaseDbConnection instance for this instance of
		 *         CaseDbTransaction.
		 */
		CaseDbConnection getConnection() {
			return this.connection;
		}

		/**
		 * Saves a score change done as part of the transaction.
		 *
		 * @param scoreChange Score change.
		 */
		void registerScoreChange(ScoreChange scoreChange) {
			scoreChangeMap.put(scoreChange.getObjectId(), scoreChange);
		}

		/**
		 * For test use only. Returns an unmodifiable view of the ScoreChange
		 * entries registered in this transaction (keyed internally by obj_id, so
		 * at most one entry per object). Production code must not call this.
		 *
		 * @return Unmodifiable collection of registered score changes.
		 */
		Collection<ScoreChange> getRegisteredScoreChanges() {
			return Collections.unmodifiableCollection(scoreChangeMap.values());
		}

		/**
		 * Register timeline event to be fired when transaction finishes.
		 * @param timelineEvent The timeline event.
		 */
		void registerTimelineEvent(TimelineEventAddedEvent timelineEvent) {
			if (timelineEvent != null) {
				timelineEvents.add(timelineEvent);
			}
		}

		/**
		 * Saves a host that has been added as a part of this transaction.
		 *
		 * @param host The host.
		 */
		void registerAddedHost(Host host) {
			if (host != null) {
				this.hostsAdded.add(host);
			}
		}

		/**
		 * Saves an account that has been updated as a part of this transaction.
		 *
		 * @param account The account.
		 */
		void registerChangedOsAccount(OsAccount account) {
			if (account != null) {
				accountsChanged.add(account);
			}
		}

		/**
		 * Saves an account that has been deleted as a part of this transaction.
		 *
		 * @param osAccountObjId The account.
		 */
		void registerDeletedOsAccount(long osAccountObjId) {
			deletedOsAccountObjectIds.add(osAccountObjId);
		}

		/**
		 * Saves an account that has been added as a part of this transaction.
		 *
		 * @param account The account.
		 */
		void registerAddedOsAccount(OsAccount account) {
			if (account != null) {
				accountsAdded.add(account);
			}
		}

		/**
		 * Saves an account that has been merged as part of this transaction.
		 *
		 * @param sourceOsAccountObjId
		 * @param destinationOsAccountObjId
		 */
		void registerMergedOsAccount(long sourceOsAccountObjId, long destinationOsAccountObjId) {
			accountsMerged.add(new TskEvent.MergedAccountsPair(sourceOsAccountObjId, destinationOsAccountObjId));
		}

		/**
		 * Saves an analysis result that has been deleted as a part of this
		 * transaction.
		 *
		 * @param result Deleted result.
		 */
		void registerDeletedAnalysisResult(long analysisResultObjId) {
			this.deletedResultObjectIds.add(analysisResultObjId);
		}

		/**
		 * Saves notes that have been added as a part of this transaction. A
		 * batch of notes written together fires one event, so they are added to
		 * the same list rather than one call per note.
		 *
		 * @param notes The notes.
		 */
		void registerAddedNotes(List<Note> notes) {
			if (notes != null) {
				this.notesAdded.addAll(notes);
			}
		}

		/**
		 * Saves a note that has been revised as a part of this transaction.
		 *
		 * @param note The note as revised.
		 */
		void registerUpdatedNote(Note note) {
			if (note != null) {
				this.notesUpdated.add(note);
			}
		}

		/**
		 * Saves notes that have been deleted as a part of this transaction.
		 *
		 * @param notes The notes as they were just before being deleted.
		 */
		void registerDeletedNotes(List<Note> notes) {
			if (notes != null) {
				this.notesDeleted.addAll(notes);
			}
		}

		/**
		 * Check if the given thread has an open transaction.
		 *
		 * @param threadId Thread id to check for.
		 *
		 * @return True if the given thread has an open transaction, false
		 *         otherwise.
		 */
		static boolean hasOpenTransaction(long threadId) {
			synchronized (threadsWithOpenTransactionLock) {
				return threadsWithOpenTransaction.contains(threadId);
			}
		}

		/**
		 * Commits the transaction on the case database that was begun when this
		 * object was constructed.
		 *
		 * @throws TskCoreException
		 */
		public void commit() throws TskCoreException {
			if (closed) {
				return;
			}
			try {
				this.connection.commitTransaction();
			} catch (SQLException ex) {
				throw new TskCoreException("Failed to commit transaction on case database", ex);
			} finally {
				close();

				if (!scoreChangeMap.isEmpty()) {
					Map<Long, List<ScoreChange>> changesByDataSource = scoreChangeMap.values().stream()
							.collect(Collectors.groupingBy(ScoreChange::getDataSourceObjectId));
					for (Map.Entry<Long, List<ScoreChange>> entry : changesByDataSource.entrySet()) {
						sleuthkitCase.fireTSKEvent(new TskEvent.AggregateScoresChangedEvent(entry.getKey(), ImmutableSet.copyOf(entry.getValue())));
					}
				}
				if (!timelineEvents.isEmpty()) {
					for (TimelineEventAddedEvent evt : timelineEvents) {
						sleuthkitCase.fireTSKEvent(evt);
					}
				}
				if (!hostsAdded.isEmpty()) {
					sleuthkitCase.fireTSKEvent(new TskEvent.HostsAddedTskEvent(hostsAdded));
				}
				if (!accountsAdded.isEmpty()) {
					sleuthkitCase.fireTSKEvent(new TskEvent.OsAccountsAddedTskEvent(accountsAdded));
				}
				if (!accountsChanged.isEmpty()) {
					sleuthkitCase.fireTSKEvent(new TskEvent.OsAccountsUpdatedTskEvent(accountsChanged));
				}
				if (!accountsMerged.isEmpty()) {
					sleuthkitCase.fireTSKEvent(new TskEvent.OsAccountsMergedTskEvent(accountsMerged));
				}
				if (!deletedOsAccountObjectIds.isEmpty()) {
					sleuthkitCase.fireTSKEvent(new TskEvent.OsAccountsDeletedTskEvent(deletedOsAccountObjectIds));
				}
				if (!deletedResultObjectIds.isEmpty()) {
					sleuthkitCase.fireTSKEvent(new TskEvent.AnalysisResultsDeletedTskEvent(deletedResultObjectIds));
				}
				if (!notesAdded.isEmpty()) {
					sleuthkitCase.fireTSKEvent(new TskEvent.NotesAddedTskEvent(notesAdded));
				}
				if (!notesUpdated.isEmpty()) {
					sleuthkitCase.fireTSKEvent(new TskEvent.NotesUpdatedTskEvent(notesUpdated));
				}
				if (!notesDeleted.isEmpty()) {
					sleuthkitCase.fireTSKEvent(new TskEvent.NotesDeletedTskEvent(notesDeleted));
				}
			}
		}

		/**
		 * Rolls back the transaction on the case database that was begun when
		 * this object was constructed.
		 *
		 * @throws TskCoreException
		 */
		public void rollback() throws TskCoreException {
			if (closed) {
				return;
			}
			try {
				this.connection.rollbackTransactionWithThrow();
			} catch (SQLException ex) {
				throw new TskCoreException("Case database transaction rollback failed", ex);
			} finally {
				close();
			}
		}

		/**
		 * Close the database connection
		 *
		 */
		void close() {
			if (closed) {
				return;
			}
			closed = true;
			this.connection.close();
			if (readOnlyTransaction) {
				sleuthkitCase.releaseSingleUserCaseReadLock();
			} else {
				sleuthkitCase.releaseSingleUserCaseWriteLock();	
			}
			synchronized (threadsWithOpenTransactionLock) {
				threadsWithOpenTransaction.remove(Thread.currentThread().getId());
			}
		}
	}

	/**
	 * The CaseDbQuery supports the use case where developers have a need for
	 * data that is not exposed through the SleuthkitCase API. A CaseDbQuery
	 * instance gets created through the SleuthkitCase executeDbQuery() method.
	 * It wraps the ResultSet and takes care of acquiring and releasing the
	 * appropriate database lock. It implements AutoCloseable so that it can be
	 * used in a try-with -resources block freeing developers from having to
	 * remember to close the result set and releasing the lock.
	 */
	public final class CaseDbQuery implements AutoCloseable {

		private ResultSet resultSet;
		private CaseDbConnection connection;

		CaseDbQuery(String query) throws TskCoreException {
			this(query, false);
		}

		CaseDbQuery(String query, boolean allowWriteQuery) throws TskCoreException {
			if (!allowWriteQuery) {
				if (!query.regionMatches(true, 0, "SELECT", 0, "SELECT".length())) {
					throw new TskCoreException("Unsupported query: Only SELECT queries are supported.");
				}
			}

			SleuthkitCase.this.acquireSingleUserCaseReadLock();
			try {
				connection = connections.getConnection();
				resultSet = connection.executeQuery(connection.createStatement(), query);
			} catch (SQLException ex) {
				SleuthkitCase.this.releaseSingleUserCaseReadLock();
				throw new TskCoreException("Error executing query: ", ex);
			} catch (TskCoreException ex) {
				SleuthkitCase.this.releaseSingleUserCaseReadLock();
				throw ex;
			}
		}

		/**
		 * Get the result set for this query.
		 *
		 * @return The result set.
		 */
		public ResultSet getResultSet() {
			return resultSet;
		}

		@Override
		public void close() throws TskCoreException {
			try {
				if (resultSet != null) {
					final Statement statement = resultSet.getStatement();
					if (statement != null) {
						statement.close();
					}
					resultSet.close();
				}
				closeConnection(connection);
			} catch (SQLException ex) {
				throw new TskCoreException("Error closing query: ", ex);
			} finally {
				SleuthkitCase.this.releaseSingleUserCaseReadLock();
			}
		}
	}

	/**
	 * Notifies observers of errors in the SleuthkitCase.
	 *
	 * @deprecated Catch exceptions instead.
	 */
	@Deprecated
	public interface ErrorObserver {

		/**
		 * List of arguments for the context string parameters. This does not
		 * preclude the use of arbitrary context strings by client code, but it
		 * does provide a place to define standard context strings to allow
		 * filtering of notifications by implementations of ErrorObserver.
		 */
		public enum Context {

			/**
			 * Error occurred while reading image content.
			 */
			IMAGE_READ_ERROR("Image File Read Error"),
			/**
			 * Error occurred while reading database content.
			 */
			DATABASE_READ_ERROR("Database Read Error");

			private final String contextString;

			private Context(String context) {
				this.contextString = context;
			}

			public String getContextString() {
				return contextString;
			}
		};

		void receiveError(String context, String errorMessage);
	}

}

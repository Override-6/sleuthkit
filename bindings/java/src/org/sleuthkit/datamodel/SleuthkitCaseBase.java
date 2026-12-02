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

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import com.google.common.collect.ImmutableSet;
import com.google.common.eventbus.EventBus;
import com.zaxxer.sparsebits.SparseBitSet;
import java.io.File;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.concurrent.ScheduledExecutorService;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.ResourceBundle;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.logging.Logger;
import org.sleuthkit.datamodel.BlackboardArtifact.ARTIFACT_TYPE;
import org.sleuthkit.datamodel.BlackboardArtifact.Category;
import org.sleuthkit.datamodel.BlackboardAttribute.ATTRIBUTE_TYPE;
import org.sleuthkit.datamodel.SleuthkitJNI.CaseDbHandle.AddImageProcess;
import org.sleuthkit.datamodel.TskData.DbType;
import org.sleuthkit.datamodel.TskData.FileKnown;
import org.sleuthkit.datamodel.TskData.TSK_FS_ATTR_TYPE_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_NAME_FLAG_ENUM;

/**
 * The state of a case database: its fields.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class SleuthkitCaseBase {

	// ---- state ----

	static final int MAX_DB_NAME_LEN_BEFORE_TIMESTAMP = 47;

	static final CaseDbSchemaVersionNumber CURRENT_DB_SCHEMA_VERSION
			= new CaseDbSchemaVersionNumber(9, 7);

	static final long BASE_ARTIFACT_ID = Long.MIN_VALUE;

	 // Artifact ids will start at the lowest negative value
	static final Logger logger = Logger.getLogger(SleuthkitCase.class.getName());

	static final ResourceBundle bundle = ResourceBundle.getBundle("org.sleuthkit.datamodel.Bundle");

	static final int IS_REACHABLE_TIMEOUT_MS = 1000;

	static final String SQL_ERROR_CONNECTION_GROUP = "08";

    // either one of these mean connection was rejected by Postgres server
    static final String SQL_CONNECTION_REJECTED = "08004";

    static final String UNABLE_TO_VERIFY_SSL = "08006";

	static final String SQL_ERROR_AUTHENTICATION_GROUP = "28";

	static final String SQL_ERROR_PRIVILEGE_GROUP = "42";

	static final String SQL_ERROR_RESOURCE_GROUP = "53";

	static final String SQL_ERROR_LIMIT_GROUP = "54";

	static final String SQL_ERROR_INTERNAL_GROUP = "xx";

	static final Set<String> CORE_TABLE_NAMES = ImmutableSet.of(
			"tsk_events",
			"tsk_event_descriptions",
			"tsk_event_types",
			"tsk_db_info",
			"tsk_objects",
			"tsk_image_info",
			"tsk_image_names",
			"tsk_vs_info",
			"tsk_vs_parts",
			"tsk_fs_info",
			"tsk_file_layout",
			"tsk_files",
			"tsk_files_path",
			"tsk_files_derived",
			"tsk_files_derived_method",
			"tag_names",
			"content_tags",
			"blackboard_artifact_tags",
			"blackboard_artifacts",
			"blackboard_attributes",
			"blackboard_artifact_types",
			"blackboard_attribute_types",
			"data_source_info",
			"file_encoding_types",
			"file_collection_status_types",
			"ingest_module_types",
			"ingest_job_status_types",
			"ingest_modules",
			"ingest_jobs",
			"ingest_job_modules",
			"account_types",
			"accounts",
			"account_relationships",
			"review_statuses",
			"reports,");

	static final Set<String> CORE_INDEX_NAMES = ImmutableSet.of(
			"parObjId",
			"layout_objID",
			"artifact_objID",
			"artifact_artifact_objID",
			"artifact_typeID",
			"attrsArtifactID",
			"mime_type",
			"file_extension",
			"relationships_account1",
			"relationships_account2",
			"relationships_relationship_source_obj_id",
			"relationships_date_time",
			"relationships_relationship_type",
			"relationships_data_source_obj_id",
			"events_time",
			"events_type",
			"events_data_source_obj_id",
			"events_file_obj_id",
			"events_artifact_id");

	static final String TSK_VERSION_KEY = "TSK_VER";

	static final String SCHEMA_MAJOR_VERSION_KEY = "SCHEMA_MAJOR_VERSION";

	static final String SCHEMA_MINOR_VERSION_KEY = "SCHEMA_MINOR_VERSION";

	static final String CREATION_SCHEMA_MAJOR_VERSION_KEY = "CREATION_SCHEMA_MAJOR_VERSION";

	static final String CREATION_SCHEMA_MINOR_VERSION_KEY = "CREATION_SCHEMA_MINOR_VERSION";

	static final String CASE_OBJECT_ID_KEY = "CASE_OBJECT_ID";

	// key in acquisition tool settings; the password for decrypting an image
	static final String IMAGE_PASSWORD_KEY = "imagePassword";

	/**
	 * Maximum number of files per PostgreSQL batch chunk inside
	 * {@link #addFileSystemFiles}. Internal chunking unit; callers may pass any
	 * size and the method partitions internally.
	 *
	 * Sized to keep tsk_files INSERTs (28 columns per row) under PostgreSQL's
	 * 65,535 bind-parameter ceiling: 2000 rows = 56,000 params.
	 */
	static final int PG_FILES_CHUNK_SIZE = 2000;

	/**
	 * Maximum number of attributes per PostgreSQL batch chunk inside the
	 * tsk_file_attributes INSERT loop. Independent of
	 * {@link #PG_FILES_CHUNK_SIZE}.
	 *
	 * Sized for tsk_file_attributes INSERTs (9 columns per row): 5000 rows =
	 * 45,000 parameters.
	 */
	static final int PG_FILE_ATTR_CHUNK_SIZE = 5000;

	ConnectionPool connections;

	final Object carvedFileDirsLock = new Object();

	final static int MAX_CARVED_FILES_PER_FOLDER = 2000;

	final Map<Long, CarvedFileDirInfo> rootIdsToCarvedFileDirs = new HashMap<>();

	final Map<Long, FileSystem> fileSystemIdMap = new HashMap<>();

	 // Cache for file system files.
	final List<SleuthkitCase.ErrorObserver> sleuthkitCaseErrorObservers = new ArrayList<>();

	String databaseName;

	String dbPath;

	DbType dbType;

	String caseDirPath;

	SleuthkitJNI.CaseDbHandle caseHandle;

	String caseHandleIdentifier;

	 // Used to identify this case in the JNI cache.
	String dbBackupPath;

	AtomicBoolean timelineEventsDisabled = new AtomicBoolean(false);

	CaseDbSchemaVersionNumber caseDBSchemaCreationVersion;

	// Objects for caching the result of isRootDirectory(). Lock is for visibility only.
	final Object rootDirectoryMapLock = new Object();

	final Map<RootDirectoryKey, Long> rootDirectoryMap = new HashMap<>();

	Cache<Long, Boolean> isRootDirectoryCache
			= CacheBuilder.newBuilder().maximumSize(200000).expireAfterAccess(5, TimeUnit.MINUTES).build();

	// custom provider for file bytes (can be null)
	ContentStreamProvider contentProvider;

	LockResources lockResources;

	/*
	 * First parameter is used to specify the SparseBitSet to use, as object IDs
	 * can be larger than the max size of a SparseBitSet
	 */
	final Map<Long, SparseBitSet> hasChildrenBitSetMap = new HashMap<>();

	// Lock to serialize access to the bitset.
	final ReentrantLock childrenBitSetLock = new ReentrantLock();

	// Latch to enforce a happens before relation
	// @@@ UPDATE - REMOVED because everything is now sync
	//private final CountDownLatch childrenBitSetInitLatch = new CountDownLatch(1);
	
	long nextArtifactId;

	 // Used to ensure artifact ids come from the desired range.
	// This read/write lock is used to implement a layer of locking on top of
	// the locking protocol provided by the underlying SQLite database. The Java
	// locking protocol improves performance for reasons that are not currently
	// understood. Note that the lock is contructed to use a fairness policy.
	final ReentrantReadWriteLock rwLock = new ReentrantReadWriteLock(true);

	/*
	 * SQLite case databases on local disks use write-ahead logging, in which
	 * SQLite lets readers proceed while a transaction is being written. Readers
	 * then only share this lock, which close() takes to wait for them, and are
	 * not held up by writers. Writers still take turns using rwLock.
	 * Otherwise readers use rwLock and so exclude writers.
	 */
	boolean concurrentReads;

	final ReentrantReadWriteLock concurrentReadersLock = new ReentrantReadWriteLock();

	boolean restoreRollbackJournal;

	ScheduledExecutorService logSizeMonitor;

	static final int BLOCKING_LOG_LIMIT_FACTOR = 4;

	boolean closing;

		// guarded by rwLock

	CommunicationsManager communicationsMgr;

	TimelineManager timelineMgr;

	Blackboard blackboard;

	CaseDbAccessManager dbAccessManager;

	FileManager fileManager;

	TaggingManager taggingMgr;

	ScoringManager scoringManager;

	OsAccountRealmManager osAccountRealmManager;

	OsAccountManager osAccountManager;

	HostManager hostManager;

	PersonManager personManager;

	HostAddressManager hostAddressManager;

	NoteManager noteManager;

	AuthorManager authorManager;

	// Object id of the row in tsk_objects that stands for the case itself, so that
	// case level notes have something to point at. Read or created on every open.
	long caseObjectId;

	final Map<String, Set<Long>> deviceIdToDatasourceObjIdMap = new HashMap<>();

	final EventBus eventBus = new EventBus("SleuthkitCase-EventBus");

	// Cache of frequently used content objects (e.g. data source, file system).
	final Map<Long, Content> frequentlyUsedContentMap = new java.util.concurrent.ConcurrentHashMap<>();

	Examiner cachedCurrentExaminer = null;

	static {
		Properties p = new Properties(System.getProperties());
		p.put("com.mchange.v2.log.MLog", "com.mchange.v2.log.FallbackMLog");
		p.put("com.mchange.v2.log.FallbackMLog.DEFAULT_CUTOFF_LEVEL", "SEVERE");
		System.setProperties(p);
	}

	// ---- what the layers below this one define and the earlier ones use ----

	abstract AbstractFile getAbstractFileById(long objectId, CaseDbConnection connection) throws TskCoreException;
	abstract CaseDbConnection getConnection() throws TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema2toSchema3(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema3toSchema4(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema4toSchema5(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema5toSchema6(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema6toSchema7(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema7dot1toSchema7dot2(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema7dot2toSchema8dot0(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema7toSchema7dot1(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema8dot0toSchema8dot1(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema8dot1toSchema8dot2(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema8dot2toSchema8dot3(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema8dot3toSchema8dot4(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema8dot4toSchema8dot5(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema8dot5toSchema8dot6(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema8dot6toSchema9dot0(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema9dot0toSchema9dot1(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema9dot1toSchema9dot2(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema9dot2toSchema9dot3(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema9dot3toSchema9dot4(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema9dot4toSchema9dot5(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema9dot5toSchema9dot6(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract CaseDbSchemaVersionNumber updateFromSchema9dot6toSchema9dot7(CaseDbSchemaVersionNumber schemaVersion, CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract Directory directory(ResultSet rs, FileSystem fs) throws SQLException;
	abstract Directory getDirectoryById(long id, FileSystem parentFs) throws TskCoreException;
	abstract FileSystem getFileSystemById(long id, Image parent) throws TskCoreException;
	abstract FileSystem getFileSystemById(long id, Volume parent) throws TskCoreException;
	abstract FileSystem getFileSystemById(long id, long parentId) throws TskCoreException;
	abstract List<? extends BlackboardArtifact> getArtifactsForValues(BlackboardArtifact.Category category, String dbColumn, List<? extends Number> values, CaseDbConnection connection) throws TskCoreException;
	abstract List<AbstractFile> resultSetToAbstractFiles(ResultSet rs, CaseDbConnection connection) throws SQLException;
	abstract List<Content> fileChildren(ResultSet rs, CaseDbConnection connection, long parentId) throws SQLException;
	abstract List<String> getImagePathsById(long objectId, CaseDbConnection connection) throws TskCoreException;
	abstract Long getCaseObjectId(CaseDbConnection connection) throws SQLException;
	abstract Map<Long, List<String>> getImagePaths(CaseDbConnection connection) throws TskCoreException;
	abstract Pool getPoolById(long id, Content parent) throws TskCoreException;
	abstract Pool getPoolById(long id, long parentId) throws TskCoreException;
	abstract VirtualDirectory virtualDirectory(ResultSet rs, CaseDbConnection connection) throws SQLException;
	abstract Volume getVolumeById(long id, VolumeSystem parent) throws TskCoreException;
	abstract Volume getVolumeById(long id, long parentId) throws TskCoreException;
	abstract VolumeSystem getVolumeSystemById(long id, Content parent) throws TskCoreException;
	abstract VolumeSystem getVolumeSystemById(long id, long parentId) throws TskCoreException;
	abstract boolean isRootDirectory(AbstractFile file, SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException;
	abstract long addObject(long parentId, int objectType, CaseDbConnection connection) throws SQLException;
	abstract long getDataSourceObjectId(CaseDbConnection connection, Content content) throws TskCoreException;
	abstract long getDataSourceObjectId(CaseDbConnection connection, long objectId) throws TskCoreException;
	abstract long getDataSourceObjectId(long objectId);
	abstract org.sleuthkit.datamodel.File file(ResultSet rs, FileSystem fs) throws SQLException;
	abstract void addFileAttributesBatched(List<SleuthkitCase.NewFileSystemFileRequest> requests, long[] objIds, CaseDbConnection connection) throws TskCoreException;
	abstract void addFilePath(CaseDbConnection connection, long objId, String path, TskData.EncodingType type) throws SQLException;
	abstract void createFileNameIndex();
	abstract void init() throws Exception;
	abstract void initCaseObject(CaseDbConnection connection) throws SQLException, TskCoreException;
	abstract void initDBSchemaCreationVersion(CaseDbConnection connection) throws SQLException;
	abstract void insertAccountTypeIfNotExists(Statement statement, String type_name, String display_name) throws TskCoreException, SQLException;
	abstract void logSQLiteJDBCDriverInfo();
	abstract void populateHasChildrenMap(boolean async) throws TskCoreException;
	abstract void startLogSizeMonitor();
	abstract void updateDatabaseSchema(String dbPath) throws Exception;
	abstract void updateExaminers(CaseDbConnection connection) throws SQLException, TskCoreException;
	public abstract AbstractFile getAbstractFileById(long id) throws TskCoreException;
	public abstract AddImageProcess makeAddImageProcess(String timezone, boolean addUnallocSpace, boolean noFatFsOrphans);
	public abstract ArrayList<BlackboardArtifact> getBlackboardArtifacts(ARTIFACT_TYPE artifactType) throws TskCoreException;
	public abstract ArrayList<BlackboardArtifact> getBlackboardArtifacts(ARTIFACT_TYPE artifactType, long obj_id) throws TskCoreException;
	public abstract ArrayList<BlackboardArtifact> getBlackboardArtifacts(String artifactTypeName) throws TskCoreException;
	public abstract ArrayList<BlackboardArtifact> getBlackboardArtifacts(String artifactTypeName, long obj_id) throws TskCoreException;
	public abstract ArrayList<BlackboardArtifact> getBlackboardArtifacts(int artifactTypeID, long obj_id) throws TskCoreException;
	public abstract BlackboardArtifact getArtifactById(long id) throws TskCoreException;
	public abstract BlackboardArtifact.Type getArtifactType(String artTypeName) throws TskCoreException;
	public abstract SleuthkitCase.CaseDbQuery executeQuery(String query) throws TskCoreException;
	public abstract SleuthkitCase.CaseDbTransaction beginTransaction() throws TskCoreException;
	public abstract Content getContentById(long id) throws TskCoreException;
	public abstract DbType getDatabaseType();
	public abstract DerivedFile addDerivedFile(String fileName, String localPath,
			long size, long ctime, long crtime, long atime, long mtime,
			boolean isFile, AbstractFile parentFile,
			String rederiveDetails, String toolName, String toolVersion, String otherDetails) throws TskCoreException;
	public abstract FsContent addFileSystemFile(long dataSourceObjId, long fsObjId,
			String fileName,
			long metaAddr, int metaSeq,
			TSK_FS_ATTR_TYPE_ENUM attrType, int attrId,
			TSK_FS_NAME_FLAG_ENUM dirFlag, short metaFlags, long size,
			long ctime, long crtime, long atime, long mtime,
			String md5Hash, String sha256Hash, String mimeType,
			boolean isFile, Content parent, String ownerUid,
			OsAccount osAccount, List<Attribute> fileAttributes,
			SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException;
	public abstract FsContent addFileSystemFile(long dataSourceObjId, long fsObjId,
			String fileName,
			long metaAddr, int metaSeq,
			TSK_FS_ATTR_TYPE_ENUM attrType, int attrId,
			TSK_FS_NAME_FLAG_ENUM dirFlag, short metaFlags, long size,
			long ctime, long crtime, long atime, long mtime,
			String md5Hash, String sha256Hash, String sha1Hash,
			String mimeType, boolean isFile,
			Content parent, String ownerUid,
			OsAccount osAccount, List<Attribute> fileAttributes, 
			SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException;
	public abstract FsContent addFileSystemFile(long dataSourceObjId, long fsObjId,
			String fileName,
			long metaAddr, int metaSeq,
			TSK_FS_ATTR_TYPE_ENUM attrType, int attrId,
			TSK_FS_NAME_FLAG_ENUM dirFlag, short metaFlags, long size,
			long ctime, long crtime, long atime, long mtime,
			String md5Hash, String sha256Hash, String sha1Hash,
			String mimeType, boolean isFile,
			Content parent, String ownerUid,
			OsAccount osAccount, TskData.CollectedStatus collected,
			List<Attribute> fileAttributes, 
			SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException;
	public abstract FsContent addFileSystemFile(long dataSourceObjId, long fsObjId,
			String fileName,
			long metaAddr, int metaSeq,
			TSK_FS_ATTR_TYPE_ENUM attrType, int attrId,
			TSK_FS_NAME_FLAG_ENUM dirFlag, short metaFlags, long size,
			long ctime, long crtime, long atime, long mtime,
			boolean isFile, Content parent) throws TskCoreException;
	public abstract Image getImageById(long id) throws TskCoreException;
	public abstract List<AbstractFile> findFiles(Content dataSource, String fileName) throws TskCoreException;
	public abstract List<AbstractFile> findFiles(Content dataSource, String fileName, AbstractFile parentFile) throws TskCoreException;
	public abstract List<AbstractFile> findFiles(Content dataSource, String fileName, String dirSubString) throws TskCoreException;
	public abstract List<BlackboardArtifact> getBlackboardArtifacts(ARTIFACT_TYPE artifactType, BlackboardAttribute.ATTRIBUTE_TYPE attrType, String value) throws TskCoreException;
	public abstract List<LayoutFile> addCarvedFiles(List<CarvedFileContainer> filesToAdd) throws TskCoreException;
	public abstract LocalFile addLocalFile(String fileName, String localPath,
			long size, long ctime, long crtime, long atime, long mtime,
			String md5, FileKnown known, String mimeType,
			boolean isFile, TskData.EncodingType encodingType,
			Content parent, SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException;
	public abstract LocalFile addLocalFile(String fileName, String localPath,
			long size, long ctime, long crtime, long atime, long mtime,
			boolean isFile,
			AbstractFile parent) throws TskCoreException;
	public abstract LocalFile addLocalFile(String fileName, String localPath,
			long size, long ctime, long crtime, long atime, long mtime,
			boolean isFile,
			AbstractFile parent, SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException;
	public abstract Map<Long, List<String>> getImagePaths() throws TskCoreException;
	public abstract Report getReportById(long id) throws TskCoreException;
	public abstract String getBackupDatabasePath();
	public abstract long getBlackboardArtifactsCount(ARTIFACT_TYPE artifactType, long obj_id) throws TskCoreException;
	public abstract long getBlackboardArtifactsCount(String artifactTypeName, long obj_id) throws TskCoreException;
	public abstract long getBlackboardArtifactsCount(int artifactTypeID, long obj_id) throws TskCoreException;
	public abstract void acquireSingleUserCaseReadLock();
	public abstract void acquireSingleUserCaseWriteLock();
	public abstract void close();
	public abstract void releaseSingleUserCaseReadLock();
	public abstract void releaseSingleUserCaseWriteLock();

}

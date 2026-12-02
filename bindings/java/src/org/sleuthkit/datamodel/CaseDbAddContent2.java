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

import com.google.common.annotations.Beta;
import com.google.common.collect.Lists;
import java.io.File;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Level;
import org.sleuthkit.datamodel.TskData.DbType;
import static org.sleuthkit.datamodel.TskData.DbType.POSTGRESQL;
import org.sleuthkit.datamodel.TskData.ObjectType;
import org.sleuthkit.datamodel.TskData.TSK_DB_FILES_TYPE_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_ATTR_TYPE_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_META_TYPE_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_NAME_FLAG_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_NAME_TYPE_ENUM;

/**
 * Part of the methods of a case database: CaseDbAddContent2.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class CaseDbAddContent2 extends CaseDbAddContent {

	/**
	 * Add a pool to the database.
	 *
	 * @param parentObjId Object ID of the pool's parent
	 * @param type        Type of pool
	 * @param transaction Case DB transaction
	 *
	 * @return the newly created Pool
	 *
	 * @throws TskCoreException
	 */
	public Pool addPool(long parentObjId, TskData.TSK_POOL_TYPE_ENUM type, SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException {
		try {
			// Insert a row for the Pool into the tsk_objects table.
			CaseDbConnection connection = transaction.getConnection();
			long newObjId = addObject(parentObjId, TskData.ObjectType.POOL.getObjectType(), connection);

			// Add a row to tsk_pool_info
			// INSERT INTO tsk_pool_info (obj_id, pool_type) VALUES (?, ?)
			PreparedStatement preparedStatement = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_POOL_INFO);
			preparedStatement.clearParameters();
			preparedStatement.setLong(1, newObjId);
			preparedStatement.setShort(2, type.getValue());
			connection.executeUpdate(preparedStatement);

			// Create the new Pool object
			return new Pool((SleuthkitCase) this, newObjId, type.getName(), type.getValue());
		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Error creating pool with type %d and parent ID %d", type.getValue(), parentObjId), ex);
		}
	}

	/**
	 * Add a FileSystem to the database.
	 *
	 * @param parentObjId Object ID of the file system's parent
	 * @param imgOffset   Offset in the image
	 * @param type        Type of file system
	 * @param blockSize   Block size
	 * @param blockCount  Block count
	 * @param rootInum    root inum
	 * @param firstInum   first inum
	 * @param lastInum    last inum
	 * @param displayName display name
	 * @param transaction Case DB transaction
	 *
	 * @return the newly created FileSystem
	 *
	 * @throws TskCoreException
	 */
	public FileSystem addFileSystem(long parentObjId, long imgOffset, TskData.TSK_FS_TYPE_ENUM type, long blockSize, long blockCount,
			long rootInum, long firstInum, long lastInum, String displayName,
			SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException {
		try {
			// Insert a row for the FileSystem into the tsk_objects table.
			CaseDbConnection connection = transaction.getConnection();
			long newObjId = addObject(parentObjId, TskData.ObjectType.FS.getObjectType(), connection);

			// Get the data source object ID
			long dataSourceId = getDataSourceObjectId(connection, newObjId);

			// Add a row to tsk_fs_info
			// INSERT INTO tsk_fs_info (obj_id, data_source_obj_id, img_offset, fs_type, block_size, block_count, root_inum, first_inum, last_inum, display_name)
			PreparedStatement preparedStatement = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_FS_INFO);
			preparedStatement.clearParameters();
			preparedStatement.setLong(1, newObjId);
			preparedStatement.setLong(2, dataSourceId);
			preparedStatement.setLong(3, imgOffset);
			preparedStatement.setInt(4, type.getValue());
			preparedStatement.setLong(5, blockSize);
			preparedStatement.setLong(6, blockCount);
			preparedStatement.setLong(7, rootInum);
			preparedStatement.setLong(8, firstInum);
			preparedStatement.setLong(9, lastInum);
			preparedStatement.setString(10, displayName);
			connection.executeUpdate(preparedStatement);

			// Create the new FileSystem object
			return new FileSystem((SleuthkitCase) this, newObjId, displayName, imgOffset, type, blockSize, blockCount, rootInum,
					firstInum, lastInum);
		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Error creating file system with image offset %d and parent ID %d",
					imgOffset, parentObjId), ex);
		}
	}

	/**
	 * Add a file system file.
	 *
	 * @param dataSourceObjId	The object id of the root data source of this
	 *                        file.
	 * @param fsObjId		       The file system object id.
	 * @param fileName		      The name of the file.
	 * @param metaAddr		      The meta address of the file.
	 * @param metaSeq		       The meta address sequence of the file.
	 * @param attrType		      The attributed type of the file.
	 * @param attrId		        The attribute id
	 * @param dirFlag		       The allocated status from the name structure
	 * @param metaFlags
	 * @param size			         The size of the file in bytes.
	 * @param ctime			        The changed time of the file.
	 * @param crtime		        The creation time of the file.
	 * @param atime			        The accessed time of the file
	 * @param mtime			        The modified time of the file.
	 ** @param isFile		        True, unless the file is a directory.
	 * @param parent		        The parent of the file (e.g., a virtual directory)
	 *
	 * @return Newly created file
	 *
	 * @throws TskCoreException
	 */
	public FsContent addFileSystemFile(long dataSourceObjId, long fsObjId,
			String fileName,
			long metaAddr, int metaSeq,
			TSK_FS_ATTR_TYPE_ENUM attrType, int attrId,
			TSK_FS_NAME_FLAG_ENUM dirFlag, short metaFlags, long size,
			long ctime, long crtime, long atime, long mtime,
			boolean isFile, Content parent) throws TskCoreException {

		SleuthkitCase.CaseDbTransaction transaction = beginTransaction();
		try {

			FsContent fileSystemFile = addFileSystemFile(dataSourceObjId, fsObjId, fileName,
					metaAddr, metaSeq, attrType, attrId, dirFlag, metaFlags, size,
					ctime, crtime, atime, mtime, null, null, null, isFile, parent,
					OsAccount.NO_OWNER_ID, null,
					Collections.emptyList(), transaction);

			transaction.commit();
			transaction = null;
			return fileSystemFile;
		} finally {
			if (null != transaction) {
				try {
					transaction.rollback();
				} catch (TskCoreException ex2) {
					logger.log(Level.SEVERE, "Failed to rollback transaction after exception", ex2);
				}
			}
		}
	}

	/**
	 * Add a file system file.
	 *
	 * @param dataSourceObjId The object id of the root data source of this
	 *                        file.
	 * @param fsObjId         The file system object id.
	 * @param fileName        The name of the file.
	 * @param metaAddr        The meta address of the file.
	 * @param metaSeq         The meta address sequence of the file.
	 * @param attrType        The attributed type of the file.
	 * @param attrId          The attribute id.
	 * @param dirFlag         The allocated status from the name structure
	 * @param metaFlags       The allocated status of the file, usually as
	 *                        reported in the metadata structure of the file
	 *                        system.
	 * @param size            The size of the file in bytes.
	 * @param ctime           The changed time of the file.
	 * @param crtime          The creation time of the file.
	 * @param atime           The accessed time of the file
	 * @param mtime           The modified time of the file.
	 * @param md5Hash         The MD5 hash of the file
	 * @param sha256Hash      The SHA256 hash of the file
	 * @param mimeType        The MIME type of the file
	 * @param isFile          True, unless the file is a directory.
	 * @param parent          The parent of the file (e.g., a virtual
	 *                        directory).
	 * @param ownerUid        UID of the file owner as found in the file system,
	 *                        can be null.
	 * @param osAccount       OS account of owner, may be null.
	 * @param fileAttributes  A list of file attributes. May be empty.
	 * @param transaction     A caller-managed transaction within which the add
	 *                        file operations are performed.
	 *
	 * @return Newly created file
	 *
	 * @throws TskCoreException
	 */
	public FsContent addFileSystemFile(long dataSourceObjId, long fsObjId,
			String fileName,
			long metaAddr, int metaSeq,
			TSK_FS_ATTR_TYPE_ENUM attrType, int attrId,
			TSK_FS_NAME_FLAG_ENUM dirFlag, short metaFlags, long size,
			long ctime, long crtime, long atime, long mtime,
			String md5Hash, String sha256Hash, String mimeType,
			boolean isFile, Content parent, String ownerUid,
			OsAccount osAccount, List<Attribute> fileAttributes,
			SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException {
		
		return addFileSystemFile(dataSourceObjId, fsObjId,
				fileName,
				metaAddr, metaSeq,
				attrType, attrId,
				dirFlag, metaFlags, size,
				ctime, crtime, atime, mtime,
				md5Hash, sha256Hash, null,
				mimeType,
				isFile, parent, ownerUid,
				osAccount, fileAttributes,
				transaction);
	}

	/**
	 * Add a file system file.
	 *
	 * @param dataSourceObjId The object id of the root data source of this
	 *                        file.
	 * @param fsObjId         The file system object id.
	 * @param fileName        The name of the file.
	 * @param metaAddr        The meta address of the file.
	 * @param metaSeq         The meta address sequence of the file.
	 * @param attrType        The attributed type of the file.
	 * @param attrId          The attribute id.
	 * @param dirFlag         The allocated status from the name structure
	 * @param metaFlags       The allocated status of the file, usually as
	 *                        reported in the metadata structure of the file
	 *                        system.
	 * @param size            The size of the file in bytes.
	 * @param ctime           The changed time of the file.
	 * @param crtime          The creation time of the file.
	 * @param atime           The accessed time of the file
	 * @param mtime           The modified time of the file.
	 * @param md5Hash         The MD5 hash of the file
	 * @param sha256Hash      The SHA256 hash of the file
	 * @param sha1Hash        SHA1 Hash of the file. May be null.
	 * @param mimeType        The MIME type of the file
	 * @param isFile          True, unless the file is a directory.
	 * @param parent          The parent of the file (e.g., a virtual
	 *                        directory).
	 * @param ownerUid        UID of the file owner as found in the file system,
	 *                        can be null.
	 * @param osAccount       OS account of owner, may be null.
	 * @param fileAttributes  A list of file attributes. May be empty.
	 
	 * @param transaction     A caller-managed transaction within which the add
	 *                        file operations are performed.
	 *
	 * @return Newly created file
	 *
	 * @throws TskCoreException
	 */
	public FsContent addFileSystemFile(long dataSourceObjId, long fsObjId,
			String fileName,
			long metaAddr, int metaSeq,
			TSK_FS_ATTR_TYPE_ENUM attrType, int attrId,
			TSK_FS_NAME_FLAG_ENUM dirFlag, short metaFlags, long size,
			long ctime, long crtime, long atime, long mtime,
			String md5Hash, String sha256Hash, String sha1Hash,
			String mimeType, boolean isFile,
			Content parent, String ownerUid,
			OsAccount osAccount, List<Attribute> fileAttributes, 
			SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException {
		return addFileSystemFile(dataSourceObjId, fsObjId,
				fileName,
				metaAddr, metaSeq,
				attrType, attrId,
				dirFlag, metaFlags, size,
				ctime, crtime, atime, mtime,
				md5Hash, sha256Hash, sha1Hash,
				mimeType,
				isFile, parent, ownerUid,
				osAccount, TskData.CollectedStatus.UNKNOWN, fileAttributes,
				transaction);
	}

	/**
	 * Add a file system file.
	 *
	 * @param dataSourceObjId The object id of the root data source of this
	 *                        file.
	 * @param fsObjId         The file system object id.
	 * @param fileName        The name of the file.
	 * @param metaAddr        The meta address of the file.
	 * @param metaSeq         The meta address sequence of the file.
	 * @param attrType        The attributed type of the file.
	 * @param attrId          The attribute id.
	 * @param dirFlag         The allocated status from the name structure
	 * @param metaFlags       The allocated status of the file, usually as
	 *                        reported in the metadata structure of the file
	 *                        system.
	 * @param size            The size of the file in bytes.
	 * @param ctime           The changed time of the file.
	 * @param crtime          The creation time of the file.
	 * @param atime           The accessed time of the file
	 * @param mtime           The modified time of the file.
	 * @param md5Hash         The MD5 hash of the file
	 * @param sha256Hash      The SHA256 hash of the file
	 * @param sha1Hash        SHA1 Hash of the file. May be null.
	 * @param mimeType        The MIME type of the file
	 * @param isFile          True, unless the file is a directory.
	 * @param parent          The parent of the file (e.g., a virtual
	 *                        directory).
	 * @param ownerUid        UID of the file owner as found in the file system,
	 *                        can be null.
	 * @param osAccount       OS account of owner, may be null.
	 * @param collected       Collected status for file content, may be null
	 * @param fileAttributes  A list of file attributes. May be empty.
	 
	 * @param transaction     A caller-managed transaction within which the add
	 *                        file operations are performed.
	 *
	 * @return Newly created file
	 *
	 * @throws TskCoreException
	 */
	public FsContent addFileSystemFile(long dataSourceObjId, long fsObjId,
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
			SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException {
		TimelineManager timelineManager = getTimelineManager();

		Statement queryStatement = null;
		String parentPath = "/";
		try {
			CaseDbConnection connection = transaction.getConnection();

			// Insert a row for the local/logical file into the tsk_objects table.
			// INSERT INTO tsk_objects (par_obj_id, type) VALUES (?, ?)
			long objectId = addObject(parent.getId(), TskData.ObjectType.ABSTRACTFILE.getObjectType(), connection);

			if (parent instanceof AbstractFile) {
				AbstractFile parentFile = (AbstractFile) parent;
				if (isRootDirectory(parentFile, transaction)) {
					parentPath = "/";
				} else {
					parentPath = parentFile.getParentPath() + parent.getName() + "/"; //NON-NLS
				}
			} else {
				parentPath = "/";
			}

			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_FILE_SYSTEM_FILE);
			statement.clearParameters();
			statement.setLong(1, objectId);											// obj_is
			statement.setLong(2, fsObjId);											// fs_obj_id 
			statement.setLong(3, dataSourceObjId);									// data_source_obj_id 
			statement.setShort(4, (short) attrType.getValue());						// attr_type
			statement.setInt(5, attrId);											// attr_id
			statement.setString(6, fileName);										// name
			statement.setLong(7, metaAddr);											// meta_addr
			statement.setInt(8, metaSeq);											// meta_addr
			statement.setShort(9, TskData.TSK_DB_FILES_TYPE_ENUM.FS.getFileType());	//type
			statement.setShort(10, (short) 1);										// has_path
			TSK_FS_NAME_TYPE_ENUM dirType = isFile ? TSK_FS_NAME_TYPE_ENUM.REG : TSK_FS_NAME_TYPE_ENUM.DIR;
			statement.setShort(11, dirType.getValue());								// dir_type
			TSK_FS_META_TYPE_ENUM metaType = isFile ? TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_REG : TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_DIR;
			statement.setShort(12, metaType.getValue());							// meta_type
			statement.setShort(13, dirFlag.getValue());								// dir_flags
			statement.setShort(14, metaFlags);										// meta_flags
			statement.setLong(15, size < 0 ? 0 : size);
			statement.setLong(16, ctime);
			statement.setLong(17, crtime);
			statement.setLong(18, atime);
			statement.setLong(19, mtime);
			statement.setString(20, md5Hash);
			statement.setString(21, sha256Hash);
			statement.setString(22, sha1Hash);
			statement.setString(23, mimeType);
			statement.setString(24, parentPath);
			final String extension = SleuthkitCase.extractExtension(fileName);
			statement.setString(25, extension);
			statement.setString(26, ownerUid);
			if (null != osAccount) {
				statement.setLong(27, osAccount.getId());
			} else {
				statement.setNull(27, java.sql.Types.BIGINT); // osAccountObjId
			}
			statement.setLong(28, collected.getType());
			
			connection.executeUpdate(statement);

			Long osAccountId = (osAccount != null) ? osAccount.getId() : null;
			DerivedFile derivedFile = new DerivedFile((SleuthkitCase) this, objectId, dataSourceObjId, fsObjId, fileName, dirType, metaType, dirFlag, metaFlags,
					size, ctime, crtime, atime, mtime, md5Hash, sha256Hash, sha1Hash, null, parentPath, null, parent.getId(), mimeType, null, extension, ownerUid, osAccountId);

			if (!timelineEventsDisabled.get()) {
				timelineManager.addEventsForNewFile(derivedFile, connection);
			}

			for (Attribute fileAttribute : fileAttributes) {
				fileAttribute.setAttributeParentId(objectId);
				fileAttribute.setCaseDatabase((SleuthkitCase) this);
				addFileAttribute(fileAttribute, connection);
			}

			if (osAccount != null) {
				osAccountManager.newOsAccountInstance(osAccount.getId(), dataSourceObjId, OsAccountInstance.OsAccountInstanceType.ACCESSED, connection);
			}

			return new org.sleuthkit.datamodel.File((SleuthkitCase) this, objectId, dataSourceObjId, fsObjId,
					attrType, attrId, fileName, metaAddr, metaSeq,
					dirType, metaType, dirFlag, metaFlags,
					size, ctime, crtime, atime, mtime,
					(short) 0, 0, 0, md5Hash, sha256Hash, sha1Hash, null, parentPath, mimeType,
					extension, ownerUid, osAccountId, collected, fileAttributes);

		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Failed to INSERT file system file %s (%s) with parent id %d in tsk_files table", fileName, parentPath, parent.getId()), ex);
		} finally {
			closeStatement(queryStatement);
		}
	}

	/**
	 * Bulk variant of {@link #addFileSystemFile}: creates many file/directory
	 * rows under one caller-managed transaction.
	 *
	 * <p><strong>PostgreSQL behavior:</strong> internally partitions the input
	 * at {@value #PG_FILES_CHUNK_SIZE} and uses sequence pre-allocation plus
	 * batched INSERTs into tsk_objects, tsk_files and tsk_file_attributes. Each
	 * chunk runs a fixed number of round trips regardless of chunk size.</p>
	 *
	 * <p><strong>SQLite behavior:</strong> delegates to the single-row
	 * {@link #addFileSystemFile} in a loop.</p>
	 *
	 * <p><strong>Parent ordering:</strong> each request's parent is referenced
	 * via exactly one of {@link SleuthkitCase.NewFileSystemFileRequest#parent} (a
	 * {@link Content} the caller already holds — typically from a committed
	 * prior batch) or {@link SleuthkitCase.NewFileSystemFileRequest#inBatchParentPath} (parent
	 * is created earlier in the same {@code requests} list). The caller MUST
	 * place parents before their children in input order. An in-batch parent
	 * reference that cannot be resolved is a {@link TskCoreException}.
	 * Parent references work across the entire {@code requests} list regardless
	 * of how the implementation internally chunks the input — internal chunking
	 * at {@value #PG_FILES_CHUNK_SIZE} is an implementation detail and callers
	 * may pass any number of requests in one call.</p>
	 *
	 * <p><strong>Return order:</strong> the returned list matches input order
	 * element-for-element.</p>
	 *
	 * <p><strong>Timeline events:</strong> when
	 * {@code timelineEventsDisabled.get() == false}, this method invokes
	 * {@code timelineManager.addEventsForNewFile} once per row in a final loop
	 * — identical conditional as single-row {@link #addFileSystemFile}.
	 * Per-row timeline event creation is NOT batched by this method.</p>
	 *
	 * <p><strong>OS account instance handling:</strong> for each request where
	 * {@code osAccount != null}, a {@code newOsAccountInstance} upsert with
	 * type {@code ACCESSED} is issued in a final per-row loop after the main
	 * batched INSERTs.</p>
	 *
	 * <p><strong>Lock behavior:</strong> does NOT acquire
	 * {@code acquireSingleUserCaseWriteLock}; the caller-owned transaction
	 * serializes writes on its connection and PostgreSQL sequence atomicity
	 * handles cross-connection concurrency.</p>
	 *
	 * @param requests    Per-row request data; must not be null. May be empty
	 *                    (returns empty list immediately).
	 * @param transaction Caller-managed transaction; must not be null.
	 *
	 * @return FsContents (all {@code org.sleuthkit.datamodel.File}) in input
	 *         order; same size as {@code requests}.
	 *
	 * @throws TskCoreException If input validation fails, if an
	 *                          {@code inBatchParentPath} cannot be resolved,
	 *                          or on any underlying SQL failure.
	 */
	@Beta
	public List<FsContent> addFileSystemFiles(List<SleuthkitCase.NewFileSystemFileRequest> requests, final SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException {

		if (requests == null) {
			throw new TskCoreException("requests list is required");
		}
		if (transaction == null) {
			throw new TskCoreException("transaction is required");
		}
		if (requests.isEmpty()) {
			return Collections.emptyList();
		}
		for (int i = 0; i < requests.size(); i++) {
			if (requests.get(i) == null) {
				throw new TskCoreException("requests contains null element at index " + i);
			}
		}

		if (getDatabaseType() == DbType.POSTGRESQL) {
			List<FsContent> out = new ArrayList<>(requests.size());
			// Shared across chunks so a child request in chunk N+1 can resolve
			// its inBatchParentPath against a directory row defined in chunk N.
			// Without this, the internal chunking would surface as an
			// "inBatchParentPath ... did not resolve" error at the first row of
			// the first chunk that references a prior chunk's directory.
			Map<String, Long> sharedInBatchMap = new HashMap<>(requests.size() * 2);
			// Parallel to sharedInBatchMap: normalizedFullPath -> the parent_path
			// string that this directory's children must receive. Lets the derived
			// parent_path of an in-batch child reference a directory created in any
			// prior chunk, mirroring the topology-based derivation of the single-row
			// path on both backends.
			Map<String, String> sharedInBatchChildPaths = new HashMap<>(requests.size() * 2);
			for (List<SleuthkitCase.NewFileSystemFileRequest> chunk : Lists.partition(requests, PG_FILES_CHUNK_SIZE)) {
				out.addAll(addFileSystemFilesBatchedPostgres(chunk, sharedInBatchMap, sharedInBatchChildPaths, transaction));
			}
			return out;
		}

		// SQLite: per-row delegation against the caller-owned transaction. Pass
		// the Content references directly — re-fetching via getContentById would
		// open a separate pooled connection that cannot see rows still in the
		// caller's uncommitted transaction.
		List<FsContent> out = new ArrayList<>(requests.size());
		Map<String, FsContent> inBatchCreated = new HashMap<>();
		for (SleuthkitCase.NewFileSystemFileRequest r : requests) {
			Content parent;
			if (r.parent != null) {
				parent = r.parent;
			} else {
				parent = inBatchCreated.get(r.inBatchParentPath);
				if (parent == null) {
					throw new TskCoreException("addFileSystemFiles: inBatchParentPath '" + r.inBatchParentPath
							+ "' not resolved (parent must appear earlier in the requests list with a matching normalizedFullPath)");
				}
			}
			FsContent created = addFileSystemFile(
					r.dataSourceObjId, r.fsObjId, r.name, r.metaAddr, r.metaSeq,
					r.attrType, r.attrId, r.dirFlag, r.metaFlags, r.size,
					r.ctime, r.crtime, r.atime, r.mtime,
					r.md5Hash, r.sha256Hash, r.sha1Hash, r.mimeType, r.isFile,
					parent, r.ownerUid, r.osAccount, r.collected,
					r.fileAttributes, transaction);
			out.add(created);
			if (!r.isFile && r.normalizedFullPath != null) {
				if (inBatchCreated.containsKey(r.normalizedFullPath)) {
					throw new TskCoreException("addFileSystemFiles: duplicate normalizedFullPath in batch: '"
							+ r.normalizedFullPath + "'");
				}
				inBatchCreated.put(r.normalizedFullPath, created);
			}
		}
		return out;
	}

	/**
	 * PostgreSQL-only batched implementation of {@link #addFileSystemFiles}.
	 *
	 * <p>Does NOT acquire {@code acquireSingleUserCaseWriteLock}. The single-row
	 * {@link #addFileSystemFile} acquires it indirectly through
	 * {@link #addObject}; here we omit it for the same reason as the batched
	 * artifact path. The caller-owned {@link SleuthkitCase.CaseDbTransaction} serializes
	 * writes on its connection and PostgreSQL sequence atomicity handles
	 * cross-connection concurrency.</p>
	 *
	 * @param requests         Pre-chunked to size &le; {@link #PG_FILES_CHUNK_SIZE};
	 *                         non-empty.
	 * @param inBatchMap       Shared {@code normalizedFullPath -> objId} map
	 *                         accumulated across chunks of one
	 *                         {@link #addFileSystemFiles} call. This chunk's
	 *                         directory rows are added to it; this chunk's
	 *                         {@code inBatchParentPath} resolutions consult it,
	 *                         so a child request can reference a directory
	 *                         created in any prior chunk of the same call.
	 * @param inBatchChildPaths Shared {@code normalizedFullPath -> child
	 *                         parent_path} map accumulated across chunks. For each
	 *                         directory row this chunk records the parent_path its
	 *                         children should receive; in-batch children consult it
	 *                         to derive their own parent_path, spanning chunks like
	 *                         {@code inBatchMap}.
	 * @param transaction      Caller-managed transaction.
	 */
	List<FsContent> addFileSystemFilesBatchedPostgres(List<SleuthkitCase.NewFileSystemFileRequest> requests, Map<String, Long> inBatchMap, Map<String, String> inBatchChildPaths, SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException {

		int n = requests.size();
		CaseDbConnection connection = transaction.getConnection();
		long[] objIds = new long[n];
		long[] parObjIds = new long[n];
		String[] parentPaths = new String[n];

		try {
			// Step 1: reserve N obj_ids in one round trip.
			PreparedStatement reserveStmt = connection.getPreparedStatement(PREPARED_STATEMENT.POSTGRESQL_RESERVE_FILE_IDS, Statement.NO_GENERATED_KEYS);
			reserveStmt.clearParameters();
			reserveStmt.setInt(1, n);
			try (ResultSet rs = reserveStmt.executeQuery()) {
				int i = 0;
				while (rs.next()) {
					if (i >= n) {
						throw new TskCoreException("addFileSystemFiles: reserve query returned more than " + n + " rows");
					}
					objIds[i++] = rs.getLong("obj_id");
				}
				if (i != n) {
					throw new TskCoreException("addFileSystemFiles: reserve query returned " + i + " rows, expected " + n);
				}
			}

			// Step 2: resolve par_obj_id and derive parent_path for each row first,
			// then extend the caller-owned in-batch maps with this chunk's
			// directory rows. The maps span all chunks of the enclosing
			// addFileSystemFiles call. Resolving before publishing prevents a
			// directory from resolving its inBatchParentPath against its own
			// normalizedFullPath; legitimate parents always appear earlier in the
			// input list.
			//
			// parent_path is derived from topology to match the single-row path
			// (and the SQLite batched path, which delegates to it): a child of the
			// file system root directory gets "/", otherwise
			// parentDerivedPath + parentName + "/".
			for (int i = 0; i < n; i++) {
				SleuthkitCase.NewFileSystemFileRequest r = requests.get(i);
				String parentPath;
				if (r.parent != null) {
					parObjIds[i] = r.parent.getId();
					if (r.parent instanceof AbstractFile) {
						AbstractFile parentFile = (AbstractFile) r.parent;
						parentPath = isRootDirectory(parentFile, transaction)
								? "/"
								: parentFile.getParentPath() + parentFile.getName() + "/";
					} else {
						parentPath = "/";
					}
				} else {
					Long resolved = inBatchMap.get(r.inBatchParentPath);
					if (resolved == null) {
						throw new TskCoreException("addFileSystemFiles: inBatchParentPath '" + r.inBatchParentPath
								+ "' at index " + i + " did not resolve. Parents must appear earlier in the input list with matching normalizedFullPath.");
					}
					parObjIds[i] = resolved;
					parentPath = inBatchChildPaths.get(r.inBatchParentPath);
				}
				parentPaths[i] = parentPath;

				if (!r.isFile && r.normalizedFullPath != null) {
					Long prev = inBatchMap.put(r.normalizedFullPath, objIds[i]);
					if (prev != null) {
						throw new TskCoreException("addFileSystemFiles: duplicate normalizedFullPath in batch: '"
								+ r.normalizedFullPath + "' at index " + i);
					}
					// The parent_path this directory's children should receive. A
					// directory whose parent is a non-AbstractFile container
					// (FS/IMG/VS/VOL) is the file system root, so its children get
					// "/" — mirroring isRootDirectory in the single-row path.
					String childPath = (r.parent != null && !(r.parent instanceof AbstractFile))
							? "/"
							: parentPath + r.name + "/";
					inBatchChildPaths.put(r.normalizedFullPath, childPath);
				}
			}

			// Step 3: batch INSERT into tsk_objects with explicit obj_ids.
			// Null-on-zero par_obj_id mirrors addObject:6840-6844.
			PreparedStatement objStmt = connection.getPreparedStatement(PREPARED_STATEMENT.POSTGRESQL_INSERT_OBJECT_WITH_ID, Statement.NO_GENERATED_KEYS);
			objStmt.clearBatch();
			for (int i = 0; i < n; i++) {
				objStmt.clearParameters();
				objStmt.setLong(1, objIds[i]);
				if (parObjIds[i] != 0L) {
					objStmt.setLong(2, parObjIds[i]);
				} else {
					objStmt.setNull(2, java.sql.Types.BIGINT);
				}
				objStmt.setInt(3, TskData.ObjectType.ABSTRACTFILE.getObjectType());
				objStmt.addBatch();
			}
			try {
				objStmt.executeBatch();
			} catch (SQLException ex) {
				throw new TskCoreException("addFileSystemFiles: tsk_objects INSERT failed (chunk size " + n + ")", ex);
			}

			// Step 4: batch INSERT into tsk_files with explicit obj_ids.
			// Reuses INSERT_FILE_SYSTEM_FILE; first bind parameter is obj_id.
			PreparedStatement fileStmt = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_FILE_SYSTEM_FILE, Statement.NO_GENERATED_KEYS);
			fileStmt.clearBatch();
			for (int i = 0; i < n; i++) {
				SleuthkitCase.NewFileSystemFileRequest r = requests.get(i);
				fileStmt.clearParameters();
				fileStmt.setLong(1, objIds[i]);
				fileStmt.setLong(2, r.fsObjId);
				fileStmt.setLong(3, r.dataSourceObjId);
				fileStmt.setShort(4, (short) r.attrType.getValue());
				fileStmt.setInt(5, r.attrId);
				fileStmt.setString(6, r.name);
				fileStmt.setLong(7, r.metaAddr);
				fileStmt.setInt(8, r.metaSeq);
				fileStmt.setShort(9, TskData.TSK_DB_FILES_TYPE_ENUM.FS.getFileType());
				fileStmt.setShort(10, (short) 1);
				TSK_FS_NAME_TYPE_ENUM dirType = r.isFile ? TSK_FS_NAME_TYPE_ENUM.REG : TSK_FS_NAME_TYPE_ENUM.DIR;
				fileStmt.setShort(11, dirType.getValue());
				TSK_FS_META_TYPE_ENUM metaType = r.isFile ? TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_REG : TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_DIR;
				fileStmt.setShort(12, metaType.getValue());
				fileStmt.setShort(13, r.dirFlag.getValue());
				fileStmt.setShort(14, r.metaFlags);
				fileStmt.setLong(15, r.size < 0 ? 0 : r.size);
				fileStmt.setLong(16, r.ctime);
				fileStmt.setLong(17, r.crtime);
				fileStmt.setLong(18, r.atime);
				fileStmt.setLong(19, r.mtime);
				fileStmt.setString(20, r.md5Hash);
				fileStmt.setString(21, r.sha256Hash);
				fileStmt.setString(22, r.sha1Hash);
				fileStmt.setString(23, r.mimeType);
				fileStmt.setString(24, parentPaths[i]);
				fileStmt.setString(25, SleuthkitCase.extractExtension(r.name));
				fileStmt.setString(26, r.ownerUid);
				if (r.osAccount != null) {
					fileStmt.setLong(27, r.osAccount.getId());
				} else {
					fileStmt.setNull(27, java.sql.Types.BIGINT);
				}
				fileStmt.setLong(28, r.collected.getType());
				fileStmt.addBatch();
			}
			try {
				fileStmt.executeBatch();
			} catch (SQLException ex) {
				throw new TskCoreException("addFileSystemFiles: tsk_files INSERT failed (chunk size " + n + ")", ex);
			}
		} catch (SQLException ex) {
			throw new TskCoreException("addFileSystemFiles: SQL error during chunk of size " + n, ex);
		}

		// Step 5: batched tsk_file_attributes INSERTs.
		addFileAttributesBatched(requests, objIds, connection);

		// Step 6: parent-has-children bookkeeping for unique parents.
		Set<Long> uniqueParents = new HashSet<>();
		for (int i = 0; i < n; i++) {
			uniqueParents.add(parObjIds[i]);
		}
		markParentsHaveChildren(uniqueParents);

		// Step 7: construct File result list (same shape as single-row path).
		// Must happen before Steps 8/9 because they pass File instances to the
		// side-effect APIs.
		List<FsContent> out = new ArrayList<>(n);
		for (int i = 0; i < n; i++) {
			SleuthkitCase.NewFileSystemFileRequest r = requests.get(i);
			TSK_FS_NAME_TYPE_ENUM dirType = r.isFile ? TSK_FS_NAME_TYPE_ENUM.REG : TSK_FS_NAME_TYPE_ENUM.DIR;
			TSK_FS_META_TYPE_ENUM metaType = r.isFile ? TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_REG : TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_DIR;
			Long osAccountId = (r.osAccount != null) ? r.osAccount.getId() : null;
			out.add(new org.sleuthkit.datamodel.File(
					(SleuthkitCase) this, objIds[i], r.dataSourceObjId, r.fsObjId,
					r.attrType, r.attrId, r.name, r.metaAddr, r.metaSeq,
					dirType, metaType, r.dirFlag, r.metaFlags,
					r.size, r.ctime, r.crtime, r.atime, r.mtime,
					(short) 0, 0, 0, r.md5Hash, r.sha256Hash, r.sha1Hash,
					null, parentPaths[i], r.mimeType, SleuthkitCase.extractExtension(r.name), r.ownerUid,
					osAccountId, r.collected, r.fileAttributes));
		}

		// Step 8: per-row timeline event creation when timeline events are NOT
		// globally disabled. Mirrors single-row conditional at line 7889. The
		// returned File (rather than the transient DerivedFile single-row code
		// builds) is passed in; both extend AbstractFile and both expose the
		// timestamps/parent_path/data_source_obj_id getters used by
		// addEventsForNewFileQuiet, so the call is observationally equivalent.
		if (!timelineEventsDisabled.get()) {
			TimelineManager timelineManager = getTimelineManager();
			for (int i = 0; i < n; i++) {
				timelineManager.addEventsForNewFile((AbstractFile) out.get(i), connection);
			}
		}

		// Step 9: OS account instance upsert per row. Per-row to match
		// single-row contract; batching newOsAccountInstance is a follow-up PR.
		for (int i = 0; i < n; i++) {
			SleuthkitCase.NewFileSystemFileRequest r = requests.get(i);
			if (r.osAccount != null) {
				osAccountManager.newOsAccountInstance(r.osAccount.getId(), r.dataSourceObjId, OsAccountInstance.OsAccountInstanceType.ACCESSED, connection);
			}
		}

		return out;
	}

}

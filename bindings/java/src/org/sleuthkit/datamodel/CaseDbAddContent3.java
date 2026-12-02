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

import java.io.File;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.List;
import java.util.logging.Level;
import org.sleuthkit.datamodel.BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE;
import org.sleuthkit.datamodel.TskData.FileKnown;
import org.sleuthkit.datamodel.TskData.ObjectType;
import org.sleuthkit.datamodel.TskData.TSK_DB_FILES_TYPE_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_META_FLAG_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_META_TYPE_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_NAME_FLAG_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_NAME_TYPE_ENUM;

/**
 * Part of the methods of a case database: CaseDbAddContent3.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class CaseDbAddContent3 extends CaseDbAddContent2 {

	/**
	 * Batched persistence of {@link Attribute} rows owned by files just created
	 * by {@link #addFileSystemFilesBatchedPostgres}.
	 *
	 * <p>Pre-allocates {@code tsk_file_attributes.id} via a sequence reserve,
	 * then issues a chunked batched INSERT against
	 * {@code POSTGRESQL_INSERT_FILE_ATTRIBUTE_WITH_ID}. Inner chunk size is
	 * {@link #PG_FILE_ATTR_CHUNK_SIZE}.</p>
	 *
	 * <p>After persistence, each {@link Attribute} has its {@code id} set via
	 * package-private {@link Attribute#setId} and its
	 * {@code attributeParentId} set via {@link Attribute#setAttributeParentId}
	 * — mirroring the single-row {@code addFileAttribute} contract.</p>
	 *
	 * <p>If no request has any attributes, this method allocates nothing and
	 * returns immediately (no sequence reserve, no SQL).</p>
	 *
	 * @param requests   Original chunk of requests (carries attribute lists).
	 * @param objIds     The obj_ids assigned to each request (parallel array).
	 * @param connection Case DB connection bound to the caller's transaction.
	 */
	void addFileAttributesBatched(List<SleuthkitCase.NewFileSystemFileRequest> requests, long[] objIds, CaseDbConnection connection) throws TskCoreException {

		int totalAttrs = 0;
		for (SleuthkitCase.NewFileSystemFileRequest r : requests) {
			totalAttrs += r.fileAttributes.size();
		}
		if (totalAttrs == 0) {
			return;
		}

		try {
			long[] attrIds = new long[totalAttrs];
			PreparedStatement reserveStmt = connection.getPreparedStatement(PREPARED_STATEMENT.POSTGRESQL_RESERVE_FILE_ATTRIBUTE_IDS, Statement.NO_GENERATED_KEYS);
			reserveStmt.clearParameters();
			reserveStmt.setInt(1, totalAttrs);
			try (ResultSet rs = reserveStmt.executeQuery()) {
				int i = 0;
				while (rs.next()) {
					if (i >= totalAttrs) {
						throw new TskCoreException("addFileSystemFiles: file_attr reserve query returned more than " + totalAttrs + " rows");
					}
					attrIds[i++] = rs.getLong("attr_id");
				}
				if (i != totalAttrs) {
					throw new TskCoreException("addFileSystemFiles: file_attr reserve query returned " + i + " rows, expected " + totalAttrs);
				}
			}

			PreparedStatement attrStmt = connection.getPreparedStatement(PREPARED_STATEMENT.POSTGRESQL_INSERT_FILE_ATTRIBUTE_WITH_ID, Statement.NO_GENERATED_KEYS);
			attrStmt.clearBatch();

			int attrCursor = 0;
			int batchedInChunk = 0;
			for (int reqIdx = 0; reqIdx < requests.size(); reqIdx++) {
				SleuthkitCase.NewFileSystemFileRequest r = requests.get(reqIdx);
				long parentObjId = objIds[reqIdx];
				for (Attribute a : r.fileAttributes) {
					long assignedId = attrIds[attrCursor++];
					a.setId(assignedId);
					a.setAttributeParentId(parentObjId);
					a.setCaseDatabase((SleuthkitCase) this);

					attrStmt.clearParameters();
					attrStmt.setLong(1, assignedId);
					attrStmt.setLong(2, parentObjId);
					attrStmt.setInt(3, a.getAttributeType().getTypeID());
					attrStmt.setLong(4, a.getAttributeType().getValueType().getType());
					TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE vt = a.getAttributeType().getValueType();
					if (vt == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.BYTE) {
						attrStmt.setBytes(5, a.getValueBytes());
					} else {
						attrStmt.setBytes(5, null);
					}
					if (vt == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING
							|| vt == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.JSON) {
						attrStmt.setString(6, a.getValueString());
					} else {
						attrStmt.setString(6, null);
					}
					if (vt == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.INTEGER) {
						attrStmt.setInt(7, a.getValueInt());
					} else {
						attrStmt.setNull(7, java.sql.Types.INTEGER);
					}
					if (vt == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.DATETIME
							|| vt == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.LONG) {
						attrStmt.setLong(8, a.getValueLong());
					} else {
						attrStmt.setNull(8, java.sql.Types.BIGINT);
					}
					if (vt == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.DOUBLE) {
						attrStmt.setDouble(9, a.getValueDouble());
					} else {
						attrStmt.setNull(9, java.sql.Types.DOUBLE);
					}
					attrStmt.addBatch();
					batchedInChunk++;

					if (batchedInChunk >= PG_FILE_ATTR_CHUNK_SIZE) {
						try {
							attrStmt.executeBatch();
						} catch (SQLException ex) {
							throw new TskCoreException("addFileSystemFiles: tsk_file_attributes INSERT failed (chunk size " + batchedInChunk + ")", ex);
						}
						attrStmt.clearBatch();
						batchedInChunk = 0;
					}
				}
			}
			if (batchedInChunk > 0) {
				try {
					attrStmt.executeBatch();
				} catch (SQLException ex) {
					throw new TskCoreException("addFileSystemFiles: tsk_file_attributes INSERT failed (tail chunk size " + batchedInChunk + ")", ex);
				}
			}
		} catch (SQLException ex) {
			throw new TskCoreException("addFileSystemFiles: SQL error during file_attribute INSERTs", ex);
		}
	}

	/**
	 * Get IDs of the virtual folder roots (at the same level as image), used
	 * for containers such as for local files.
	 *
	 * @return IDs of virtual directory root objects.
	 *
	 * @throws org.sleuthkit.datamodel.TskCoreException
	 */
	public List<VirtualDirectory> getVirtualDirectoryRoots() throws TskCoreException {
		CaseDbConnection connection = null;
		Statement s = null;
		ResultSet rs = null;
		acquireSingleUserCaseReadLock();
		try {
			connection = connections.getConnection();
			s = connection.createStatement();
			rs = connection.executeQuery(s, "SELECT * FROM tsk_files WHERE" //NON-NLS
					+ " type = " + TskData.TSK_DB_FILES_TYPE_ENUM.VIRTUAL_DIR.getFileType()
					+ " AND obj_id = data_source_obj_id"
					+ " ORDER BY dir_type, LOWER(name)"); //NON-NLS
			List<VirtualDirectory> virtDirRootIds = new ArrayList<VirtualDirectory>();
			while (rs.next()) {
				virtDirRootIds.add(virtualDirectory(rs, connection));
			}
			return virtDirRootIds;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting local files virtual folder id", ex);
		} finally {
			closeResultSet(rs);
			closeStatement(s);
			closeConnection(connection);
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Adds one or more layout files for a parent Content object to the case
	 * database.
	 *
	 * @param parent     The parent Content.
	 * @param fileRanges File range objects for the file(s).
	 *
	 * @return A list of LayoutFile objects.
	 *
	 * @throws TskCoreException If there is a problem completing a case database
	 *                          operation.
	 */
	public final List<LayoutFile> addLayoutFiles(Content parent, List<TskFileRange> fileRanges) throws TskCoreException {
		assert (null != fileRanges);
		if (null == fileRanges) {
			throw new TskCoreException("TskFileRange object is null");
		}

		assert (null != parent);
		if (null == parent) {
			throw new TskCoreException("Conent is null");
		}
		
		String parentPath;
		if (parent instanceof AbstractFile) {
			parentPath = ((AbstractFile) parent).getParentPath() + parent.getName() + '/'; //NON-NLS
		} else {
			parentPath = "/";
		}

		SleuthkitCase.CaseDbTransaction transaction = null;
		Statement statement = null;
		ResultSet resultSet = null;

		try {
			transaction = beginTransaction();
			CaseDbConnection connection = transaction.getConnection();
			
			// If the parent is part of a file system, grab its file system ID
			Long fileSystemObjectId;
			if (0 != parent.getId()) {
				fileSystemObjectId = this.getFileSystemId(parent.getId(), connection);
				if (fileSystemObjectId == -1) {
					fileSystemObjectId = null;
				}
			} else {
				fileSystemObjectId = null;
			}

			List<LayoutFile> fileRangeLayoutFiles = new ArrayList<>();
			for (TskFileRange fileRange : fileRanges) {
				/*
				 * Insert a row for the Tsk file range into the tsk_objects
				 * table: INSERT INTO tsk_objects (par_obj_id, type) VALUES (?,
				 * ?)
				 */
				long fileRangeId = addObject(parent.getId(), TskData.ObjectType.ABSTRACTFILE.getObjectType(), connection);
				long end_byte_in_parent = fileRange.getByteStart() + fileRange.getByteLen() - 1;
				/*
				 * Insert a row for the Tsk file range into the tsk_files table:
				 * INSERT INTO tsk_files (obj_id, fs_obj_id, name, type,
				 * has_path, dir_type, meta_type, dir_flags, meta_flags, size,
				 * ctime, crtime, atime, mtime, md5, sha256, sha1, known, mime_type,
				 * parent_path, data_source_obj_id,extension, owner_uid,
				 * os_account_obj_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
				 * ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,?, ?, ?, ?)
				 */
				PreparedStatement prepStmt = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_FILE);
				prepStmt.clearParameters();
				prepStmt.setLong(1, fileRangeId); // obj_id	from tsk_objects
				if (fileSystemObjectId != null) {
					prepStmt.setLong(2, fileSystemObjectId);// fs_obj_id
				} else {
					prepStmt.setNull(2, java.sql.Types.BIGINT); 	
				}
				prepStmt.setString(3, "Unalloc_" + parent.getId() + "_" + fileRange.getByteStart() + "_" + end_byte_in_parent); // name of form Unalloc_[image obj_id]_[start byte in parent]_[end byte in parent]
				prepStmt.setShort(4, TSK_DB_FILES_TYPE_ENUM.UNALLOC_BLOCKS.getFileType()); // type
				prepStmt.setNull(5, java.sql.Types.BIGINT); // has_path
				prepStmt.setShort(6, TSK_FS_NAME_TYPE_ENUM.REG.getValue()); // dir_type
				prepStmt.setShort(7, TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_REG.getValue()); // meta_type
				prepStmt.setShort(8, TSK_FS_NAME_FLAG_ENUM.UNALLOC.getValue()); // dir_flags
				prepStmt.setShort(9, TSK_FS_META_FLAG_ENUM.UNALLOC.getValue()); // nmeta_flags
				prepStmt.setLong(10, fileRange.getByteLen()); // size 
				prepStmt.setNull(11, java.sql.Types.BIGINT); // ctime
				prepStmt.setNull(12, java.sql.Types.BIGINT); // crtime
				prepStmt.setNull(13, java.sql.Types.BIGINT); // atime
				prepStmt.setNull(14, java.sql.Types.BIGINT); // mtime
				prepStmt.setNull(15, java.sql.Types.VARCHAR); // MD5
				prepStmt.setNull(16, java.sql.Types.VARCHAR); // SHA-256
				prepStmt.setNull(17, java.sql.Types.VARCHAR); // SHA-1
				
				prepStmt.setByte(18, FileKnown.UNKNOWN.getFileKnownValue()); // Known
				prepStmt.setNull(19, java.sql.Types.VARCHAR); // MIME type
				prepStmt.setString(20, parentPath); // parent path
				prepStmt.setLong(21, parent.getId()); // data_source_obj_id

				//extension, since this is not a FS file we just set it to null
				prepStmt.setString(22, null);

				prepStmt.setString(23, OsAccount.NO_OWNER_ID); // ownerUid
				prepStmt.setNull(24, java.sql.Types.BIGINT); // osAccountObjId
				prepStmt.setLong(25, TskData.CollectedStatus.UNKNOWN.getType()); // collected
				
				connection.executeUpdate(prepStmt);

				/*
				 * Insert a row in the tsk_layout_file table for each chunk of
				 * the carved file. INSERT INTO tsk_file_layout (obj_id,
				 * byte_start, byte_len, sequence) VALUES (?, ?, ?, ?)
				 */
				prepStmt = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_LAYOUT_FILE);
				prepStmt.clearParameters();
				prepStmt.setLong(1, fileRangeId); // obj_id
				prepStmt.setLong(2, fileRange.getByteStart()); // byte_start
				prepStmt.setLong(3, fileRange.getByteLen()); // byte_len
				prepStmt.setLong(4, fileRange.getSequence()); // sequence
				connection.executeUpdate(prepStmt);

				/*
				 * Create a layout file representation of the carved file.
				 */
				fileRangeLayoutFiles.add(new LayoutFile((SleuthkitCase) this,
						fileRangeId,
						parent.getId(),
						fileSystemObjectId,
						Long.toString(fileRange.getSequence()),
						TSK_DB_FILES_TYPE_ENUM.UNALLOC_BLOCKS,
						TSK_FS_NAME_TYPE_ENUM.REG,
						TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_REG,
						TSK_FS_NAME_FLAG_ENUM.UNALLOC,
						TSK_FS_META_FLAG_ENUM.UNALLOC.getValue(),
						fileRange.getByteLen(),
						0L, 0L, 0L, 0L,
						null, null, null,
						FileKnown.UNKNOWN,
						parent.getUniquePath(),
						null,
						OsAccount.NO_OWNER_ID,
						OsAccount.NO_ACCOUNT));
			}

			transaction.commit();
			transaction = null;
			return fileRangeLayoutFiles;

		} catch (SQLException ex) {
			throw new TskCoreException("Failed to add layout files to case database", ex);
		} finally {
			closeResultSet(resultSet);
			closeStatement(statement);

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
	 * Find the newest subfolder of $CarvedFiles and load its data.
	 *
	 * @param carvedFilesBaseDir The $CarvedFiles directory
	 *
	 * @return The subfolder of $CarvedFiles with the highest object ID.
	 *
	 * @throws TskCoreException
	 */
	CarvedFileDirInfo getMostRecentCarvedDirInfo(VirtualDirectory carvedFilesBaseDir) throws TskCoreException {
		VirtualDirectory mostRecentDir = null;
		for (Content child : carvedFilesBaseDir.getChildren()) {
			if (isValidCarvedFileSubfolder(child)) {
				if (mostRecentDir == null
						|| (mostRecentDir.getId() < child.getId())) {
					mostRecentDir = (VirtualDirectory) child;
				}
			}
		}

		if (mostRecentDir != null) {
			return new CarvedFileDirInfo(mostRecentDir, mostRecentDir.getChildrenCount());
		}
		return null;
	}

	/**
	 * Check if the name of the folder matches the expected pattern for a
	 * subfolder and is a virtual directory.
	 *
	 * @param subfolder The subfolder to test.
	 *
	 * @return true if the format appears valid, false otherwise.
	 */
	boolean isValidCarvedFileSubfolder(Content subfolder) {
		if (!(subfolder instanceof VirtualDirectory)) {
			return false;
		}
		return subfolder.getName().matches("^[0-9]+$");
	}

	/**
	 * Create the next carved files subfolder. If the current subfolder is
	 * given, the new subfolder will be one higher than the name of the current
	 * subfolder.
	 *
	 * @param carvedFilesBaseDir   The base $CarvedFiles folder.
	 * @param currentSubfolderInfo Optional name of the current subfolder in use
	 *                             (can be null).
	 *
	 * @return The new subfolder for carved files.
	 *
	 * @throws TskCoreException
	 */
	CarvedFileDirInfo createCarvedFilesSubfolder(Content carvedFilesBaseDir, CarvedFileDirInfo currentSubfolderInfo) throws TskCoreException {
		int nextIndex = 1;
		if (currentSubfolderInfo != null) {
			try {
				int currentIndex = Integer.parseInt(currentSubfolderInfo.currentFolder.getName());
				nextIndex = currentIndex + 1;
			} catch (NumberFormatException ex) {
				throw new TskCoreException("Unexpected name format for carved files subdirectory with ID: " + currentSubfolderInfo.currentFolder.getId() + " (" + currentSubfolderInfo.currentFolder.getName() + ")", ex);
			}
		}

		VirtualDirectory carvedFilesSubdir = addVirtualDirectory(carvedFilesBaseDir.getId(), Integer.toString(nextIndex));
		return new CarvedFileDirInfo(carvedFilesSubdir);
	}

	/**
	 * Adds a carving result to the case database.
	 *
	 * @param carvingResult The carving result (a set of carved files and their
	 *                      parent) to be added.
	 *
	 * @return A list of LayoutFile representations of the carved files.
	 *
	 * @throws TskCoreException If there is a problem completing a case database
	 *                          operation.
	 */
	public final List<LayoutFile> addCarvedFiles(CarvingResult carvingResult) throws TskCoreException {
		assert (null != carvingResult);
		if (null == carvingResult) {
			throw new TskCoreException("Carving is null");
		}
		assert (null != carvingResult.getParent());
		if (null == carvingResult.getParent()) {
			throw new TskCoreException("Carving result has null parent");
		}
		assert (null != carvingResult.getCarvedFiles());
		if (null == carvingResult.getCarvedFiles()) {
			throw new TskCoreException("Carving result has null carved files");
		}
		SleuthkitCase.CaseDbTransaction transaction = null;
		Statement statement = null;
		ResultSet resultSet = null;
		try {

			/*
			 * Carved files are "re-parented" as children of the $CarvedFiles
			 * virtual directory of the root file system, volume, or image
			 * ancestor of the carved files parent, but if no such ancestor is
			 * found, then the parent specified in the carving result is used.
			 */
			Content root = carvingResult.getParent();
			while (null != root) {
				if (root instanceof FileSystem || root instanceof Volume || root instanceof Image) {
					break;
				}
				root = root.getParent();
			}
			if (null == root) {
				root = carvingResult.getParent();
			}

			/*
			 * Get or create the $CarvedFiles virtual directory for the root
			 * ancestor.
			 */
			CarvedFileDirInfo carvedFilesDirInfo = null;
			synchronized (carvedFileDirsLock) {
				// Get the subfolder currently in use (if there is one)
				carvedFilesDirInfo = rootIdsToCarvedFileDirs.get(root.getId());
				if (carvedFilesDirInfo != null) {
					carvedFilesDirInfo.incrementFileCounter();

					// If the current folder is full, create a new one.
					if (carvedFilesDirInfo.isFull()) {
						carvedFilesDirInfo = createCarvedFilesSubfolder(carvedFilesDirInfo.currentFolder.getParent(), carvedFilesDirInfo);
					}
				}

				if (null == carvedFilesDirInfo) {
					List<Content> rootChildren;
					if (root instanceof FileSystem) {
						rootChildren = ((FileSystem) root).getRootDirectory().getChildren();
					} else {
						rootChildren = root.getChildren();
					}
					for (Content child : rootChildren) {
						if (child instanceof VirtualDirectory && child.getName().equals(VirtualDirectory.NAME_CARVED)) {

							VirtualDirectory baseDir = (VirtualDirectory) child;

							// Get the most recent subfolder in the carved files folder.
							carvedFilesDirInfo = getMostRecentCarvedDirInfo(baseDir);

							// If there are no subfolders, create one.
							if (carvedFilesDirInfo == null) {
								carvedFilesDirInfo = createCarvedFilesSubfolder(baseDir, null);
							}

							// If there are already too many files in the subfolder, create a new one.
							if (carvedFilesDirInfo.isFull()) {
								carvedFilesDirInfo = createCarvedFilesSubfolder(baseDir, carvedFilesDirInfo);
							}

							rootIdsToCarvedFileDirs.put(root.getId(), carvedFilesDirInfo);
							break;
						}
					}
					if (carvedFilesDirInfo == null) {
						// If we get here, we didn't have a carved files base folder in the case, so we need to make that and 
						// the first subfolder.

						long parId = root.getId();
						// $CarvedFiles should be a child of the root directory, not the file system
						if (root instanceof FileSystem) {
							Content rootDir = ((FileSystem) root).getRootDirectory();
							parId = rootDir.getId();
						}
						VirtualDirectory carvedFilesBaseDir = addVirtualDirectory(parId, VirtualDirectory.NAME_CARVED);
						carvedFilesDirInfo = createCarvedFilesSubfolder(carvedFilesBaseDir, null);
						rootIdsToCarvedFileDirs.put(root.getId(), carvedFilesDirInfo);
					}
				}
			}

			/*
			 * Add the carved files to the database as children of the
			 * $CarvedFile directory of the root ancestor.
			 */
			VirtualDirectory carvedFilesBaseDir = (VirtualDirectory) carvedFilesDirInfo.currentFolder.getParent();
			transaction = beginTransaction();
			CaseDbConnection connection = transaction.getConnection();
			String parentPath = getFileParentPath(carvedFilesDirInfo.currentFolder.getId(), connection) + carvedFilesDirInfo.currentFolder.getName() + "/";
			List<LayoutFile> carvedFiles = new ArrayList<>();
			for (CarvingResult.CarvedFile carvedFile : carvingResult.getCarvedFiles()) {

				/*
				 * Check if we need to change to a new subfolder.
				 */
				VirtualDirectory carvedFilesDir = carvedFilesDirInfo.currentFolder;
				if (carvedFilesDirInfo.isFull()) {
					// To prevent deadlocks involving the case write lock and the carvedFileDirsLock, 
					// commit the current transaction and then start a new one
					// after switching to the new folder.
					transaction.commit();

					synchronized (carvedFileDirsLock) {
						// Get the current copy from the map - another thread may have just created a new folder.
						carvedFilesDirInfo = rootIdsToCarvedFileDirs.get(root.getId());
						if (carvedFilesDirInfo.isFull()) {
							carvedFilesDirInfo = createCarvedFilesSubfolder(carvedFilesBaseDir, carvedFilesDirInfo);
							rootIdsToCarvedFileDirs.put(root.getId(), carvedFilesDirInfo);
							carvedFilesDir = carvedFilesDirInfo.currentFolder;
						}
					}

					// Start a new transaction.
					transaction = beginTransaction();
					connection = transaction.getConnection();
					parentPath = getFileParentPath(carvedFilesDir.getId(), connection) + carvedFilesDir.getName() + "/";

				}
				carvedFilesDirInfo.incrementFileCounter();

				/*
				 * Insert a row for the carved file into the tsk_objects table:
				 * INSERT INTO tsk_objects (par_obj_id, type) VALUES (?, ?)
				 */
				long carvedFileId = addObject(carvedFilesDir.getId(), TskData.ObjectType.ABSTRACTFILE.getObjectType(), connection);

				/*
				 * Insert a row for the carved file into the tsk_files table:
				 * INSERT INTO tsk_files (obj_id, fs_obj_id, name, type,
				 * has_path, dir_type, meta_type, dir_flags, meta_flags, size,
				 * ctime, crtime, atime, mtime, md5, sha256, sha1, known, mime_type,
				 * parent_path, data_source_obj_id,extenion, owner_uid,
				 * os_account_obj_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
				 * ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				 */
				PreparedStatement prepStmt = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_FILE);
				prepStmt.clearParameters();
				prepStmt.setLong(1, carvedFileId); // obj_id
				Long fileSystemObjectId;
				if (root instanceof FileSystem) {
					prepStmt.setLong(2, root.getId()); // fs_obj_id
					fileSystemObjectId = root.getId();
				} else {
					prepStmt.setNull(2, java.sql.Types.BIGINT); // fs_obj_id
					fileSystemObjectId = null;
				}
				prepStmt.setString(3, carvedFile.getName()); // name
				prepStmt.setShort(4, TSK_DB_FILES_TYPE_ENUM.CARVED.getFileType()); // type
				prepStmt.setShort(5, (short) 1); // has_path
				prepStmt.setShort(6, TSK_FS_NAME_TYPE_ENUM.REG.getValue()); // dir_type
				prepStmt.setShort(7, TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_REG.getValue()); // meta_type
				prepStmt.setShort(8, TSK_FS_NAME_FLAG_ENUM.UNALLOC.getValue()); // dir_flags
				prepStmt.setShort(9, TSK_FS_META_FLAG_ENUM.UNALLOC.getValue()); // nmeta_flags
				prepStmt.setLong(10, carvedFile.getSizeInBytes()); // size
				prepStmt.setNull(11, java.sql.Types.BIGINT); // ctime
				prepStmt.setNull(12, java.sql.Types.BIGINT); // crtime
				prepStmt.setNull(13, java.sql.Types.BIGINT); // atime
				prepStmt.setNull(14, java.sql.Types.BIGINT); // mtime
				prepStmt.setNull(15, java.sql.Types.VARCHAR); // MD5
				prepStmt.setNull(16, java.sql.Types.VARCHAR); // SHA-256
				prepStmt.setNull(17, java.sql.Types.VARCHAR); // SHA-1
				
				prepStmt.setByte(18, FileKnown.UNKNOWN.getFileKnownValue()); // Known
				prepStmt.setNull(19, java.sql.Types.VARCHAR); // MIME type	
				prepStmt.setString(20, parentPath); // parent path
				prepStmt.setLong(21, carvedFilesDir.getDataSourceObjectId()); // data_source_obj_id
				prepStmt.setString(22, SleuthkitCase.extractExtension(carvedFile.getName())); //extension

				prepStmt.setString(23, OsAccount.NO_OWNER_ID); // ownerUid
				prepStmt.setNull(24, java.sql.Types.BIGINT); // osAccountObjId
				prepStmt.setLong(25, TskData.CollectedStatus.UNKNOWN.getType()); // collected
				
				connection.executeUpdate(prepStmt);

				/*
				 * Insert a row in the tsk_layout_file table for each chunk of
				 * the carved file. INSERT INTO tsk_file_layout (obj_id,
				 * byte_start, byte_len, sequence) VALUES (?, ?, ?, ?)
				 */
				prepStmt = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_LAYOUT_FILE);
				for (TskFileRange tskFileRange : carvedFile.getLayoutInParent()) {
					prepStmt.clearParameters();
					prepStmt.setLong(1, carvedFileId); // obj_id
					prepStmt.setLong(2, tskFileRange.getByteStart()); // byte_start
					prepStmt.setLong(3, tskFileRange.getByteLen()); // byte_len
					prepStmt.setLong(4, tskFileRange.getSequence()); // sequence
					connection.executeUpdate(prepStmt);
				}

				/*
				 * Create a layout file representation of the carved file.
				 */
				carvedFiles.add(new LayoutFile((SleuthkitCase) this,
						carvedFileId,
						carvedFilesDir.getDataSourceObjectId(),
						fileSystemObjectId,
						carvedFile.getName(),
						TSK_DB_FILES_TYPE_ENUM.CARVED,
						TSK_FS_NAME_TYPE_ENUM.REG,
						TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_REG,
						TSK_FS_NAME_FLAG_ENUM.UNALLOC,
						TSK_FS_META_FLAG_ENUM.UNALLOC.getValue(),
						carvedFile.getSizeInBytes(),
						0L, 0L, 0L, 0L,
						null, null, null,
						FileKnown.UNKNOWN,
						parentPath,
						null,
						OsAccount.NO_OWNER_ID,
						OsAccount.NO_ACCOUNT));
			}

			transaction.commit();
			transaction = null;
			return carvedFiles;

		} catch (SQLException ex) {
			throw new TskCoreException("Failed to add carved files to case database", ex);
		} finally {
			closeResultSet(resultSet);
			closeStatement(statement);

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
	 * Creates a new derived file object, adds it to database and returns it.
	 *
	 * TODO add support for adding derived method
	 *
	 * @param fileName        file name the derived file
	 * @param localPath       local path of the derived file, including the file
	 *                        name. The path is relative to the database path.
	 * @param size            size of the derived file in bytes
	 * @param ctime           The changed time of the file.
	 * @param crtime          The creation time of the file.
	 * @param atime           The accessed time of the file
	 * @param mtime           The modified time of the file.
	 * @param isFile          whether a file or directory, true if a file
	 * @param parentObj		     parent content object
	 * @param rederiveDetails details needed to re-derive file (will be specific
	 *                        to the derivation method), currently unused
	 * @param toolName        name of derivation method/tool, currently unused
	 * @param toolVersion     version of derivation method/tool, currently
	 *                        unused
	 * @param otherDetails    details of derivation method/tool, currently
	 *                        unused
	 * @param encodingType    Type of encoding used on the file (or NONE if no
	 *                        encoding)
	 *
	 * @return newly created derived file object
	 *
	 * @throws TskCoreException exception thrown if the object creation failed
	 *                          due to a critical system error
	 */
	public DerivedFile addDerivedFile(String fileName, String localPath,
			long size, long ctime, long crtime, long atime, long mtime,
			boolean isFile, Content parentObj,
			String rederiveDetails, String toolName, String toolVersion,
			String otherDetails, TskData.EncodingType encodingType) throws TskCoreException {
		SleuthkitCase.CaseDbTransaction transaction = beginTransaction();
		try {
			DerivedFile df = addDerivedFile(fileName, localPath,
					size, ctime, crtime, atime, mtime,
					isFile, parentObj,
					rederiveDetails, toolName, toolVersion,
					otherDetails, encodingType, transaction);
			transaction.commit();
			return df;
		} catch (TskCoreException ex) {
			transaction.rollback();
			throw ex;
		}
	}

	public DerivedFile addDerivedFile(String fileName, String localPath,
			long size, long ctime, long crtime, long atime, long mtime,
			boolean isFile, Content parentObj,
			String rederiveDetails, String toolName, String toolVersion,
			String otherDetails, TskData.EncodingType encodingType, SleuthkitCase.CaseDbTransaction transaction) throws TskCoreException {
		// Strip off any leading slashes from the local path (leading slashes indicate absolute paths)
		localPath = localPath.replaceAll("^[/\\\\]+", "");

		TimelineManager timelineManager = getTimelineManager();

		CaseDbConnection connection = transaction.getConnection();
		try {
			final long parentId = parentObj.getId();
			String parentPath = "";
			if (parentObj instanceof BlackboardArtifact) {
				parentPath = parentObj.getUniquePath() + '/' + parentObj.getName() + '/';
			} else if (parentObj instanceof AbstractFile) {
				parentPath = ((AbstractFile) parentObj).getParentPath() + parentObj.getName() + '/'; //NON-NLS
			}

			// Insert a row for the derived file into the tsk_objects table.
			// INSERT INTO tsk_objects (par_obj_id, type) VALUES (?, ?)
			long newObjId = addObject(parentId, TskData.ObjectType.ABSTRACTFILE.getObjectType(), connection);

			// Insert a row for the virtual directory into the tsk_files table.
			// INSERT INTO tsk_files (obj_id, fs_obj_id, name, type, has_path, dir_type, meta_type,
			// dir_flags, meta_flags, size, ctime, crtime, atime, mtime, md5, known, mime_type,
			// parent_path, data_source_obj_id, extension)
			// VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,?)
			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_FILE);
			statement.clearParameters();
			statement.setLong(1, newObjId);

			// If the parentFile is part of a file system, use its file system object ID.
			Long fsObjId = this.getFileSystemId(parentId, connection);
			if (fsObjId != -1) {
				statement.setLong(2, fsObjId);
			} else {
				fsObjId = null;
				statement.setNull(2, java.sql.Types.BIGINT);
			}
			statement.setString(3, fileName);

			//type, has_path
			statement.setShort(4, TskData.TSK_DB_FILES_TYPE_ENUM.DERIVED.getFileType());
			statement.setShort(5, (short) 1);

			//flags
			final TSK_FS_NAME_TYPE_ENUM dirType = isFile ? TSK_FS_NAME_TYPE_ENUM.REG : TSK_FS_NAME_TYPE_ENUM.DIR;
			statement.setShort(6, dirType.getValue());
			final TSK_FS_META_TYPE_ENUM metaType = isFile ? TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_REG : TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_DIR;
			statement.setShort(7, metaType.getValue());

			//note: using alloc under assumption that derived files derive from alloc files
			final TSK_FS_NAME_FLAG_ENUM dirFlag = TSK_FS_NAME_FLAG_ENUM.ALLOC;
			statement.setShort(8, dirFlag.getValue());
			final short metaFlags = (short) (TSK_FS_META_FLAG_ENUM.ALLOC.getValue()
					| TSK_FS_META_FLAG_ENUM.USED.getValue());
			statement.setShort(9, metaFlags);

			//size
			//prevent negative size
			long savedSize = size < 0 ? 0 : size;
			statement.setLong(10, savedSize);

			//mactimes
			//long ctime, long crtime, long atime, long mtime,
			statement.setLong(11, ctime);
			statement.setLong(12, crtime);
			statement.setLong(13, atime);
			statement.setLong(14, mtime);

			statement.setNull(15, java.sql.Types.VARCHAR); // MD5
			statement.setNull(16, java.sql.Types.VARCHAR); // SHA-256
			statement.setNull(17, java.sql.Types.VARCHAR); // SHA-1
			
			statement.setByte(18, FileKnown.UNKNOWN.getFileKnownValue()); // Known
			statement.setNull(19, java.sql.Types.VARCHAR); // MIME type	

			//parent path
			statement.setString(20, parentPath);

			// root data source object id
			long dataSourceObjId = getDataSourceObjectId(connection, parentObj);
			statement.setLong(21, dataSourceObjId);
			final String extension = SleuthkitCase.extractExtension(fileName);
			//extension
			statement.setString(22, extension);

			statement.setString(23, OsAccount.NO_OWNER_ID); // ownerUid
			statement.setNull(24, java.sql.Types.BIGINT); // osAccountObjId
			statement.setLong(25, TskData.CollectedStatus.UNKNOWN.getType()); // collected
			
			connection.executeUpdate(statement);

			//add localPath
			addFilePath(connection, newObjId, localPath, encodingType);

			DerivedFile derivedFile = new DerivedFile((SleuthkitCase) this, newObjId, dataSourceObjId, fsObjId, fileName, dirType, metaType, dirFlag, metaFlags,
					savedSize, ctime, crtime, atime, mtime, null, null, null, null, parentPath, localPath, parentId, null, encodingType, extension, OsAccount.NO_OWNER_ID, OsAccount.NO_ACCOUNT);

			if (!timelineEventsDisabled.get()) {
				timelineManager.addEventsForNewFile(derivedFile, connection);
			}

			//TODO add derived method to tsk_files_derived and tsk_files_derived_method
			return derivedFile;
		} catch (SQLException ex) {
			throw new TskCoreException("Failed to add derived file to case database", ex);
		}
	}

}

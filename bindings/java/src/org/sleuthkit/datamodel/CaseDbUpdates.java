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
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Set;
import java.util.logging.Level;
import org.sleuthkit.datamodel.TskData.FileKnown;
import org.sleuthkit.datamodel.TskData.TSK_FS_META_FLAG_ENUM;
import org.sleuthkit.datamodel.TskData.TSK_FS_NAME_FLAG_ENUM;

/**
 * Part of the methods of a case database: CaseDbUpdates.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class CaseDbUpdates extends CaseDbFileResults {

	/**
	 * This method allows developers to run arbitrary SQL queries, including
	 * INSERT and UPDATE. The SleuthkitCase.CaseDbQuery object will take care of acquiring the
	 * necessary database lock and when used in a try-with-resources block will
	 * automatically take care of releasing the lock. If you do not use a
	 * try-with-resources block you must call SleuthkitCase.CaseDbQuery.close() once you are
	 * done processing the files of the query.
	 *
	 * Also note that if you use it within a transaction to insert something
	 * into the database, and then within that same transaction query the
	 * inserted item from the database, you will likely not see your inserted
	 * item, as the method uses new connections for each execution. With this
	 * method, you must close your transaction before successfully querying for
	 * newly-inserted items.
	 *
	 * @param query The query string to execute.
	 *
	 * @return A SleuthkitCase.CaseDbQuery instance.
	 *
	 * @throws TskCoreException
	 */
	public SleuthkitCase.CaseDbQuery executeInsertOrUpdate(String query) throws TskCoreException {
		return ((SleuthkitCase) this).new CaseDbQuery(query, true);
	}

	/**
	 * Gets the string used to identify this case in the JNI cache.
	 *
	 * @return The string for this case
	 *
	 * @throws TskCoreException
	 */
	String getCaseHandleIdentifier() {
		return caseHandleIdentifier;
	}

	@SuppressWarnings("deprecation")
	@Override
	protected void finalize() throws Throwable {
		try {
			close();
		} finally {
			super.finalize();
		}
	}

	/**
	 * Call to free resources when done with instance.
	 */
	public void close() {
		acquireSingleUserCaseWriteLock();
		closing = true;
		if (logSizeMonitor != null) {
			logSizeMonitor.shutdown();
		}
		if (concurrentReads) {
			// Writers do not exclude readers in this mode.
			concurrentReadersLock.writeLock().lock();
		}

		try {
			connections.close();
		} catch (TskCoreException ex) {
			logger.log(Level.SEVERE, "Error closing database connection pool.", ex); //NON-NLS
		}

		fileSystemIdMap.clear();

		try {
			if (this.caseHandle != null) {
				this.caseHandle.free();
				this.caseHandle = null;
			}
		} catch (TskCoreException ex) {
			logger.log(Level.SEVERE, "Error freeing case handle.", ex); //NON-NLS
		} finally {
			if (restoreRollbackJournal) {
				// Leaves the database as a single file in the format it has
				// when closed without concurrent reads.
				restoreRollbackJournal = false;
				SqliteConcurrentReads.useRollbackJournal(dbPath);
			}
			if (concurrentReads) {
				concurrentReadersLock.writeLock().unlock();
			}
			releaseSingleUserCaseWriteLock();
		}

		if (this.lockResources != null) {
			try {
				this.lockResources.close();
			} catch (Exception ex) {
				logger.log(Level.SEVERE, "Error closing lock resources.", ex); //NON-NLS
			}
		}
	}

	/**
	 * Store the known status for the FsContent in the database Note: will not
	 * update status if content is already 'Known Bad'
	 *
	 * @param	file      The AbstractFile object
	 * @param	fileKnown The object's known status
	 *
	 * @return	true if the known status was updated, false otherwise
	 *
	 * @throws TskCoreException thrown if a critical error occurred within tsk
	 *                          core
	 */
	public boolean setKnown(AbstractFile file, FileKnown fileKnown) throws TskCoreException {
		long id = file.getId();
		FileKnown currentKnown = file.getKnown();
		if (currentKnown.compareTo(fileKnown) > 0) {
			return false;
		}
		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();
				Statement statement = connection.createStatement();) {
			connection.executeUpdate(statement, "UPDATE tsk_files " //NON-NLS
					+ "SET known='" + fileKnown.getFileKnownValue() + "' " //NON-NLS
					+ "WHERE obj_id=" + id); //NON-NLS

			file.setKnown(fileKnown);
		} catch (SQLException ex) {
			throw new TskCoreException("Error setting Known status.", ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
		return true;
	}

	/**
	 * Set the name of an object in the tsk_files table.
	 *
	 * @param name  The new name for the object
	 * @param objId The object ID
	 *
	 * @throws TskCoreException If there is an error updating the case database.
	 */
	void setFileName(String name, long objId) throws TskCoreException {
		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();) {
			PreparedStatement preparedStatement = connection.getPreparedStatement(PREPARED_STATEMENT.UPDATE_FILE_NAME);
			preparedStatement.clearParameters();
			preparedStatement.setString(1, name);
			preparedStatement.setLong(2, objId);
			connection.executeUpdate(preparedStatement);
		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Error updating while the name for object ID %d to %s", objId, name), ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Set the display name of an image in the tsk_image_info table.
	 *
	 * @param name  The new name for the image
	 * @param objId The object ID
	 *
	 * @throws TskCoreException If there is an error updating the case database.
	 */
	void setImageName(String name, long objId) throws TskCoreException {
		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();) {
			PreparedStatement preparedStatement = connection.getPreparedStatement(PREPARED_STATEMENT.UPDATE_IMAGE_NAME);
			preparedStatement.clearParameters();
			preparedStatement.setString(1, name);
			preparedStatement.setLong(2, objId);
			connection.executeUpdate(preparedStatement);
		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Error updating while the name for object ID %d to %s", objId, name), ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Updates the image's total size and sector size.This function may be used
	 * to update the sizes after the image was created.
	 *
	 * Can only update the sizes if they were not set before. Will throw
	 * TskCoreException if the values in the db are not 0 prior to this call.
	 *
	 * @param imgage     The image that needs to be updated
	 * @param totalSize  The total size
	 * @param sectorSize The sector size
	 *
	 * @throws TskCoreException If there is an error updating the case database.
	 *
	 */
	void setImageSizes(Image image, long totalSize, long sectorSize) throws TskCoreException {

		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();) {
			PreparedStatement preparedStatement = connection.getPreparedStatement(PREPARED_STATEMENT.UPDATE_IMAGE_SIZES);
			preparedStatement.clearParameters();
			preparedStatement.setLong(1, totalSize);
			preparedStatement.setLong(2, sectorSize);
			preparedStatement.setLong(3, image.getId());
			connection.executeUpdate(preparedStatement);
		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Error updating image sizes to %d and sector size to %d for object ID %d ", totalSize, sectorSize, image.getId()), ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Updates the given fields of a file entry in the database.
	 * 
	 * @param fileObjId
	 * @param size
	 * @param mtime
	 * @param atime
	 * @param ctime
	 * @param crtime
	 * @param userSid
	 * @param osAcctObjId (may be null)
	 * 
	 * @throws TskCoreException 
	 */
	@Beta
	public void updateFile(long fileObjId, long size, long mtime, long atime, long ctime, long crtime, String userSid, Long osAcctObjId) throws TskCoreException {
		
		String updateString = "UPDATE tsk_files SET size = ?, mtime = ?, atime = ?, ctime = ?, crtime = ?, "
				+ " owner_uid = ?, os_account_obj_id = ? WHERE obj_id = ?";
		
		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();
			PreparedStatement preparedStatement = connection.getPreparedStatement(updateString, Statement.NO_GENERATED_KEYS);) {
			
			preparedStatement.clearParameters();
			
			preparedStatement.setLong(1, size);
			preparedStatement.setLong(2, mtime);
			preparedStatement.setLong(3, atime);
			preparedStatement.setLong(4, ctime);
			preparedStatement.setLong(5, crtime);
			preparedStatement.setString(6, userSid);
			
			if (osAcctObjId != null) {
				preparedStatement.setLong(7, osAcctObjId);
			} else {
				preparedStatement.setNull(7, java.sql.Types.BIGINT);
			}
			
			preparedStatement.setLong(8, fileObjId);
			
			connection.executeUpdate(preparedStatement);
		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Error updating file (obj_id = %s)", fileObjId), ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Stores the MIME type of a file in the case database and updates the MIME
	 * type of the given file object.
	 *
	 * @param file     A file.
	 * @param mimeType The MIME type.
	 *
	 * @throws TskCoreException If there is an error updating the case database.
	 */
	public void setFileMIMEType(AbstractFile file, String mimeType) throws TskCoreException {
		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();
				Statement statement = connection.createStatement()) {
			connection.executeUpdate(statement, String.format("UPDATE tsk_files SET mime_type = '%s' WHERE obj_id = %d", mimeType, file.getId()));
			file.setMIMEType(mimeType);
		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Error setting MIME type for file (obj_id = %s)", file.getId()), ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Sets the unalloc meta flags for the file in the case database, and
	 * updates the meta flags in given file object. Also updates the dir flag to
	 * unalloc.
	 *
	 * @param file A file.
	 *
	 *
	 * @throws TskCoreException If there is an error updating the case database.
	 */
	public void setFileUnalloc(AbstractFile file) throws TskCoreException {

		// get the flags, reset the ALLOC flag, and set the UNALLOC flag
		short metaFlag = file.getMetaFlagsAsInt();
		Set<TSK_FS_META_FLAG_ENUM> metaFlagAsSet = TSK_FS_META_FLAG_ENUM.valuesOf(metaFlag);
		metaFlagAsSet.remove(TSK_FS_META_FLAG_ENUM.ALLOC);
		metaFlagAsSet.add(TSK_FS_META_FLAG_ENUM.UNALLOC);

		short newMetaFlgs = TSK_FS_META_FLAG_ENUM.toInt(metaFlagAsSet);
		short newDirFlags = TSK_FS_NAME_FLAG_ENUM.UNALLOC.getValue();

		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();
				Statement statement = connection.createStatement();) {
			connection.executeUpdate(statement, String.format("UPDATE tsk_files SET meta_flags = '%d', dir_flags = '%d'  WHERE obj_id = %d", newMetaFlgs, newDirFlags, file.getId()));

			file.removeMetaFlag(TSK_FS_META_FLAG_ENUM.ALLOC);
			file.setMetaFlag(TSK_FS_META_FLAG_ENUM.UNALLOC);

			file.setDirFlag(TSK_FS_NAME_FLAG_ENUM.UNALLOC);

		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Error setting unalloc meta flag for file (obj_id = %s)", file.getId()), ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Store the md5Hash for the file in the database
	 *
	 * @param	file    The file object
	 * @param	md5Hash The object's md5Hash
	 *
	 * @throws TskCoreException thrown if a critical error occurred within tsk
	 *                          core
	 */
	void setMd5Hash(AbstractFile file, String md5Hash) throws TskCoreException {
		if (md5Hash == null) {
			return;
		}
		long id = file.getId();
		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();) {
			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.UPDATE_FILE_MD5);
			statement.clearParameters();
			statement.setString(1, md5Hash.toLowerCase());
			statement.setLong(2, id);
			connection.executeUpdate(statement);
			file.setMd5Hash(md5Hash.toLowerCase());
		} catch (SQLException ex) {
			throw new TskCoreException("Error setting MD5 hash", ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Store the MD5 hash for the image in the database
	 *
	 * @param	img     The image object
	 * @param	md5Hash The image's MD5 hash
	 *
	 * @throws TskCoreException thrown if a critical error occurred within tsk
	 *                          core
	 */
	void setMd5ImageHash(Image img, String md5Hash) throws TskCoreException {
		if (md5Hash == null) {
			return;
		}
		long id = img.getId();
		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();) {
			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.UPDATE_IMAGE_MD5);
			statement.clearParameters();
			statement.setString(1, md5Hash.toLowerCase());
			statement.setLong(2, id);
			connection.executeUpdate(statement);
		} catch (SQLException ex) {
			throw new TskCoreException("Error setting MD5 hash", ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Get the MD5 hash of an image from the case database
	 *
	 * @param The image object
	 *
	 * @return The image's MD5 hash
	 *
	 * @throws TskCoreException thrown if a critical error occurred within tsk
	 *                          core
	 */
	String getMd5ImageHash(Image img) throws TskCoreException {
		long id = img.getId();
		CaseDbConnection connection = null;
		ResultSet rs = null;
		String hash = "";
		acquireSingleUserCaseReadLock();
		try {
			connection = connections.getConnection();

			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.SELECT_IMAGE_MD5);
			statement.clearParameters();
			statement.setLong(1, id);
			rs = connection.executeQuery(statement);
			if (rs.next()) {
				hash = rs.getString("md5");
			}
			return hash;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting MD5 hash", ex);
		} finally {
			closeResultSet(rs);
			closeConnection(connection);
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Store the SHA1 hash for the image in the database
	 *
	 * @param	img      The image object
	 * @param	sha1Hash The image's sha1 hash
	 *
	 * @throws TskCoreException thrown if a critical error occurred within tsk
	 *                          core
	 */
	void setSha1ImageHash(Image img, String sha1Hash) throws TskCoreException {
		if (sha1Hash == null) {
			return;
		}
		long id = img.getId();
		acquireSingleUserCaseWriteLock();
		try (CaseDbConnection connection = connections.getConnection();) {
			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.UPDATE_IMAGE_SHA1);
			statement.clearParameters();
			statement.setString(1, sha1Hash.toLowerCase());
			statement.setLong(2, id);
			connection.executeUpdate(statement);
		} catch (SQLException ex) {
			throw new TskCoreException("Error setting SHA1 hash", ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

	/**
	 * Get the SHA1 hash of an image from the case database
	 *
	 * @param The image object
	 *
	 * @return The image's SHA1 hash
	 *
	 * @throws TskCoreException thrown if a critical error occurred within tsk
	 *                          core
	 */
	String getSha1ImageHash(Image img) throws TskCoreException {
		long id = img.getId();
		CaseDbConnection connection = null;
		ResultSet rs = null;
		String hash = "";
		acquireSingleUserCaseReadLock();
		try {
			connection = connections.getConnection();

			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.SELECT_IMAGE_SHA1);
			statement.clearParameters();
			statement.setLong(1, id);
			rs = connection.executeQuery(statement);
			if (rs.next()) {
				hash = rs.getString("sha1");
			}
			return hash;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting SHA1 hash", ex);
		} finally {
			closeResultSet(rs);
			closeConnection(connection);
			releaseSingleUserCaseReadLock();
		}
	}

}

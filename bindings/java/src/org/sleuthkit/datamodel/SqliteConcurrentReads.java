/*
 * Sleuth Kit Data Model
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
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Support for reading an SQLite case database while it is being written, which
 * uses SQLite's write-ahead logging (WAL).
 *
 * WAL relies on memory shared between the processes using the database, so it
 * is not used for databases on network file systems. It can be turned off with
 * the system property tsk.sqlite.concurrentReads=false.
 */
final class SqliteConcurrentReads {

	private static final Logger logger = Logger.getLogger(SqliteConcurrentReads.class.getName());
	private static final String ENABLED_PROPERTY = "tsk.sqlite.concurrentReads"; //NON-NLS
	private static final int ATTEMPTS = 50;
	private static final long RETRY_DELAY_MILLIS = 100;

	private SqliteConcurrentReads() {
	}

	/**
	 * Tells whether a case database can be read while it is written.
	 *
	 * @param dbFile The database file.
	 *
	 * @return False if turned off, if the file is on a network file system, or
	 *         if that cannot be determined.
	 */
	static boolean isSupported(File dbFile) {
		if ("false".equalsIgnoreCase(System.getProperty(ENABLED_PROPERTY))) { //NON-NLS
			return false;
		}
		String path = dbFile.getAbsolutePath();
		if (path.startsWith("\\\\") || path.startsWith("//")) { //NON-NLS
			return false;
		}
		try {
			if (System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows")) { //NON-NLS
				return path.length() > 1 && path.charAt(1) == ':' && !isMappedNetworkDrive(path.substring(0, 2));
			}
			File existing = dbFile.getAbsoluteFile();
			while (!existing.exists() && existing.getParentFile() != null) {
				existing = existing.getParentFile();
			}
			String type = Files.getFileStore(existing.toPath()).type().toLowerCase(Locale.ROOT);
			return !type.matches(".*(nfs|cifs|smb|afp|webdav|sshfs|9p).*"); //NON-NLS
		} catch (IOException | SecurityException ex) {
			logger.log(Level.WARNING, "Unable to tell whether the case database is on a local disk, not reading it while it is written: " + path, ex);
			return false;
		}
	}

	/*
	 * "net use X:" succeeds only if the drive is a mapped network drive.
	 */
	private static boolean isMappedNetworkDrive(String drive) throws IOException {
		Process process = new ProcessBuilder("net", "use", drive).redirectErrorStream(true).start(); //NON-NLS
		try (InputStream output = process.getInputStream()) {
			byte[] buffer = new byte[1024];
			while (output.read(buffer) >= 0) {
				// Discard, so that the process cannot block.
			}
			if (!process.waitFor(10, TimeUnit.SECONDS)) {
				process.destroyForcibly();
				throw new IOException("Timed out looking up drive " + drive); //NON-NLS
			}
			return process.exitValue() == 0;
		} catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new IOException("Interrupted looking up drive " + drive, ex); //NON-NLS
		}
	}

	private static final String LOG_LIMIT_PROPERTY = "tsk.sqlite.logLimitMB"; //NON-NLS

	/**
	 * Gets the size above which the log is emptied, 256 MB unless set in MB
	 * with the system property tsk.sqlite.logLimitMB.
	 *
	 * @return The size in bytes.
	 */
	static long logSizeLimit() {
		return Math.max(1, Long.getLong(LOG_LIMIT_PROPERTY, 256)) * 1024 * 1024;
	}

	/**
	 * Writes as much of the log to the database file as possible without
	 * waiting for, or holding up, any reader or writer.
	 *
	 * @param connection A connection to the database.
	 *
	 * @throws SQLException If there is an error.
	 */
	static void passiveCheckpoint(Connection connection) throws SQLException {
		try (Statement statement = connection.createStatement();
				ResultSet result = statement.executeQuery("PRAGMA wal_checkpoint(PASSIVE)")) { //NON-NLS
			result.next();
		}
	}

	/**
	 * Tries once to write the contents of the log to the database file and to
	 * empty the log.
	 *
	 * @param connection A connection to the database.
	 *
	 * @return False if readers or writers were in the way.
	 *
	 * @throws SQLException If there is an error.
	 */
	static boolean tryCheckpoint(Connection connection) throws SQLException {
		try (Statement statement = connection.createStatement();
				ResultSet result = statement.executeQuery("PRAGMA wal_checkpoint(TRUNCATE)")) { //NON-NLS
			// The first column is 1 if readers or writers were in the way.
			return result.next() && result.getInt(1) == 0;
		}
	}

	/**
	 * Writes the contents of the log to the database file and empties the log.
	 *
	 * @param connection A connection to the database.
	 *
	 * @throws SQLException If that could not be completed.
	 */
	static void checkpoint(Connection connection) throws SQLException {
		for (int attempt = 1;; attempt++) {
			if (tryCheckpoint(connection)) {
				return;
			}
			if (attempt >= ATTEMPTS) {
				throw new SQLException("The database stayed busy, the log could not be written to the database file"); //NON-NLS
			}
			pause();
		}
	}

	/**
	 * Switches a database that is not open anymore back to a rollback journal,
	 * which moves the contents of the log into the database file. If it is
	 * still in use, it is left as it is: SQLite reads it correctly either way.
	 *
	 * @param dbPath The database path.
	 */
	static void useRollbackJournal(String dbPath) {
		SQLException failure = null;
		// Pooled connections can take a moment to close.
		for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
			try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + dbPath); //NON-NLS
					Statement statement = connection.createStatement();
					ResultSet result = statement.executeQuery("PRAGMA journal_mode = DELETE")) { //NON-NLS
				if (result.next() && "delete".equalsIgnoreCase(result.getString(1))) { //NON-NLS
					return;
				}
			} catch (SQLException ex) {
				failure = ex;
			}
			pause();
		}
		logger.log(Level.WARNING, "The case database is still in use and stays in write-ahead logging mode: " + dbPath, failure);
	}

	private static void pause() {
		try {
			Thread.sleep(RETRY_DELAY_MILLIS);
		} catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
	}
}

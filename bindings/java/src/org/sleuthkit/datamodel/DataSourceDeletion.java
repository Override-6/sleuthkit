/*
 * Sleuth Kit Data Model
 *
 * Copyright 2026 Basis Technology Corp.
 * Contact: carrier <at> sleuthkit <dot> org
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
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
import java.util.ArrayList;
import java.util.List;

/**
 * Deletes the content of a data source from a SQLite case database.
 *
 * Deleting the object of the data source in one statement deletes everything
 * through the foreign keys, one row at a time, and takes minutes to hours for a
 * large data source, with nothing to show how far it is. Here the work is done
 * in the order in which the rows depend on each other, with statements for many
 * rows at a time, in the transaction of the caller: the events of the timeline,
 * their descriptions, the files in chunks (the objects of the files, which
 * deletes the files and everything that refers to them), and what is left of the
 * data source. The result is the same as that of the single statement.
 */
final class DataSourceDeletion {

    /**
     * The number of files deleted by one statement; progress is reported after
     * each. Not final so that a test can use a small number.
     */
    static volatile int filesPerStatement = 50000;

    private DataSourceDeletion() {
    }

    /**
     * Deletes the data source, its files and what refers to them.
     *
     * @param connection The connection, with a transaction open.
     * @param statement  A statement of the connection.
     * @param dataSourceObjectId The object ID of the data source.
     * @param progress   Gets the progress, may be null.
     *
     * @return The names of the temporary indexes that were made, to be dropped
     *         by the caller before the transaction is committed.
     *
     * @throws SQLException If a statement failed.
     */
    static List<String> deleteContent(CaseDbConnection connection, Statement statement,
            long dataSourceObjectId, DataSourceDeletionProgress progress) throws SQLException {
        report(progress, DataSourceDeletionProgress.Stage.PREPARING, 0, 0);
        List<String> temporaryIndexes = ForeignKeyIndexes.createMissing(connection);
        long total = count(statement, "SELECT count(*) FROM tsk_files WHERE data_source_obj_id = " + dataSourceObjectId);

        report(progress, DataSourceDeletionProgress.Stage.TIMELINE, 0, 0);
        statement.execute("DELETE FROM tsk_events WHERE event_description_id IN "
                + "(SELECT event_description_id FROM tsk_event_descriptions WHERE data_source_obj_id = " + dataSourceObjectId + ")");
        statement.execute("DELETE FROM tsk_event_descriptions WHERE data_source_obj_id = " + dataSourceObjectId);

        report(progress, DataSourceDeletionProgress.Stage.FILES, 0, total);
        while (true) {
            // The objects of the files: this deletes the files, and with them
            // their results, tags and so on, and the files below a folder.
            statement.execute("DELETE FROM tsk_objects WHERE obj_id IN (SELECT obj_id FROM tsk_files "
                    + "WHERE data_source_obj_id = " + dataSourceObjectId + " LIMIT " + filesPerStatement + ")");
            long remaining = count(statement, "SELECT count(*) FROM tsk_files WHERE data_source_obj_id = " + dataSourceObjectId);
            report(progress, DataSourceDeletionProgress.Stage.FILES, Math.max(0, total - remaining), total);
            if (remaining == 0) {
                break;
            }
        }

        report(progress, DataSourceDeletionProgress.Stage.FINISHING, 0, 0);
        // What is left: the data source, its volumes and file systems, results
        // that are not of a file.
        statement.execute("DELETE FROM tsk_objects WHERE obj_id = " + dataSourceObjectId);
        return temporaryIndexes;
    }

    private static void report(DataSourceDeletionProgress progress, DataSourceDeletionProgress.Stage stage, long done, long total) {
        if (progress != null) {
            try {
                progress.update(stage, done, total);
            } catch (RuntimeException ex) {
                // A failing receiver of progress must not fail the deletion.
            }
        }
    }

    private static long count(Statement statement, String sql) throws SQLException {
        try (ResultSet rs = statement.executeQuery(sql)) {
            return rs.next() ? rs.getLong(1) : 0;
        }
    }
}

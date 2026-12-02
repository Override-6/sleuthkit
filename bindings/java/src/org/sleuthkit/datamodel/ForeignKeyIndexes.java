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
 * Makes the indexes that a SQLite case database needs to delete rows quickly.
 *
 * When SQLite deletes a row, it looks for the rows that refer to it through a
 * foreign key, and when the column that refers to it has no index, it reads the
 * whole table to find them, once for each deleted row. For a data source, which
 * has hundreds of thousands of rows that have rows referring to them, as the
 * events of the timeline do, this takes hours. The indexes are made for the time
 * of one transaction.
 */
final class ForeignKeyIndexes {

    private ForeignKeyIndexes() {
    }

    /**
     * Makes an index for each column of a foreign key that has none, in the
     * tables that are not empty. A column is indexed if it is the first column
     * of an index, or the row id of its table. Only for single column keys,
     * which are the ones of the schema. The indexes are to be dropped with
     * {@link #drop} before the transaction is committed, or are gone if it is
     * rolled back.
     *
     * @param connection A connection with a transaction open.
     *
     * @return The names of the indexes that were made.
     *
     * @throws SQLException If the indexes could not be made.
     */
    static List<String> createMissing(SleuthkitCase.CaseDbConnection connection) throws SQLException {
        List<String[]> missing = new ArrayList<>(); // table, column
        try (Statement statement = connection.createStatement()) {
            List<String> tables = new ArrayList<>();
            try (ResultSet rs = statement.executeQuery("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")) {
                while (rs.next()) {
                    tables.add(rs.getString(1));
                }
            }
            for (String table : tables) {
                List<String> columns = new ArrayList<>();
                try (ResultSet rs = statement.executeQuery("SELECT \"from\" FROM pragma_foreign_key_list('" + table + "') WHERE seq = 0 "
                        + "AND id NOT IN (SELECT id FROM pragma_foreign_key_list('" + table + "') WHERE seq > 0)")) {
                    while (rs.next()) {
                        columns.add(rs.getString(1));
                    }
                }
                for (String column : columns) {
                    if (!isIndexed(statement, table, column) && !isEmpty(statement, table)) {
                        missing.add(new String[]{table, column});
                    }
                }
            }
        }
        List<String> made = new ArrayList<>();
        try (Statement statement = connection.createStatement()) {
            for (String[] entry : missing) {
                String name = "tmp_delete_fk_" + entry[0] + "_" + entry[1];
                statement.execute("CREATE INDEX IF NOT EXISTS \"" + name + "\" ON \"" + entry[0] + "\"(\"" + entry[1] + "\")");
                made.add(name);
            }
        }
        return made;
    }

    /**
     * Drops the indexes that createMissing made.
     *
     * @param statement A statement of the connection of the transaction.
     * @param indexes   The names of the indexes.
     *
     * @throws SQLException If an index could not be dropped.
     */
    static void drop(Statement statement, List<String> indexes) throws SQLException {
        for (String index : indexes) {
            statement.execute("DROP INDEX IF EXISTS \"" + index + "\"");
        }
    }

    private static boolean isIndexed(Statement statement, String table, String column) throws SQLException {
        try (ResultSet rs = statement.executeQuery("SELECT 1 FROM pragma_index_list('" + table + "') il "
                + "WHERE (SELECT name FROM pragma_index_info(il.name) WHERE seqno = 0) = '" + column + "' LIMIT 1")) {
            if (rs.next()) {
                return true;
            }
        }
        // The row id of a table with a single INTEGER PRIMARY KEY column is that column.
        try (ResultSet rs = statement.executeQuery("SELECT 1 FROM pragma_table_info('" + table + "') WHERE name = '" + column + "' "
                + "AND pk = 1 AND upper(type) = 'INTEGER' AND (SELECT count(*) FROM pragma_table_info('" + table + "') WHERE pk > 0) = 1")) {
            return rs.next();
        }
    }

    private static boolean isEmpty(Statement statement, String table) throws SQLException {
        try (ResultSet rs = statement.executeQuery("SELECT 1 FROM \"" + table + "\" LIMIT 1")) {
            return !rs.next();
        }
    }
}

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

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * Tests that the indexes that are missing for the foreign keys are made for the
 * tables that need them, and only for those, and that they can be dropped.
 */
public class ForeignKeyIndexesTest {

    private Connection connection;
    private CaseDbConnection caseDbConnection;

    @Before
    public void setUp() throws Exception {
        connection = DriverManager.getConnection("jdbc:sqlite::memory:");
        caseDbConnection = new SQLiteConnection(connection);
        try (Statement s = connection.createStatement()) {
            s.execute("PRAGMA foreign_keys = ON");
            s.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)");
            // No index on the column of the key: needs one.
            s.execute("CREATE TABLE child_plain (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE)");
            // An index that starts with the column: does not.
            s.execute("CREATE TABLE child_indexed (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE)");
            s.execute("CREATE INDEX child_indexed_parent ON child_indexed(parent_id)");
            // An index with the column second cannot be used to find the rows of a parent: needs one.
            s.execute("CREATE TABLE child_second (id INTEGER PRIMARY KEY, kind INTEGER, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE)");
            s.execute("CREATE INDEX child_second_kind_parent ON child_second(kind, parent_id)");
            // The row id of the table is the column: does not.
            s.execute("CREATE TABLE child_rowid (parent_id INTEGER PRIMARY KEY REFERENCES parent(id) ON DELETE CASCADE)");
            // Nothing in it: does not.
            s.execute("CREATE TABLE child_empty (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE)");
            s.execute("INSERT INTO parent VALUES (1), (2)");
            s.execute("INSERT INTO child_plain VALUES (1, 1), (2, 2)");
            s.execute("INSERT INTO child_indexed VALUES (1, 1), (2, 2)");
            s.execute("INSERT INTO child_second VALUES (1, 7, 1), (2, 7, 2)");
            s.execute("INSERT INTO child_rowid VALUES (1), (2)");
        }
    }

    @After
    public void tearDown() throws Exception {
        connection.close();
    }

    private List<String> indexNames() throws SQLException {
        List<String> names = new ArrayList<>();
        try (Statement s = connection.createStatement(); ResultSet rs = s.executeQuery("SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'tmp_delete_fk_%'")) {
            while (rs.next()) {
                names.add(rs.getString(1));
            }
        }
        Collections.sort(names);
        return names;
    }

    @Test
    public void makesTheIndexesThatAreMissingInTablesWithRows() throws Exception {
        List<String> made = ForeignKeyIndexes.createMissing(caseDbConnection);
        List<String> expected = Arrays.asList("tmp_delete_fk_child_plain_parent_id", "tmp_delete_fk_child_second_parent_id");
        List<String> sorted = new ArrayList<>(made);
        Collections.sort(sorted);
        assertEquals(expected, sorted);
        assertEquals(expected, indexNames());
    }

    @Test
    public void dropsTheIndexesItMade() throws Exception {
        List<String> made = ForeignKeyIndexes.createMissing(caseDbConnection);
        assertFalse(made.isEmpty());
        try (Statement s = connection.createStatement()) {
            ForeignKeyIndexes.drop(s, made);
        }
        assertTrue(indexNames().isEmpty());
    }

    @Test
    public void makingThemTwiceDoesNotFail() throws Exception {
        ForeignKeyIndexes.createMissing(caseDbConnection);
        // The ones made are used now, so there are none to make; and a repeated name is tolerated.
        List<String> second = ForeignKeyIndexes.createMissing(caseDbConnection);
        assertTrue(second.isEmpty());
    }

    @Test
    public void deletingARowStillCascades() throws Exception {
        List<String> made = ForeignKeyIndexes.createMissing(caseDbConnection);
        try (Statement s = connection.createStatement()) {
            s.execute("DELETE FROM parent WHERE id = 1");
            ForeignKeyIndexes.drop(s, made);
            try (ResultSet rs = s.executeQuery("SELECT (SELECT count(*) FROM child_plain), (SELECT count(*) FROM child_second), (SELECT count(*) FROM child_rowid)")) {
                assertTrue(rs.next());
                assertEquals(1, rs.getInt(1));
                assertEquals(1, rs.getInt(2));
                assertEquals(1, rs.getInt(3));
            }
        }
    }
}

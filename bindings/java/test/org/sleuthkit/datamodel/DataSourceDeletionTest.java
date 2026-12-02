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

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

/**
 * Tests the deletion of a data source from a SQLite case database: the progress
 * that is reported, that all of it is deleted, and that another data source is
 * left alone.
 */
public class DataSourceDeletionTest {

    private SleuthkitCase caseDb;
    private File dbFile;
    private int chunkBefore;

    @Before
    public void setUp() throws Exception {
        dbFile = Files.createTempFile("deletion-test", ".db").toFile();
        dbFile.delete();
        try {
            caseDb = SleuthkitCase.newCase(dbFile.getAbsolutePath());
        } catch (UnsatisfiedLinkError | NoClassDefFoundError ex) {
            Assume.assumeNoException("The native library of the Sleuth Kit is not available", ex);
        }
        chunkBefore = DataSourceDeletion.filesPerStatement;
    }

    @After
    public void tearDown() {
        DataSourceDeletion.filesPerStatement = chunkBefore;
        if (caseDb != null) {
            caseDb.close();
        }
        if (dbFile != null) {
            dbFile.delete();
        }
    }

    private LocalFilesDataSource addDataSource(String device, int files) throws Exception {
        SleuthkitCase.CaseDbTransaction transaction = caseDb.beginTransaction();
        LocalFilesDataSource dataSource = caseDb.addLocalFilesDataSource(device, "root-" + device, "UTC", transaction);
        transaction.commit();
        for (int i = 0; i < files; i++) {
            caseDb.addLocalFile("file" + i + ".txt", "/p/" + device + "/file" + i + ".txt", 10, 1_500_000_000L + i, 1_500_000_000L + i, 1_500_000_000L + i, 1_500_000_000L + i, true, dataSource);
        }
        return dataSource;
    }

    private long countFiles(long dataSourceId) throws Exception {
        return caseDb.countFilesWhere("data_source_obj_id = " + dataSourceId);
    }

    private long count(String sql) throws Exception {
        try (SleuthkitCase.CaseDbQuery query = caseDb.executeQuery(sql)) {
            query.getResultSet().next();
            return query.getResultSet().getLong(1);
        }
    }

    @Test
    public void deletesTheDataSourceAndReportsProgressInOrder() throws Exception {
        DataSourceDeletion.filesPerStatement = 40;
        LocalFilesDataSource doomed = addDataSource("doomed", 130);
        assertTrue(countFiles(doomed.getId()) >= 130);
        long total = countFiles(doomed.getId());

        List<DataSourceDeletionProgress.Stage> stages = new ArrayList<>();
        List<Long> done = Collections.synchronizedList(new ArrayList<>());
        List<Long> totals = Collections.synchronizedList(new ArrayList<>());
        SleuthkitCaseAdminUtil.deleteDataSource(caseDb, doomed.getId(), (stage, d, t) -> {
            if (stages.isEmpty() || stages.get(stages.size() - 1) != stage) {
                stages.add(stage);
            }
            if (stage == DataSourceDeletionProgress.Stage.FILES) {
                done.add(d);
                totals.add(t);
            }
        });

        assertEquals(0, countFiles(doomed.getId()));
        assertEquals(0, count("SELECT count(*) FROM tsk_objects WHERE obj_id = " + doomed.getId()));
        assertEquals(0, count("SELECT count(*) FROM tsk_events"));
        assertEquals(0, count("SELECT count(*) FROM sqlite_master WHERE name LIKE 'tmp_delete_fk_%'"));

        assertEquals(java.util.Arrays.asList(DataSourceDeletionProgress.Stage.PREPARING, DataSourceDeletionProgress.Stage.TIMELINE,
                DataSourceDeletionProgress.Stage.FILES, DataSourceDeletionProgress.Stage.FINISHING), stages);
        // A local files data source has all of its files below its root directory, which is
        // the first object deleted and takes them all with it, so the files are one chunk here.
        assertTrue("the files are reported at the start and at the end: " + done, done.size() >= 2);
        for (int i = 1; i < done.size(); i++) {
            assertTrue("the work done never goes down: " + done, done.get(i) >= done.get(i - 1));
        }
        assertEquals(Long.valueOf(0), done.get(0));
        assertEquals(Long.valueOf(total), done.get(done.size() - 1));
        for (Long t : totals) {
            assertEquals(Long.valueOf(total), t);
        }
    }

    @Test
    public void leavesAnotherDataSourceAlone() throws Exception {
        LocalFilesDataSource doomed = addDataSource("doomed", 20);
        LocalFilesDataSource kept = addDataSource("kept", 7);
        long keptFiles = countFiles(kept.getId());
        long keptEvents = count("SELECT count(*) FROM tsk_event_descriptions WHERE data_source_obj_id = " + kept.getId());
        assertTrue(keptFiles >= 7);

        SleuthkitCaseAdminUtil.deleteDataSource(caseDb, doomed.getId());

        assertEquals(0, countFiles(doomed.getId()));
        assertEquals(keptFiles, countFiles(kept.getId()));
        assertEquals(keptEvents, count("SELECT count(*) FROM tsk_event_descriptions WHERE data_source_obj_id = " + kept.getId()));
        assertEquals(1, caseDb.getDataSources().size());
    }

    @Test
    public void aFailingReceiverOfProgressDoesNotStopTheDeletion() throws Exception {
        LocalFilesDataSource doomed = addDataSource("doomed", 5);
        SleuthkitCaseAdminUtil.deleteDataSource(caseDb, doomed.getId(), (stage, d, t) -> {
            throw new IllegalStateException("the receiver fails");
        });
        assertEquals(0, countFiles(doomed.getId()));
    }
}

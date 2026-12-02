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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import org.junit.Test;

/**
 * Tests the projection of the number of files that adding a data source is
 * going to add, which gives its progress.
 */
public class ProjectedFilesTest {

    @Test
    public void noInodesGivesNoProjection() {
        assertEquals(0, TskCaseDbBridge.projectFiles(500, 0, 0));
    }

    @Test
    public void untilTheRatioIsKnownTheProjectionIsTheNumberOfInodes() {
        assertEquals(300_000, TskCaseDbBridge.projectFiles(10, 300_000, 5));
        assertEquals(300_000, TskCaseDbBridge.projectFiles(999, 300_000, 999));
    }

    @Test
    public void theProjectionFollowsTheFilesPerInode() {
        // 2.3 files for each inode seen so far, 300,000 inodes: 690,000 files.
        assertEquals(690_000, TskCaseDbBridge.projectFiles(230_000, 300_000, 100_000));
    }

    @Test
    public void theProjectionIsNeverLessThanTheFilesAdded() {
        assertEquals(900_000, TskCaseDbBridge.projectFiles(900_000, 300_000, 300_000));
        assertEquals(5_000, TskCaseDbBridge.projectFiles(5_000, 1_000, 2_000));
    }

    @Test
    public void theProjectionConvergesAsTheInodesAreSeen() {
        long total = 300_000;
        double filesPerInode = 2.4;
        long previousError = Long.MAX_VALUE;
        for (long seen = 50_000; seen <= total; seen += 50_000) {
            long added = (long) (seen * filesPerInode);
            long projected = TskCaseDbBridge.projectFiles(added, total, seen);
            long error = Math.abs(projected - (long) (total * filesPerInode));
            assertTrue("the projection does not get worse", error <= previousError);
            previousError = error;
        }
        assertEquals(0, previousError);
    }
}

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

/**
 * Receives the progress of the deletion of a data source from a case database.
 */
public interface DataSourceDeletionProgress {

    /**
     * The stages of the deletion, in the order they are done.
     */
    enum Stage {
        /** Making what the deletion needs. */
        PREPARING,
        /** Deleting the events of the timeline. */
        TIMELINE,
        /** Deleting the files and what belongs to them. The progress is in files. */
        FILES,
        /** Deleting what is left of the data source. */
        FINISHING
    }

    /**
     * Called when a stage starts and as the work of a stage is done. May be
     * called from any thread, with the lock of the case database held, so it
     * should return quickly.
     *
     * @param stage The stage.
     * @param done  The amount of work done in the stage, or 0.
     * @param total The amount of work of the stage, or 0 if it is not known.
     */
    void update(Stage stage, long done, long total);
}

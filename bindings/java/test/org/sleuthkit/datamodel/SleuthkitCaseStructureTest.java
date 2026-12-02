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

import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import static org.junit.Assert.assertTrue;
import org.junit.Assume;
import org.junit.Test;

/**
 * Keeps the structure of SleuthkitCase: it is made of several files, none of
 * them very long, and its public methods and nested types, which are the API
 * that other code is built against, are still there.
 */
public class SleuthkitCaseStructureTest {

    private static final int MAX_LINES = 1000;
    // The files that SleuthkitCase is made of, and not the other classes of the package that have a similar name.
    private static final java.util.regex.Pattern LAYER_FILE = java.util.regex.Pattern.compile(
            "(SleuthkitCase[A-Za-z]*|CaseDb(Access|AddContent[0-9]*|ArtifactAttributes|ArtifactCreation|ArtifactQueries[0-9]*|Connection|Connections|ContentQueries[0-9]*"
            + "|DataSources|FileQueries[0-9]*|FileResults|Initialization|Managers|ObserversAndDeprecated|ReportsAndIngestJobs|SchemaUpgrades[0-9]*|Tags[0-9]*|Updates[0-9]*))[.]java");

    @Test
    public void thePublicMethodsAreStillThere() {
        Set<String> names = new HashSet<>();
        int count = 0;
        for (Method method : SleuthkitCase.class.getMethods()) {
            // The methods that SleuthkitCase has from the classes it extends are there as bridge methods.
            if (Modifier.isPublic(method.getModifiers()) && method.getDeclaringClass() != Object.class) {
                names.add(method.getName());
                count++;
            }
        }
        // A sample of the methods that other code uses, from every part of the class.
        for (String name : new String[]{"openCase", "newCase", "beginTransaction", "executeQuery", "getAbstractFileById", "getContentById",
            "getBlackboardArtifacts", "newBlackboardArtifact", "addLocalFile", "addDerivedFile", "addVirtualDirectory", "makeAddImageProcess",
            "getDataSources", "addContentTag", "getAllContentTags", "addReport", "addIngestJob", "findAllFilesWhere", "setKnown", "close",
            "acquireSingleUserCaseWriteLock", "releaseSingleUserCaseWriteLock", "addErrorObserver", "getTimelineManager", "getBlackboard"}) {
            assertTrue("SleuthkitCase has the method " + name, names.contains(name));
        }
        assertTrue("SleuthkitCase has its public methods: " + count, count >= 190);
    }

    @Test
    public void theNestedTypesOfTheApiAreStillNestedInSleuthkitCase() {
        Set<String> nested = new HashSet<>();
        for (Class<?> type : SleuthkitCase.class.getDeclaredClasses()) {
            nested.add(type.getSimpleName());
        }
        for (String name : new String[]{"CaseDbTransaction", "CaseDbQuery", "ErrorObserver", "NewFileSystemFileRequest"}) {
            assertTrue("SleuthkitCase.%s exists".replace("%s", name), nested.contains(name));
        }
    }

    private static Path sourceFolder() {
        for (String start : new String[]{"bindings/java/src", "../bindings/java/src", "../../bindings/java/src", "sleuthkit/bindings/java/src"}) {
            Path folder = Paths.get(start, "org", "sleuthkit", "datamodel");
            if (Files.isDirectory(folder)) {
                return folder;
            }
        }
        return null;
    }

    @Test
    public void noFileOfSleuthkitCaseIsLongerThanTheLimit() throws IOException {
        Path folder = sourceFolder();
        Assume.assumeNotNull(folder);
        List<String> tooLong = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, "*.java")) {
            for (Path file : files) {
                if (!LAYER_FILE.matcher(file.getFileName().toString()).matches()) {
                    continue;
                }
                long lines = Files.readAllLines(file, java.nio.charset.StandardCharsets.ISO_8859_1).size();
                if (lines >= MAX_LINES) {
                    tooLong.add(file.getFileName() + " has " + lines + " lines");
                }
            }
        }
        assertTrue("files that are too long: " + tooLong, tooLong.isEmpty());
    }
}

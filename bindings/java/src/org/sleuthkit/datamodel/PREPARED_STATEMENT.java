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

enum PREPARED_STATEMENT {

	SELECT_ARTIFACTS_BY_TYPE("SELECT artifact_id, obj_id FROM blackboard_artifacts " //NON-NLS
			+ "WHERE artifact_type_id = ?"), //NON-NLS
	COUNT_ARTIFACTS_OF_TYPE("SELECT COUNT(*) AS count FROM blackboard_artifacts WHERE artifact_type_id = ? AND review_status_id != " + BlackboardArtifact.ReviewStatus.REJECTED.getID()), //NON-NLS
	COUNT_ARTIFACTS_OF_TYPE_BY_DATA_SOURCE("SELECT COUNT(*) AS count FROM blackboard_artifacts WHERE data_source_obj_id = ? AND artifact_type_id = ? AND review_status_id != " + BlackboardArtifact.ReviewStatus.REJECTED.getID()), //NON-NLS
	COUNT_ARTIFACTS_FROM_SOURCE("SELECT COUNT(*) AS count FROM blackboard_artifacts WHERE obj_id = ? AND review_status_id != " + BlackboardArtifact.ReviewStatus.REJECTED.getID()), //NON-NLS
	COUNT_ARTIFACTS_BY_SOURCE_AND_TYPE("SELECT COUNT(*) AS count FROM blackboard_artifacts WHERE obj_id = ? AND artifact_type_id = ? AND review_status_id != " + BlackboardArtifact.ReviewStatus.REJECTED.getID()), //NON-NLS
	SELECT_FILES_BY_PARENT("SELECT tsk_files.* " //NON-NLS
			+ "FROM tsk_objects INNER JOIN tsk_files " //NON-NLS
			+ "ON tsk_objects.obj_id=tsk_files.obj_id " //NON-NLS
			+ "WHERE (tsk_objects.par_obj_id = ? ) " //NON-NLS
			+ "ORDER BY tsk_files.meta_type DESC, LOWER(tsk_files.name)"), //NON-NLS
	SELECT_FILES_BY_PARENT_AND_TYPE("SELECT tsk_files.* " //NON-NLS
			+ "FROM tsk_objects INNER JOIN tsk_files " //NON-NLS
			+ "ON tsk_objects.obj_id=tsk_files.obj_id " //NON-NLS
			+ "WHERE (tsk_objects.par_obj_id = ? AND tsk_files.type = ? ) " //NON-NLS
			+ "ORDER BY tsk_files.dir_type, LOWER(tsk_files.name)"), //NON-NLS
	SELECT_FILES_BY_PARENT_AND_NAME("SELECT tsk_files.* " //NON-NLS
			+ "FROM tsk_objects INNER JOIN tsk_files " //NON-NLS
			+ "ON tsk_objects.obj_id=tsk_files.obj_id " //NON-NLS
			+ "WHERE (tsk_objects.par_obj_id = ? AND " //NON-NLS
			+ "LOWER(tsk_files.name) LIKE LOWER(?) AND LOWER(tsk_files.name) NOT LIKE LOWER('%journal%')) "//NON-NLS
			+ "ORDER BY tsk_files.dir_type, LOWER(tsk_files.name)"), //NON-NLS
	SELECT_FILES_BY_EXTENSION_AND_PARENT_AND_NAME("SELECT tsk_files.* " //NON-NLS
			+ "FROM tsk_objects INNER JOIN tsk_files " //NON-NLS
			+ "ON tsk_objects.obj_id=tsk_files.obj_id " //NON-NLS
			+ "WHERE tsk_files.extension = ? AND "
			+ "(tsk_objects.par_obj_id = ? AND " //NON-NLS
			+ "LOWER(tsk_files.name) LIKE LOWER(?) AND LOWER(tsk_files.name) NOT LIKE LOWER('%journal%')) "//NON-NLS
			+ "ORDER BY tsk_files.dir_type, LOWER(tsk_files.name)"), //NON-NLS
	SELECT_FILE_IDS_BY_PARENT("SELECT tsk_files.obj_id AS obj_id " //NON-NLS
			+ "FROM tsk_objects INNER JOIN tsk_files " //NON-NLS
			+ "ON tsk_objects.obj_id=tsk_files.obj_id " //NON-NLS
			+ "WHERE (tsk_objects.par_obj_id = ?)"), //NON-NLS
	SELECT_FILE_IDS_BY_PARENT_AND_TYPE("SELECT tsk_files.obj_id AS obj_id " //NON-NLS
			+ "FROM tsk_objects INNER JOIN tsk_files " //NON-NLS
			+ "ON tsk_objects.obj_id=tsk_files.obj_id " //NON-NLS
			+ "WHERE (tsk_objects.par_obj_id = ? " //NON-NLS
			+ "AND tsk_files.type = ? )"), //NON-NLS
	SELECT_FILE_BY_ID("SELECT * FROM tsk_files WHERE obj_id = ? LIMIT 1"), //NON-NLS
	SELECT_ARTIFACT_BY_ARTIFACT_OBJ_ID("SELECT * FROM blackboard_artifacts WHERE artifact_obj_id = ? LIMIT 1"),
	SELECT_ARTIFACT_TYPE_BY_ARTIFACT_OBJ_ID("SELECT artifact_type_id FROM blackboard_artifacts WHERE artifact_obj_id = ? LIMIT 1"),
	SELECT_ARTIFACT_BY_ARTIFACT_ID("SELECT * FROM blackboard_artifacts WHERE artifact_id = ? LIMIT 1"),
	INSERT_ARTIFACT("INSERT INTO blackboard_artifacts (artifact_id, obj_id, artifact_obj_id, data_source_obj_id, artifact_type_id, review_status_id) " //NON-NLS
			+ "VALUES (?, ?, ?, ?, ?," + BlackboardArtifact.ReviewStatus.UNDECIDED.getID() + ")"), //NON-NLS
	POSTGRESQL_INSERT_ARTIFACT("INSERT INTO blackboard_artifacts (artifact_id, obj_id, artifact_obj_id, data_source_obj_id, artifact_type_id, review_status_id) " //NON-NLS
			+ "VALUES (DEFAULT, ?, ?, ?, ?," + BlackboardArtifact.ReviewStatus.UNDECIDED.getID() + ")"), //NON-NLS
	INSERT_ANALYSIS_RESULT("INSERT INTO tsk_analysis_results (artifact_obj_id, conclusion, significance, priority, configuration, justification) " //NON-NLS
			+ "VALUES (?, ?, ?, ?, ?, ?)"), //NON-NLS
	INSERT_STRING_ATTRIBUTE("INSERT INTO blackboard_attributes (artifact_id, artifact_type_id, source, context, attribute_type_id, value_type, value_text) " //NON-NLS
			+ "VALUES (?,?,?,?,?,?,?)"), //NON-NLS
	INSERT_BYTE_ATTRIBUTE("INSERT INTO blackboard_attributes (artifact_id, artifact_type_id, source, context, attribute_type_id, value_type, value_byte) " //NON-NLS
			+ "VALUES (?,?,?,?,?,?,?)"), //NON-NLS
	INSERT_INT_ATTRIBUTE("INSERT INTO blackboard_attributes (artifact_id, artifact_type_id, source, context, attribute_type_id, value_type, value_int32) " //NON-NLS
			+ "VALUES (?,?,?,?,?,?,?)"), //NON-NLS
	INSERT_LONG_ATTRIBUTE("INSERT INTO blackboard_attributes (artifact_id, artifact_type_id, source, context, attribute_type_id, value_type, value_int64) " //NON-NLS
			+ "VALUES (?,?,?,?,?,?,?)"), //NON-NLS
	INSERT_DOUBLE_ATTRIBUTE("INSERT INTO blackboard_attributes (artifact_id, artifact_type_id, source, context, attribute_type_id, value_type, value_double) " //NON-NLS
			+ "VALUES (?,?,?,?,?,?,?)"), //NON-NLS
	INSERT_FILE_ATTRIBUTE("INSERT INTO tsk_file_attributes (obj_id, attribute_type_id, value_type, value_byte, value_text, value_int32, value_int64, value_double) " //NON-NLS
			+ "VALUES (?,?,?,?,?,?,?,?)"), //NON-NLS
	SELECT_FILES_BY_DATA_SOURCE_AND_NAME("SELECT * FROM tsk_files WHERE LOWER(name) LIKE LOWER(?) AND LOWER(name) NOT LIKE LOWER('%journal%') AND data_source_obj_id = ?"), //NON-NLS
	SELECT_FILES_BY_EXTENSION_AND_DATA_SOURCE_AND_NAME("SELECT * FROM tsk_files WHERE extension = ? AND LOWER(name) LIKE LOWER(?) AND LOWER(name) NOT LIKE LOWER('%journal%') AND data_source_obj_id = ?"), //NON-NLS
	SELECT_FILES_BY_DATA_SOURCE_AND_PARENT_PATH_AND_NAME("SELECT * FROM tsk_files WHERE LOWER(name) LIKE LOWER(?) AND LOWER(name) NOT LIKE LOWER('%journal%') AND LOWER(parent_path) LIKE LOWER(?) AND data_source_obj_id = ?"), //NON-NLS
	SELECT_FILES_BY_EXTENSION_AND_DATA_SOURCE_AND_PARENT_PATH_AND_NAME("SELECT * FROM tsk_files WHERE extension = ? AND LOWER(name) LIKE LOWER(?) AND LOWER(name) NOT LIKE LOWER('%journal%') AND LOWER(parent_path) LIKE LOWER(?) AND data_source_obj_id = ?"), //NON-NLS
	UPDATE_FILE_MD5("UPDATE tsk_files SET md5 = ? WHERE obj_id = ?"), //NON-NLS
	UPDATE_IMAGE_MD5("UPDATE tsk_image_info SET md5 = ? WHERE obj_id = ?"), //NON-NLS
	UPDATE_IMAGE_SHA1("UPDATE tsk_image_info SET sha1 = ? WHERE obj_id = ?"), //NON-NLS
	UPDATE_IMAGE_SHA256("UPDATE tsk_image_info SET sha256 = ? WHERE obj_id = ?"), //NON-NLS
	SELECT_IMAGE_MD5("SELECT md5 FROM tsk_image_info WHERE obj_id = ?"), //NON-NLS
	SELECT_IMAGE_SHA1("SELECT sha1 FROM tsk_image_info WHERE obj_id = ?"), //NON-NLS
	SELECT_IMAGE_SHA256("SELECT sha256 FROM tsk_image_info WHERE obj_id = ?"), //NON-NLS
	UPDATE_ACQUISITION_DETAILS("UPDATE data_source_info SET acquisition_details = ? WHERE obj_id = ?"), //NON-NLS
	UPDATE_ACQUISITION_TOOL_SETTINGS("UPDATE data_source_info SET acquisition_tool_settings = ?, acquisition_tool_name = ?, acquisition_tool_version = ? WHERE obj_id = ?"), //NON-NLS
	SELECT_ACQUISITION_DETAILS("SELECT acquisition_details FROM data_source_info WHERE obj_id = ?"), //NON-NLS
	SELECT_ACQUISITION_TOOL_SETTINGS("SELECT acquisition_tool_settings, acquisition_tool_name, acquisition_tool_version, added_date_time FROM data_source_info WHERE obj_id = ?"), //NON-NLS
	SELECT_LOCAL_PATH_FOR_FILE("SELECT path FROM tsk_files_path WHERE obj_id = ?"), //NON-NLS
	SELECT_ENCODING_FOR_FILE("SELECT encoding_type FROM tsk_files_path WHERE obj_id = ?"), // NON-NLS
	SELECT_LOCAL_PATH_AND_ENCODING_FOR_FILE("SELECT path, encoding_type FROM tsk_files_path WHERE obj_id = ?"), // NON_NLS
	SELECT_PATH_FOR_FILE("SELECT parent_path FROM tsk_files WHERE obj_id = ?"), //NON-NLS
	SELECT_FILE_NAME("SELECT name FROM tsk_files WHERE obj_id = ?"), //NON-NLS
	SELECT_DERIVED_FILE("SELECT derived_id, rederive FROM tsk_files_derived WHERE obj_id = ?"), //NON-NLS
	SELECT_FILE_DERIVATION_METHOD("SELECT tool_name, tool_version, other FROM tsk_files_derived_method WHERE derived_id = ?"), //NON-NLS
	SELECT_MAX_OBJECT_ID("SELECT MAX(obj_id) AS max_obj_id FROM tsk_objects"), //NON-NLS
	INSERT_OBJECT("INSERT INTO tsk_objects (par_obj_id, type) VALUES (?, ?)"), //NON-NLS
	// The POSTGRESQL_RESERVE_*_IDS statements resolve each sequence once per call rather than once per
	// reserved id, since that catalog lookup costs more than the nextval. Each lookup is an uncorrelated
	// scalar subquery, which PostgreSQL runs once per execution as an InitPlan.
	POSTGRESQL_RESERVE_ARTIFACT_IDS(
			"SELECT nextval((SELECT pg_get_serial_sequence('tsk_objects', 'obj_id')::regclass))               AS obj_id, " //NON-NLS
			+ "       nextval((SELECT pg_get_serial_sequence('blackboard_artifacts', 'artifact_id')::regclass)) AS artifact_id " //NON-NLS
			+ "FROM   generate_series(1, ?) AS ord " //NON-NLS
			+ "ORDER BY ord"), //NON-NLS
	POSTGRESQL_INSERT_OBJECT_WITH_ID("INSERT INTO tsk_objects (obj_id, par_obj_id, type) VALUES (?, ?, ?)"), //NON-NLS
	// Race-safe UPSERT for tsk_aggregate_score, used by the batched analysis-result insert path.
	// The WHERE guard ensures a concurrent transaction's higher score is never overwritten by our
	// lower one. NOTE: Score.compareTo orders by PRIORITY first, then significance (Score.java:233),
	// so the ROW comparison must lead with priority. The stored id columns are monotonic with the
	// enum ordinals within each enum, so comparing the id columns matches the Java comparator.
	// PostgreSQL only (SQLite path delegates to the single-row method). See design doc 5.1/10.1.
	// Bind columns: 1=obj_id, 2=data_source_obj_id (or NULL), 3=significance, 4=priority,
	//               5=significance (ON CONFLICT branch), 6=priority (ON CONFLICT branch).
	UPSERT_AGGREGATE_SCORE_IF_HIGHER(
			"INSERT INTO tsk_aggregate_score (obj_id, data_source_obj_id, significance, priority) " //NON-NLS
			+ "VALUES (?, ?, ?, ?) " //NON-NLS
			+ "ON CONFLICT (obj_id) DO UPDATE SET significance = ?, priority = ? " //NON-NLS
			+ "WHERE (EXCLUDED.priority, EXCLUDED.significance) " //NON-NLS
			+ "    > (tsk_aggregate_score.priority, tsk_aggregate_score.significance)"), //NON-NLS
	// Batched DELETE for analysis-result artifacts. The single bind is a bigint[] of artifact_obj_ids.
	// FK CASCADE on tsk_analysis_results, blackboard_attributes, and tsk_data_artifacts handles the
	// dependent rows; tsk_objects rows are left orphaned (matches single-row deleteAnalysisResult).
	// PostgreSQL only. See design doc 5.1/7.8.
	DELETE_BB_ARTIFACTS_BY_IDS(
			"DELETE FROM blackboard_artifacts WHERE artifact_obj_id = ANY(?::bigint[])"), //NON-NLS
	POSTGRESQL_RESERVE_FILE_IDS(
			"SELECT nextval((SELECT pg_get_serial_sequence('tsk_objects', 'obj_id')::regclass)) AS obj_id " //NON-NLS
			+ "FROM   generate_series(1, ?) AS ord " //NON-NLS
			+ "ORDER BY ord"), //NON-NLS
	POSTGRESQL_RESERVE_FILE_ATTRIBUTE_IDS(
			"SELECT nextval((SELECT pg_get_serial_sequence('tsk_file_attributes', 'id')::regclass)) AS attr_id " //NON-NLS
			+ "FROM   generate_series(1, ?) AS ord " //NON-NLS
			+ "ORDER BY ord"), //NON-NLS
	POSTGRESQL_INSERT_FILE_ATTRIBUTE_WITH_ID(
			"INSERT INTO tsk_file_attributes (id, obj_id, attribute_type_id, value_type, " //NON-NLS
			+ "value_byte, value_text, value_int32, value_int64, value_double) " //NON-NLS
			+ "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"), //NON-NLS
	INSERT_DATA_ARTIFACT("INSERT INTO tsk_data_artifacts (artifact_obj_id, os_account_obj_id) VALUES (?, ?)"), //NON-NLS
	INSERT_FILE("INSERT INTO tsk_files (obj_id, fs_obj_id, name, type, has_path, dir_type, meta_type, dir_flags, meta_flags, size, ctime, crtime, atime, mtime, md5, sha256, sha1, known, mime_type, parent_path, data_source_obj_id, extension, owner_uid, os_account_obj_id, collected) " //NON-NLS
			+ "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"), //NON-NLS
	INSERT_FILE_SYSTEM_FILE("INSERT INTO tsk_files(obj_id, fs_obj_id, data_source_obj_id, attr_type, attr_id, name, meta_addr, meta_seq, type, has_path, dir_type, meta_type, dir_flags, meta_flags, size, ctime, crtime, atime, mtime, md5, sha256, sha1, mime_type, parent_path, extension, owner_uid, os_account_obj_id, collected)"
			+ " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"), // NON-NLS
	UPDATE_DERIVED_FILE("UPDATE tsk_files SET type = ?, dir_type = ?, meta_type = ?, dir_flags = ?,  meta_flags = ?, size= ?, ctime= ?, crtime= ?, atime= ?, mtime= ?, mime_type = ?  "
			+ "WHERE obj_id = ?"), //NON-NLS
	INSERT_LAYOUT_FILE("INSERT INTO tsk_file_layout (obj_id, byte_start, byte_len, sequence) " //NON-NLS
			+ "VALUES (?, ?, ?, ?)"), //NON-NLS
	INSERT_LOCAL_PATH("INSERT INTO tsk_files_path (obj_id, path, encoding_type) VALUES (?, ?, ?)"), //NON-NLS
	UPDATE_LOCAL_PATH("UPDATE tsk_files_path SET path = ?, encoding_type = ? WHERE obj_id = ?"), //NON-NLS
	COUNT_CHILD_OBJECTS_BY_PARENT("SELECT COUNT(obj_id) AS count FROM tsk_objects WHERE par_obj_id = ?"), //NON-NLS
	SELECT_FILE_SYSTEM_BY_OBJECT("SELECT fs_obj_id from tsk_files WHERE obj_id=?"), //NON-NLS
	SELECT_TAG_NAMES("SELECT * FROM tag_names"), //NON-NLS
	SELECT_TAG_NAMES_IN_USE("SELECT * FROM tag_names " //NON-NLS
			+ "WHERE tag_name_id IN " //NON-NLS
			+ "(SELECT tag_name_id from content_tags UNION SELECT tag_name_id FROM blackboard_artifact_tags)"), //NON-NLS
	SELECT_TAG_NAMES_IN_USE_BY_DATASOURCE("SELECT * FROM tag_names "
			+ "WHERE tag_name_id IN "
			+ "( SELECT content_tags.tag_name_id as tag_name_id "
			+ "FROM content_tags as content_tags, tsk_files as tsk_files"
			+ " WHERE content_tags.obj_id = tsk_files.obj_id"
			+ " AND tsk_files.data_source_obj_id =  ?"
			+ " UNION "
			+ "SELECT artifact_tags.tag_name_id as tag_name_id "
			+ " FROM blackboard_artifact_tags as artifact_tags, blackboard_artifacts AS arts "
			+ " WHERE artifact_tags.artifact_id = arts.artifact_id"
			+ " AND arts.data_source_obj_id =  ?"
			+ " )"),
	INSERT_TAG_NAME("INSERT INTO tag_names (display_name, description, color, knownStatus) VALUES (?, ?, ?, ?)"), //NON-NLS
	INSERT_CONTENT_TAG("INSERT INTO content_tags (obj_id, tag_name_id, comment, begin_byte_offset, end_byte_offset, examiner_id) VALUES (?, ?, ?, ?, ?, ?)"), //NON-NLS
	DELETE_CONTENT_TAG("DELETE FROM content_tags WHERE tag_id = ?"), //NON-NLS
	COUNT_CONTENT_TAGS_BY_TAG_NAME("SELECT COUNT(*) AS count FROM content_tags WHERE tag_name_id = ?"), //NON-NLS
	COUNT_CONTENT_TAGS_BY_TAG_NAME_BY_DATASOURCE(
			"SELECT COUNT(*) AS count FROM content_tags as content_tags, tsk_files as tsk_files WHERE content_tags.obj_id = tsk_files.obj_id"
			+ " AND content_tags.tag_name_id = ? "
			+ " AND tsk_files.data_source_obj_id = ? "
	),
	SELECT_CONTENT_TAGS("SELECT content_tags.tag_id, content_tags.obj_id, content_tags.tag_name_id, content_tags.comment, content_tags.begin_byte_offset, content_tags.end_byte_offset, tag_names.display_name, tag_names.description, tag_names.color, tag_names.knownStatus, tsk_examiners.login_name, tag_names.tag_set_id, tag_names.rank "
			+ "FROM content_tags "
			+ "INNER JOIN tag_names ON content_tags.tag_name_id = tag_names.tag_name_id "
			+ "LEFT OUTER JOIN tsk_examiners ON content_tags.examiner_id = tsk_examiners.examiner_id"), //NON-NLS
	SELECT_CONTENT_TAGS_BY_TAG_NAME("SELECT content_tags.tag_id, content_tags.obj_id, content_tags.tag_name_id, content_tags.comment, content_tags.begin_byte_offset, content_tags.end_byte_offset, tsk_examiners.login_name "
			+ "FROM content_tags "
			+ "LEFT OUTER JOIN tsk_examiners ON content_tags.examiner_id = tsk_examiners.examiner_id "
			+ "WHERE tag_name_id = ?"), //NON-NLS		
	SELECT_CONTENT_TAGS_BY_TAG_NAME_BY_DATASOURCE("SELECT content_tags.tag_id, content_tags.obj_id, content_tags.tag_name_id, content_tags.comment, content_tags.begin_byte_offset, content_tags.end_byte_offset, tag_names.display_name, tag_names.description, tag_names.color, tag_names.knownStatus, tag_names.tag_set_id, tsk_examiners.login_name "
		+ "FROM content_tags "
		+ "JOIN tsk_os_accounts acc ON content_tags.obj_id = acc.os_account_obj_id "
		+ "JOIN tag_names ON content_tags.tag_name_id = tag_names.tag_name_id "
		+ "JOIN tsk_examiners ON content_tags.examiner_id = tsk_examiners.examiner_id "
		+ "WHERE content_tags.tag_name_id = ? "
		+ "AND acc.os_account_obj_id IN (SELECT os_account_obj_id FROM tsk_os_account_instances WHERE data_source_obj_id = ?) "
		+ "AND acc.db_status = " + OsAccount.OsAccountDbStatus.ACTIVE.getId()
		+ " UNION "
		+ "SELECT content_tags.tag_id, content_tags.obj_id, content_tags.tag_name_id, content_tags.comment, content_tags.begin_byte_offset, content_tags.end_byte_offset, tag_names.display_name, tag_names.description, tag_names.color, tag_names.knownStatus, tag_names.tag_set_id, tsk_examiners.login_name "
		+ "FROM content_tags as content_tags, tsk_files as tsk_files, tag_names as tag_names, tsk_examiners as tsk_examiners "
		+ "WHERE content_tags.examiner_id = tsk_examiners.examiner_id "
		+ "AND content_tags.obj_id = tsk_files.obj_id "
		+ "AND content_tags.tag_name_id = tag_names.tag_name_id "
		+ "AND content_tags.tag_name_id = ? "
		+ "AND tsk_files.data_source_obj_id = ? "), //NON-NLS	
	SELECT_CONTENT_TAG_BY_ID("SELECT content_tags.tag_id, content_tags.obj_id, content_tags.tag_name_id, content_tags.comment, content_tags.begin_byte_offset, content_tags.end_byte_offset, tag_names.display_name, tag_names.description, tag_names.color, tag_names.knownStatus, tsk_examiners.login_name, tag_names.tag_set_id, tag_names.rank "
			+ "FROM content_tags "
			+ "INNER JOIN tag_names ON content_tags.tag_name_id = tag_names.tag_name_id "
			+ "LEFT OUTER JOIN tsk_examiners ON content_tags.examiner_id = tsk_examiners.examiner_id "
			+ "WHERE tag_id = ?"), //NON-NLS
	SELECT_CONTENT_TAGS_BY_CONTENT("SELECT content_tags.tag_id, content_tags.obj_id, content_tags.tag_name_id, content_tags.comment, content_tags.begin_byte_offset, content_tags.end_byte_offset, tag_names.display_name, tag_names.description, tag_names.color, tag_names.knownStatus, tsk_examiners.login_name, tag_names.tag_set_id, tag_names.rank "
			+ "FROM content_tags "
			+ "INNER JOIN tag_names ON content_tags.tag_name_id = tag_names.tag_name_id "
			+ "LEFT OUTER JOIN tsk_examiners ON content_tags.examiner_id = tsk_examiners.examiner_id "
			+ "WHERE content_tags.obj_id = ?"), //NON-NLS
	INSERT_ARTIFACT_TAG("INSERT INTO blackboard_artifact_tags (artifact_id, tag_name_id, comment, examiner_id) "
			+ "VALUES (?, ?, ?, ?)"), //NON-NLS
	DELETE_ARTIFACT_TAG("DELETE FROM blackboard_artifact_tags WHERE tag_id = ?"), //NON-NLS
	SELECT_ARTIFACT_TAGS("SELECT blackboard_artifact_tags.tag_id, blackboard_artifact_tags.artifact_id, blackboard_artifact_tags.tag_name_id, blackboard_artifact_tags.comment, tag_names.display_name, tag_names.description, tag_names.color, tag_names.knownStatus, tag_names.tag_set_id, tsk_examiners.login_name, tag_names.rank "
			+ "FROM blackboard_artifact_tags "
			+ "INNER JOIN tag_names ON blackboard_artifact_tags.tag_name_id = tag_names.tag_name_id "
			+ "LEFT OUTER JOIN tsk_examiners ON blackboard_artifact_tags.examiner_id = tsk_examiners.examiner_id"), //NON-NLS
	COUNT_ARTIFACTS_BY_TAG_NAME("SELECT COUNT(*) AS count FROM blackboard_artifact_tags WHERE tag_name_id = ?"), //NON-NLS
	COUNT_ARTIFACTS_BY_TAG_NAME_BY_DATASOURCE("SELECT COUNT(*) AS count FROM blackboard_artifact_tags as artifact_tags, blackboard_artifacts AS arts WHERE artifact_tags.artifact_id = arts.artifact_id"
			+ " AND artifact_tags.tag_name_id = ?"
			+ " AND arts.data_source_obj_id =  ? "),
	SELECT_ARTIFACT_TAGS_BY_TAG_NAME("SELECT blackboard_artifact_tags.tag_id, blackboard_artifact_tags.artifact_id, blackboard_artifact_tags.tag_name_id, blackboard_artifact_tags.comment, tsk_examiners.login_name "
			+ "FROM blackboard_artifact_tags "
			+ "LEFT OUTER JOIN tsk_examiners ON blackboard_artifact_tags.examiner_id = tsk_examiners.examiner_id "
			+ "WHERE tag_name_id = ?"), //NON-NLS
	SELECT_ARTIFACT_TAGS_BY_TAG_NAME_BY_DATASOURCE("SELECT artifact_tags.tag_id, artifact_tags.artifact_id, artifact_tags.tag_name_id, artifact_tags.comment, arts.obj_id, arts.artifact_obj_id, arts.data_source_obj_id, arts.artifact_type_id, arts.review_status_id, tsk_examiners.login_name "
			+ "FROM blackboard_artifact_tags as artifact_tags, blackboard_artifacts AS arts, tsk_examiners AS tsk_examiners "
			+ "WHERE artifact_tags.examiner_id = tsk_examiners.examiner_id"
			+ " AND artifact_tags.artifact_id = arts.artifact_id"
			+ " AND artifact_tags.tag_name_id = ? "
			+ " AND arts.data_source_obj_id =  ? "),
	SELECT_ARTIFACT_TAG_BY_ID("SELECT blackboard_artifact_tags.tag_id, blackboard_artifact_tags.artifact_id, blackboard_artifact_tags.tag_name_id, blackboard_artifact_tags.comment, tag_names.display_name, tag_names.description, tag_names.color, tag_names.knownStatus, tsk_examiners.login_name, tag_names.tag_set_id, tag_names.rank "
			+ "FROM blackboard_artifact_tags "
			+ "INNER JOIN tag_names ON blackboard_artifact_tags.tag_name_id = tag_names.tag_name_id  "
			+ "LEFT OUTER JOIN tsk_examiners ON blackboard_artifact_tags.examiner_id = tsk_examiners.examiner_id "
			+ "WHERE blackboard_artifact_tags.tag_id = ?"), //NON-NLS
	SELECT_ARTIFACT_TAGS_BY_ARTIFACT("SELECT blackboard_artifact_tags.tag_id, blackboard_artifact_tags.artifact_id, blackboard_artifact_tags.tag_name_id, blackboard_artifact_tags.comment, tag_names.display_name, tag_names.description, tag_names.color, tag_names.knownStatus, tsk_examiners.login_name, tag_names.tag_set_id, tag_names.rank "
			+ "FROM blackboard_artifact_tags "
			+ "INNER JOIN tag_names ON blackboard_artifact_tags.tag_name_id = tag_names.tag_name_id "
			+ "LEFT OUTER JOIN tsk_examiners ON blackboard_artifact_tags.examiner_id = tsk_examiners.examiner_id "
			+ "WHERE blackboard_artifact_tags.artifact_id = ?"), //NON-NLS
	SELECT_REPORTS("SELECT * FROM reports"), //NON-NLS
	SELECT_REPORT_BY_ID("SELECT * FROM reports WHERE obj_id = ?"), //NON-NLS
	INSERT_REPORT("INSERT INTO reports (obj_id, path, crtime, src_module_name, report_name) VALUES (?, ?, ?, ?, ?)"), //NON-NLS
	DELETE_REPORT("DELETE FROM reports WHERE reports.obj_id = ?"), //NON-NLS
	DELETE_REPORT_TSK_OBJECT("DELETE FROM tsk_objects where tsk_objects.obj_id = ? and tsk_objects.type = ?"),
	INSERT_INGEST_JOB("INSERT INTO ingest_jobs (obj_id, host_name, start_date_time, end_date_time, status_id, settings_dir) VALUES (?, ?, ?, ?, ?, ?)"), //NON-NLS
	INSERT_INGEST_MODULE("INSERT INTO ingest_modules (display_name, unique_name, type_id, version) VALUES(?, ?, ?, ?)"), //NON-NLS
	SELECT_ATTR_BY_VALUE_BYTE("SELECT source FROM blackboard_attributes WHERE artifact_id = ? AND attribute_type_id = ? AND value_type = 4 AND value_byte = ?"), //NON-NLS
	UPDATE_ATTR_BY_VALUE_BYTE("UPDATE blackboard_attributes SET source = ? WHERE artifact_id = ? AND attribute_type_id = ? AND value_type = 4 AND value_byte = ?"), //NON-NLS
	UPDATE_IMAGE_PATH("UPDATE tsk_image_names SET name = ? WHERE obj_id = ?"), // NON-NLS 
	SELECT_ARTIFACT_OBJECTIDS_BY_PARENT("SELECT blackboard_artifacts.artifact_obj_id AS artifact_obj_id " //NON-NLS
			+ "FROM tsk_objects INNER JOIN blackboard_artifacts " //NON-NLS
			+ "ON tsk_objects.obj_id=blackboard_artifacts.obj_id " //NON-NLS
			+ "WHERE (tsk_objects.par_obj_id = ?)"),
	SELECT_EXAMINER_BY_ID("SELECT * FROM tsk_examiners WHERE examiner_id = ?"),
	SELECT_EXAMINER_BY_LOGIN_NAME("SELECT * FROM tsk_examiners WHERE login_name = ?"),
	INSERT_EXAMINER_POSTGRESQL("INSERT INTO tsk_examiners (login_name) VALUES (?) ON CONFLICT DO NOTHING"),
	INSERT_EXAMINER_SQLITE("INSERT OR IGNORE INTO tsk_examiners (login_name) VALUES (?)"),
	UPDATE_FILE_NAME("UPDATE tsk_files SET name = ? WHERE obj_id = ?"),
	UPDATE_IMAGE_NAME("UPDATE tsk_image_info SET display_name = ? WHERE obj_id = ?"),
	UPDATE_IMAGE_SIZES("UPDATE tsk_image_info SET size = ?, ssize = ? WHERE obj_id = ?"),
	DELETE_IMAGE_NAME("DELETE FROM tsk_image_names WHERE obj_id = ?"),
	INSERT_IMAGE_NAME("INSERT INTO tsk_image_names (obj_id, name, sequence) VALUES (?, ?, ?)"),
	INSERT_IMAGE_INFO("INSERT INTO tsk_image_info (obj_id, type, ssize, tzone, size, md5, sha1, sha256, display_name)"
			+ " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"),
	INSERT_DATA_SOURCE_INFO("INSERT INTO data_source_info (obj_id, device_id, time_zone, added_date_time, host_id, acquisition_tool_settings) VALUES (?, ?, ?, ?, ?, ?)"),
	INSERT_VS_INFO("INSERT INTO tsk_vs_info (obj_id, vs_type, img_offset, block_size) VALUES (?, ?, ?, ?)"),
	INSERT_VS_PART_SQLITE("INSERT INTO tsk_vs_parts (obj_id, addr, start, length, desc, flags) VALUES (?, ?, ?, ?, ?, ?)"),
	INSERT_VS_PART_POSTGRESQL("INSERT INTO tsk_vs_parts (obj_id, addr, start, length, descr, flags) VALUES (?, ?, ?, ?, ?, ?)"),
	INSERT_POOL_INFO("INSERT INTO tsk_pool_info (obj_id, pool_type) VALUES (?, ?)"),
	INSERT_FS_INFO("INSERT INTO tsk_fs_info (obj_id, data_source_obj_id, img_offset, fs_type, block_size, block_count, root_inum, first_inum, last_inum, display_name)"
			+ "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
	SELECT_TAG_NAME_BY_ID("SELECT * FROM tag_names where tag_name_id = ?");

	private final String sql;

	private PREPARED_STATEMENT(String sql) {
		this.sql = sql;
	}

	String getSQL() {
		return sql;
	}
}

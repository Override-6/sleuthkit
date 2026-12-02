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

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Collections;
import org.apache.commons.lang3.StringUtils;
import org.sleuthkit.datamodel.Blackboard.BlackboardException;
import org.sleuthkit.datamodel.BlackboardArtifact.ARTIFACT_TYPE;
import org.sleuthkit.datamodel.BlackboardArtifact.Category;
import org.sleuthkit.datamodel.BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE;
import org.sleuthkit.datamodel.TskData.DbType;
import static org.sleuthkit.datamodel.TskData.DbType.POSTGRESQL;
import org.sleuthkit.datamodel.TskData.ObjectType;

/**
 * Part of the methods of a case database: CaseDbArtifactCreation.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class CaseDbArtifactCreation extends CaseDbArtifactAttributes {

	/**
	 * Add a new blackboard artifact with the given type. If that artifact type
	 * does not exist an error will be thrown. The artifact type name can be
	 * looked up in the returned blackboard artifact.
	 *
	 * @param artifactTypeID the type the given artifact should have
	 * @param obj_id         the content object id associated with this artifact
	 *
	 * @return a new blackboard artifact
	 *
	 * @throws TskCoreException exception thrown if a critical error occurs
	 *                          within tsk core
	 * @deprecated Please use newDataArtifact or newAnalysisResult.
	 */
	@Deprecated
	public BlackboardArtifact newBlackboardArtifact(int artifactTypeID, long obj_id) throws TskCoreException {
		BlackboardArtifact.Type type = blackboard.getArtifactType(artifactTypeID);
		if (type == null) {
			throw new TskCoreException("Unknown artifact type for id: " + artifactTypeID);
		}

		Category category = type.getCategory();
		if (category == null) {
			throw new TskCoreException(String.format("No category for %s (id: %d)",
					type.getDisplayName() == null ? "<null>" : type.getDisplayName(),
					type.getTypeID()));
		}

		Content content = getContentById(obj_id);
		if (content == null) {
			throw new TskCoreException("No content found for object id: " + obj_id);
		}

		switch (category) {
			case ANALYSIS_RESULT:
				return content.newAnalysisResult(type, Score.SCORE_UNKNOWN, null, null, null, Collections.emptyList())
						.getAnalysisResult();
			case DATA_ARTIFACT:
				return content.newDataArtifact(type, Collections.emptyList());
			default:
				throw new TskCoreException("Unknown category type: " + category.getName());
		}
	}

	/**
	 * Add a new blackboard artifact with the given type.
	 *
	 * @param artifactType the type the given artifact should have
	 * @param obj_id       the content object id associated with this artifact
	 *
	 * @return a new blackboard artifact
	 *
	 * @throws TskCoreException exception thrown if a critical error occurs
	 *                          within tsk core
	 * @deprecated Please use newDataArtifact or newAnalysisResult.
	 */
	@Deprecated
	@SuppressWarnings("deprecation")
	public BlackboardArtifact newBlackboardArtifact(ARTIFACT_TYPE artifactType, long obj_id) throws TskCoreException {
		return newBlackboardArtifact(artifactType.getTypeID(), obj_id);
	}

	/**
	 * Add a new blackboard artifact with the given type.
	 *
	 * @param artifactType       the type the given artifact should have
	 * @param obj_id             the content object id associated with this
	 *                           artifact
	 * @param data_source_obj_id The data source obj id associated with this
	 *                           artifact
	 *
	 * @return a new blackboard artifact
	 *
	 * @throws TskCoreException exception thrown if a critical error occurs
	 *                          within tsk core
	 * @deprecated Please use newDataArtifact or newAnalysisResult.
	 */
	@Deprecated
	@SuppressWarnings("deprecation")
	BlackboardArtifact newBlackboardArtifact(int artifactTypeID, long obj_id, long data_source_obj_id) throws TskCoreException {
		BlackboardArtifact.Type type = blackboard.getArtifactType(artifactTypeID);
		try (CaseDbConnection connection = connections.getConnection()) {
			return newBlackboardArtifact(artifactTypeID, obj_id, type.getTypeName(), type.getDisplayName(), data_source_obj_id, connection);
		}
	}

	@Deprecated
	BlackboardArtifact newBlackboardArtifact(int artifact_type_id, long obj_id, String artifactTypeName, String artifactDisplayName) throws TskCoreException {
		try (CaseDbConnection connection = connections.getConnection()) {
			long data_source_obj_id = getDataSourceObjectId(connection, obj_id);
			return this.newBlackboardArtifact(artifact_type_id, obj_id, artifactTypeName, artifactDisplayName, data_source_obj_id, connection);
		}
	}

	PreparedStatement createInsertArtifactStatement(int artifact_type_id, long obj_id, long artifact_obj_id, long data_source_obj_id, CaseDbConnection connection) throws TskCoreException, SQLException {

		PreparedStatement statement;
		if (dbType == DbType.POSTGRESQL) {
			statement = connection.getPreparedStatement(PREPARED_STATEMENT.POSTGRESQL_INSERT_ARTIFACT, Statement.RETURN_GENERATED_KEYS);
			statement.clearParameters();
			statement.setLong(1, obj_id);
			statement.setLong(2, artifact_obj_id);
			statement.setLong(3, data_source_obj_id);
			statement.setInt(4, artifact_type_id);
		} else {
			statement = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_ARTIFACT, Statement.RETURN_GENERATED_KEYS);
			statement.clearParameters();
			this.nextArtifactId++;
			statement.setLong(1, this.nextArtifactId);
			statement.setLong(2, obj_id);
			statement.setLong(3, artifact_obj_id);
			statement.setLong(4, data_source_obj_id);
			statement.setInt(5, artifact_type_id);
		}

		return statement;
	}

	/**
	 * Returns the cached prepared statement that reserves N obj_ids and N
	 * artifact_ids in a single PostgreSQL round trip. PostgreSQL only.
	 *
	 * Used by {@link Blackboard#newDataArtifacts} to pre-allocate IDs before
	 * the batched INSERTs. Keeping this accessor avoids widening the
	 * {@link PREPARED_STATEMENT} enum visibility.
	 */
	PreparedStatement getReserveArtifactIdsStatement(CaseDbConnection connection) throws SQLException {
		return connection.getPreparedStatement(PREPARED_STATEMENT.POSTGRESQL_RESERVE_ARTIFACT_IDS, Statement.NO_GENERATED_KEYS);
	}

	/**
	 * Returns the cached prepared statement that inserts into tsk_objects with
	 * an explicit obj_id. PostgreSQL only — used by the batched artifact
	 * creation path which pre-allocates obj_ids via
	 * {@link #getReserveArtifactIdsStatement}.
	 */
	PreparedStatement getInsertObjectWithIdStatement(CaseDbConnection connection) throws SQLException {
		return connection.getPreparedStatement(PREPARED_STATEMENT.POSTGRESQL_INSERT_OBJECT_WITH_ID, Statement.NO_GENERATED_KEYS);
	}

	/**
	 * Returns the cached prepared statement that inserts into
	 * blackboard_artifacts with an explicit artifact_id. Reuses the same SQL
	 * shape SQLite uses for the single-row path; explicit values are accepted
	 * on PostgreSQL BIGSERIAL columns when the IDs are pre-allocated.
	 */
	PreparedStatement getInsertArtifactStatement(CaseDbConnection connection) throws SQLException {
		return connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_ARTIFACT, Statement.NO_GENERATED_KEYS);
	}

	/**
	 * Returns the cached prepared statement that inserts a row into
	 * tsk_data_artifacts. Shared between the single-row {@code newDataArtifact}
	 * path and the batched {@link Blackboard#newDataArtifacts} path.
	 */
	PreparedStatement getInsertDataArtifactStatement(CaseDbConnection connection) throws SQLException {
		return connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_DATA_ARTIFACT, Statement.NO_GENERATED_KEYS);
	}

	/**
	 * Returns the cached prepared statement that inserts a row into
	 * tsk_analysis_results. Shared between the single-row {@code newAnalysisResult}
	 * leaf and the batched {@link Blackboard#newAnalysisResults} path.
	 */
	PreparedStatement getInsertAnalysisResultStatement(CaseDbConnection connection) throws SQLException {
		return connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_ANALYSIS_RESULT, Statement.NO_GENERATED_KEYS);
	}

	/**
	 * Returns the cached race-safe aggregate-score UPSERT prepared statement used
	 * by the batched analysis-result insert path. PostgreSQL only.
	 */
	PreparedStatement getUpsertAggregateScoreIfHigherStatement(CaseDbConnection connection) throws SQLException {
		return connection.getPreparedStatement(PREPARED_STATEMENT.UPSERT_AGGREGATE_SCORE_IF_HIGHER, Statement.NO_GENERATED_KEYS);
	}

	/**
	 * Returns the cached batched-DELETE prepared statement for analysis-result
	 * artifacts (deletes by a bigint[] of artifact_obj_ids). PostgreSQL only.
	 */
	PreparedStatement getDeleteBbArtifactsByIdsStatement(CaseDbConnection connection) throws SQLException {
		return connection.getPreparedStatement(PREPARED_STATEMENT.DELETE_BB_ARTIFACTS_BY_IDS, Statement.NO_GENERATED_KEYS);
	}

	/**
	 * Returns the cached attribute-INSERT prepared statement matching the
	 * given attribute value type. Mirrors the switch in
	 * {@link #addBlackBoardAttribute}.
	 */
	PreparedStatement getInsertAttributeStatement(CaseDbConnection connection, BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE valueType) throws SQLException, TskCoreException {
		PREPARED_STATEMENT key;
		switch (valueType) {
			case STRING:
			case JSON:
				key = PREPARED_STATEMENT.INSERT_STRING_ATTRIBUTE;
				break;
			case BYTE:
				key = PREPARED_STATEMENT.INSERT_BYTE_ATTRIBUTE;
				break;
			case INTEGER:
				key = PREPARED_STATEMENT.INSERT_INT_ATTRIBUTE;
				break;
			case LONG:
			case DATETIME:
				key = PREPARED_STATEMENT.INSERT_LONG_ATTRIBUTE;
				break;
			case DOUBLE:
				key = PREPARED_STATEMENT.INSERT_DOUBLE_ATTRIBUTE;
				break;
			default:
				throw new TskCoreException("Unrecognized attribute value type: " + valueType);
		}
		return connection.getPreparedStatement(key, Statement.NO_GENERATED_KEYS);
	}

	/**
	 * Add a new blackboard artifact with the given type.
	 *
	 * @param artifact_type_id    The type the given artifact should have.
	 * @param obj_id              The parent content id.
	 * @param artifactTypeName    The artifact type name.
	 * @param artifactDisplayName The artifact type display name.
	 * @param data_source_obj_id  The id of the artifact data source.
	 * @param connection          The CaseDBConnection.
	 *
	 * @return A new blackboard artifact.
	 *
	 * @throws TskCoreException
	 *
	 * @deprecated Use type specific methods in Blackboard.
	 */
	@Deprecated
	BlackboardArtifact newBlackboardArtifact(int artifact_type_id, long obj_id, String artifactTypeName, String artifactDisplayName, long data_source_obj_id, CaseDbConnection connection) throws TskCoreException {
		BlackboardArtifact.Type type = blackboard.getArtifactType(artifact_type_id);
		try {
			if (type.getCategory() == BlackboardArtifact.Category.ANALYSIS_RESULT) {
				return blackboard.newAnalysisResult(type, obj_id, data_source_obj_id, Score.SCORE_UNKNOWN, null, null, null, Collections.emptyList()).getAnalysisResult();
			} else {
				return blackboard.newDataArtifact(type, obj_id, data_source_obj_id, Collections.emptyList(), null);
			}
		} catch (BlackboardException ex) {
			throw new TskCoreException("Error creating a blackboard artifact", ex);
		}
	}

	/**
	 * Creates a new analysis result by inserting a row in the artifacts table
	 * and a corresponding row in the tsk_analysis_results table.
	 *
	 * @param artifactType    Analysis result artifact type.
	 * @param objId           Object id of parent.
	 * @param dataSourceObjId Data source object id, may be null.
	 * @param score           Score.
	 * @param conclusion      Conclusion, may be null or an empty string.
	 * @param configuration   Configuration used by analysis, may be null or an
	 *                        empty string.
	 * @param justification   Justification, may be null or an empty string.
	 * @param connection      Database connection to use.
	 *
	 * @return Analysis result.
	 *
	 * @throws TskCoreException
	 */
	AnalysisResult newAnalysisResult(BlackboardArtifact.Type artifactType, long objId, Long dataSourceObjId, Score score, String conclusion, String configuration, String justification, CaseDbConnection connection) throws TskCoreException {

		if (artifactType.getCategory() != BlackboardArtifact.Category.ANALYSIS_RESULT) {
			throw new TskCoreException(String.format("Artifact type (name = %s) is not of the AnalysisResult category. ", artifactType.getTypeName()));
		}

		long artifactID;
		acquireSingleUserCaseWriteLock();
		try {
			// add a row in tsk_objects
			long artifactObjId = addObject(objId, TskData.ObjectType.ARTIFACT.getObjectType(), connection);

			// add a row in blackboard_artifacts table
			PreparedStatement insertArtifactstatement;
			ResultSet resultSet = null;
			try {
				insertArtifactstatement = createInsertArtifactStatement(artifactType.getTypeID(), objId, artifactObjId, dataSourceObjId, connection);
				connection.executeUpdate(insertArtifactstatement);
				resultSet = insertArtifactstatement.getGeneratedKeys();
				resultSet.next();
				artifactID = resultSet.getLong(1); //last_insert_rowid()

				// add a row in tsk_analysis_results if any data for it is set
				if (score.getSignificance() != Score.Significance.UNKNOWN
						|| !StringUtils.isBlank(conclusion)
						|| !StringUtils.isBlank(configuration)
						|| !StringUtils.isBlank(justification)) {

					PreparedStatement analysisResultsStatement;

					analysisResultsStatement = connection.getPreparedStatement(PREPARED_STATEMENT.INSERT_ANALYSIS_RESULT);
					analysisResultsStatement.clearParameters();

					analysisResultsStatement.setLong(1, artifactObjId);
					analysisResultsStatement.setString(2, (conclusion != null) ? conclusion : "");
					analysisResultsStatement.setInt(3, score.getSignificance().getId());
					analysisResultsStatement.setInt(4, score.getPriority().getId());
					analysisResultsStatement.setString(5, (configuration != null) ? configuration : "");
					analysisResultsStatement.setString(6, (justification != null) ? justification : "");

					connection.executeUpdate(analysisResultsStatement);
				}

				return new AnalysisResult((SleuthkitCase) this, artifactID, objId, artifactObjId, dataSourceObjId, artifactType.getTypeID(),
						artifactType.getTypeName(), artifactType.getDisplayName(),
						BlackboardArtifact.ReviewStatus.UNDECIDED, true,
						score, (conclusion != null) ? conclusion : "",
						(configuration != null) ? configuration : "", (justification != null) ? justification : "");

			} finally {
				closeResultSet(resultSet);
			}

		} catch (SQLException ex) {
			throw new TskCoreException("Error creating a analysis result", ex);
		} finally {
			releaseSingleUserCaseWriteLock();
		}
	}

}

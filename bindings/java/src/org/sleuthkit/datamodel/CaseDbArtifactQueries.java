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
import java.util.ArrayList;
import java.util.List;
import org.sleuthkit.datamodel.BlackboardArtifact.Category;
import org.sleuthkit.datamodel.BlackboardAttribute.ATTRIBUTE_TYPE;

/**
 * Part of the methods of a case database: CaseDbArtifactQueries.
 *
 * This is one layer of the implementation of {@link SleuthkitCase}, which extends the chain of layers.
 * The members are those of that class, unchanged.
 */
abstract class CaseDbArtifactQueries extends CaseDbDataSources {

	/**
	 * Get all blackboard artifacts of a given type. Does not included rejected
	 * artifacts.
	 *
	 * @param artifactTypeID artifact type id (must exist in database)
	 *
	 * @return list of blackboard artifacts.
	 *
	 * @throws TskCoreException
	 *
	 * @deprecated Use Blackboard.getArtifacts with the desired type(s) and data source(s) as arguments instead.
	 */
	@Deprecated
	public ArrayList<BlackboardArtifact> getBlackboardArtifacts(int artifactTypeID) throws TskCoreException {
		ArrayList<BlackboardArtifact> artifacts = new ArrayList<>();
		artifacts.addAll(blackboard.getArtifactsByType(blackboard.getArtifactType(artifactTypeID)));
		return artifacts;
	}

	/**
	 * Get a count of blackboard artifacts for a given content. Does not include
	 * rejected artifacts.
	 *
	 * @param objId Id of the content.
	 *
	 * @return The artifacts count for the content.
	 *
	 * @throws TskCoreException
	 */
	public long getBlackboardArtifactsCount(long objId) throws TskCoreException {
		CaseDbConnection connection = null;
		ResultSet rs = null;
		acquireSingleUserCaseReadLock();
		try {
			connection = connections.getConnection();

			// SELECT COUNT(*) AS count FROM blackboard_artifacts WHERE obj_id = ?
			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.COUNT_ARTIFACTS_FROM_SOURCE);
			statement.clearParameters();
			statement.setLong(1, objId);
			rs = connection.executeQuery(statement);
			long count = 0;
			if (rs.next()) {
				count = rs.getLong("count");
			}
			return count;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting number of blackboard artifacts by content", ex);
		} finally {
			closeResultSet(rs);
			closeConnection(connection);
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Get a count of artifacts of a given type. Does not include rejected
	 * artifacts.
	 *
	 * @param artifactTypeID Id of the artifact type.
	 *
	 * @return The artifacts count for the type.
	 *
	 * @throws TskCoreException
	 */
	public long getBlackboardArtifactsTypeCount(int artifactTypeID) throws TskCoreException {
		CaseDbConnection connection = null;
		ResultSet rs = null;
		acquireSingleUserCaseReadLock();
		try {
			connection = connections.getConnection();

			// SELECT COUNT(*) AS count FROM blackboard_artifacts WHERE artifact_type_id = ?
			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.COUNT_ARTIFACTS_OF_TYPE);
			statement.clearParameters();
			statement.setInt(1, artifactTypeID);
			rs = connection.executeQuery(statement);
			long count = 0;
			if (rs.next()) {
				count = rs.getLong("count");
			}
			return count;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting number of blackboard artifacts by type", ex);
		} finally {
			closeResultSet(rs);
			closeConnection(connection);
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Get a count of artifacts of a given type for the given data source. Does
	 * not include rejected artifacts.
	 *
	 * @param artifactTypeID Id of the artifact type.
	 * @param dataSourceID
	 *
	 * @return The artifacts count for the type.
	 *
	 * @throws TskCoreException
	 */
	public long getBlackboardArtifactsTypeCount(int artifactTypeID, long dataSourceID) throws TskCoreException {
		CaseDbConnection connection = null;
		ResultSet rs = null;
		acquireSingleUserCaseReadLock();
		try {
			connection = connections.getConnection();

			// SELECT COUNT(*) AS count FROM blackboard_artifacts WHERE artifact_type_id = ?
			PreparedStatement statement = connection.getPreparedStatement(PREPARED_STATEMENT.COUNT_ARTIFACTS_OF_TYPE_BY_DATA_SOURCE);
			statement.clearParameters();
			statement.setInt(2, artifactTypeID);
			statement.setLong(1, dataSourceID);
			rs = connection.executeQuery(statement);
			long count = 0;
			if (rs.next()) {
				count = rs.getLong("count");
			}
			return count;
		} catch (SQLException ex) {
			throw new TskCoreException(String.format("Error getting number of blackboard artifacts by type (%d) and data source (%d)", artifactTypeID, dataSourceID), ex);
		} finally {
			closeResultSet(rs);
			closeConnection(connection);
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Get all blackboard artifacts that have an attribute of the given type and
	 * String value. Does not included rejected artifacts.
	 *
	 * @param attrType attribute of this attribute type to look for in the
	 *                 artifacts
	 * @param value    value of the attribute of the attrType type to look for
	 *
	 * @return a list of blackboard artifacts with such an attribute
	 *
	 * @throws TskCoreException exception thrown if a critical error occurred
	 *                          within tsk core and artifacts could not be
	 *                          queried
	 *
	 * @deprecated Do not use.
	 */
	@Deprecated
	public List<BlackboardArtifact> getBlackboardArtifacts(BlackboardAttribute.ATTRIBUTE_TYPE attrType, String value) throws TskCoreException {
		acquireSingleUserCaseReadLock();
		try (CaseDbConnection connection = connections.getConnection(); Statement statement = connection.createStatement();
				ResultSet resultSet = connection.executeQuery(statement, "SELECT DISTINCT arts.artifact_id AS artifact_id, " //NON-NLS
						+ "arts.obj_id AS obj_id, arts.artifact_obj_id AS artifact_obj_id, arts.data_source_obj_id AS data_source_obj_id, arts.artifact_type_id AS artifact_type_id, "
						+ "types.type_name AS type_name, types.display_name AS display_name, "//NON-NLS
						+ " arts.review_status_id AS review_status_id " //NON-NLS
						+ "FROM blackboard_artifacts AS arts, blackboard_attributes AS attrs, blackboard_artifact_types AS types " //NON-NLS
						+ "WHERE arts.artifact_id = attrs.artifact_id " //NON-NLS
						+ " AND attrs.attribute_type_id = " + attrType.getTypeID() //NON-NLS
						+ " AND attrs.value_text = '" + value + "'"
						+ " AND types.artifact_type_id=arts.artifact_type_id"
						+ " AND arts.review_status_id !=" + BlackboardArtifact.ReviewStatus.REJECTED.getID());) {	 //NON-NLS

			List<Long> analysisArtifactObjIds = new ArrayList<>();
			List<Long> dataArtifactObjIds = new ArrayList<>();
			while (resultSet.next()) {
				BlackboardArtifact.Type type = blackboard.getArtifactType(resultSet.getInt("artifact_type_id"));
				if (type.getCategory() == BlackboardArtifact.Category.ANALYSIS_RESULT) {
					analysisArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				} else {
					dataArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				}
			}

			ArrayList<BlackboardArtifact> artifacts = new ArrayList<>();
			if (!analysisArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.ANALYSIS_RESULT, "artifacts.artifact_obj_id", analysisArtifactObjIds, connection));
			}

			if (!dataArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.DATA_ARTIFACT, "artifacts.artifact_obj_id", dataArtifactObjIds, connection));
			}
			return artifacts;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting blackboard artifacts by attribute", ex);
		} finally {
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Get all blackboard artifacts that have an attribute of the given type and
	 * String value. Does not included rejected artifacts.
	 *
	 * @param attrType   attribute of this attribute type to look for in the
	 *                   artifacts
	 * @param subString  value substring of the string attribute of the attrType
	 *                   type to look for
	 * @param startsWith if true, the artifact attribute string should start
	 *                   with the substring, if false, it should just contain it
	 *
	 * @return a list of blackboard artifacts with such an attribute
	 *
	 * @throws TskCoreException exception thrown if a critical error occurred
	 *                          within tsk core and artifacts could not be
	 *                          queried
	 * @deprecated Do not use.
	 */
	@Deprecated
	public List<BlackboardArtifact> getBlackboardArtifacts(BlackboardAttribute.ATTRIBUTE_TYPE attrType, String subString, boolean startsWith) throws TskCoreException {
		String valSubStr = "%" + subString; //NON-NLS
		if (startsWith == false) {
			valSubStr += "%"; //NON-NLS
		}

		acquireSingleUserCaseReadLock();
		try (CaseDbConnection connection = connections.getConnection(); Statement statement = connection.createStatement();
				ResultSet resultSet = connection.executeQuery(statement, "SELECT DISTINCT arts.artifact_id AS artifact_id, " //NON-NLS
						+ " arts.obj_id AS obj_id, arts.artifact_obj_id AS artifact_obj_id, arts.data_source_obj_id AS data_source_obj_id, arts.artifact_type_id AS artifact_type_id, " //NON-NLS
						+ " types.type_name AS type_name, types.display_name AS display_name, " //NON-NLS
						+ " arts.review_status_id AS review_status_id " //NON-NLS
						+ " FROM blackboard_artifacts AS arts, blackboard_attributes AS attrs, blackboard_artifact_types AS types " //NON-NLS
						+ " WHERE arts.artifact_id = attrs.artifact_id " //NON-NLS
						+ " AND attrs.attribute_type_id = " + attrType.getTypeID() //NON-NLS
						+ " AND LOWER(attrs.value_text) LIKE LOWER('" + valSubStr + "')"
						+ " AND types.artifact_type_id=arts.artifact_type_id "
						+ " AND arts.review_status_id !=" + BlackboardArtifact.ReviewStatus.REJECTED.getID());) {
			List<Long> analysisArtifactObjIds = new ArrayList<>();
			List<Long> dataArtifactObjIds = new ArrayList<>();
			while (resultSet.next()) {
				BlackboardArtifact.Type type = blackboard.getArtifactType(resultSet.getInt("artifact_type_id"));
				if (type.getCategory() == BlackboardArtifact.Category.ANALYSIS_RESULT) {
					analysisArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				} else {
					dataArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				}
			}

			ArrayList<BlackboardArtifact> artifacts = new ArrayList<>();
			if (!analysisArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.ANALYSIS_RESULT, "artifacts.artifact_obj_id", analysisArtifactObjIds, connection));
			}

			if (!dataArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.DATA_ARTIFACT, "artifacts.artifact_obj_id", dataArtifactObjIds, connection));
			}
			return artifacts;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting blackboard artifacts by attribute. " + ex.getMessage(), ex);
		} finally {
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Get all blackboard artifacts that have an attribute of the given type and
	 * integer value. Does not included rejected artifacts.
	 *
	 * @param attrType attribute of this attribute type to look for in the
	 *                 artifacts
	 * @param value    value of the attribute of the attrType type to look for
	 *
	 * @return a list of blackboard artifacts with such an attribute
	 *
	 * @throws TskCoreException exception thrown if a critical error occurred
	 *                          within tsk core and artifacts could not be
	 *                          queried
	 * @deprecated Do not use.
	 */
	@Deprecated
	public List<BlackboardArtifact> getBlackboardArtifacts(BlackboardAttribute.ATTRIBUTE_TYPE attrType, int value) throws TskCoreException {
		acquireSingleUserCaseReadLock();
		try (CaseDbConnection connection = connections.getConnection(); Statement statement = connection.createStatement();
				ResultSet resultSet = connection.executeQuery(statement, "SELECT DISTINCT arts.artifact_id AS artifact_id, " //NON-NLS
						+ " arts.obj_id AS obj_id, arts.artifact_obj_id AS artifact_obj_id, arts.data_source_obj_id AS data_source_obj_id, arts.artifact_type_id AS artifact_type_id, "
						+ " types.type_name AS type_name, types.display_name AS display_name, "
						+ " arts.review_status_id AS review_status_id  "//NON-NLS
						+ " FROM blackboard_artifacts AS arts, blackboard_attributes AS attrs, blackboard_artifact_types AS types " //NON-NLS
						+ "WHERE arts.artifact_id = attrs.artifact_id " //NON-NLS
						+ " AND attrs.attribute_type_id = " + attrType.getTypeID() //NON-NLS
						+ " AND attrs.value_int32 = " + value //NON-NLS
						+ " AND types.artifact_type_id=arts.artifact_type_id "
						+ " AND arts.review_status_id !=" + BlackboardArtifact.ReviewStatus.REJECTED.getID());) {
			List<Long> analysisArtifactObjIds = new ArrayList<>();
			List<Long> dataArtifactObjIds = new ArrayList<>();
			while (resultSet.next()) {
				BlackboardArtifact.Type type = blackboard.getArtifactType(resultSet.getInt("artifact_type_id"));
				if (type.getCategory() == BlackboardArtifact.Category.ANALYSIS_RESULT) {
					analysisArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				} else {
					dataArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				}
			}

			ArrayList<BlackboardArtifact> artifacts = new ArrayList<>();
			if (!analysisArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.ANALYSIS_RESULT, "artifacts.artifact_obj_id", analysisArtifactObjIds, connection));
			}

			if (!dataArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.DATA_ARTIFACT, "artifacts.artifact_obj_id", dataArtifactObjIds, connection));
			}
			return artifacts;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting blackboard artifacts by attribute", ex);
		} finally {
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Get all blackboard artifacts that have an attribute of the given type and
	 * long value. Does not included rejected artifacts.
	 *
	 * @param attrType attribute of this attribute type to look for in the
	 *                 artifacts
	 * @param value    value of the attribute of the attrType type to look for
	 *
	 * @return a list of blackboard artifacts with such an attribute
	 *
	 * @throws TskCoreException exception thrown if a critical error occurred
	 *                          within tsk core and artifacts could not be
	 *                          queried
	 *
	 * @deprecated Do not use.
	 */
	@Deprecated
	public List<BlackboardArtifact> getBlackboardArtifacts(BlackboardAttribute.ATTRIBUTE_TYPE attrType, long value) throws TskCoreException {
		acquireSingleUserCaseReadLock();
		try (CaseDbConnection connection = connections.getConnection(); Statement statement = connection.createStatement();
				ResultSet resultSet = connection.executeQuery(statement, "SELECT DISTINCT arts.artifact_id AS artifact_id, " //NON-NLS
						+ " arts.obj_id AS obj_id, arts.artifact_obj_id AS artifact_obj_id, arts.data_source_obj_id AS data_source_obj_id, arts.artifact_type_id AS artifact_type_id, "
						+ " types.type_name AS type_name, types.display_name AS display_name, "
						+ " arts.review_status_id AS review_status_id "//NON-NLS
						+ " FROM blackboard_artifacts AS arts, blackboard_attributes AS attrs, blackboard_artifact_types AS types " //NON-NLS
						+ " WHERE arts.artifact_id = attrs.artifact_id " //NON-NLS
						+ " AND attrs.attribute_type_id = " + attrType.getTypeID() //NON-NLS
						+ " AND attrs.value_int64 = " + value //NON-NLS
						+ " AND types.artifact_type_id=arts.artifact_type_id "
						+ " AND arts.review_status_id !=" + BlackboardArtifact.ReviewStatus.REJECTED.getID());) {
			List<Long> analysisArtifactObjIds = new ArrayList<>();
			List<Long> dataArtifactObjIds = new ArrayList<>();
			while (resultSet.next()) {
				BlackboardArtifact.Type type = blackboard.getArtifactType(resultSet.getInt("artifact_type_id"));
				if (type.getCategory() == BlackboardArtifact.Category.ANALYSIS_RESULT) {
					analysisArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				} else {
					dataArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				}
			}

			ArrayList<BlackboardArtifact> artifacts = new ArrayList<>();
			if (!analysisArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.ANALYSIS_RESULT, "artifacts.artifact_obj_id", analysisArtifactObjIds, connection));
			}

			if (!dataArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.DATA_ARTIFACT, "artifacts.artifact_obj_id", dataArtifactObjIds, connection));
			}
			return artifacts;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting blackboard artifacts by attribute. " + ex.getMessage(), ex);
		} finally {
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Get all blackboard artifacts that have an attribute of the given type and
	 * double value. Does not included rejected artifacts.
	 *
	 * @param attrType attribute of this attribute type to look for in the
	 *                 artifacts
	 * @param value    value of the attribute of the attrType type to look for
	 *
	 * @return a list of blackboard artifacts with such an attribute
	 *
	 * @throws TskCoreException exception thrown if a critical error occurred
	 *                          within tsk core and artifacts could not be
	 *                          queried
	 *
	 * @deprecated Do not use.
	 */
	@Deprecated
	public List<BlackboardArtifact> getBlackboardArtifacts(BlackboardAttribute.ATTRIBUTE_TYPE attrType, double value) throws TskCoreException {
		acquireSingleUserCaseReadLock();
		try (CaseDbConnection connection = connections.getConnection(); Statement statement = connection.createStatement();
				ResultSet resultSet = connection.executeQuery(statement, "SELECT DISTINCT arts.artifact_id AS artifact_id, " //NON-NLS
						+ " arts.obj_id AS obj_id, arts.artifact_obj_id AS artifact_obj_id, arts.data_source_obj_id AS data_source_obj_id, arts.artifact_type_id AS artifact_type_id, "
						+ " types.type_name AS type_name, types.display_name AS display_name, "
						+ " arts.review_status_id AS review_status_id "//NON-NLS
						+ " FROM blackboard_artifacts AS arts, blackboard_attributes AS attrs, blackboard_artifact_types AS types " //NON-NLS
						+ " WHERE arts.artifact_id = attrs.artifact_id " //NON-NLS
						+ " AND attrs.attribute_type_id = " + attrType.getTypeID() //NON-NLS
						+ " AND attrs.value_double = " + value //NON-NLS
						+ " AND types.artifact_type_id=arts.artifact_type_id "
						+ " AND arts.review_status_id !=" + BlackboardArtifact.ReviewStatus.REJECTED.getID());) {
			List<Long> analysisArtifactObjIds = new ArrayList<>();
			List<Long> dataArtifactObjIds = new ArrayList<>();
			while (resultSet.next()) {
				BlackboardArtifact.Type type = blackboard.getArtifactType(resultSet.getInt("artifact_type_id"));
				if (type.getCategory() == BlackboardArtifact.Category.ANALYSIS_RESULT) {
					analysisArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				} else {
					dataArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				}
			}

			ArrayList<BlackboardArtifact> artifacts = new ArrayList<>();
			if (!analysisArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.ANALYSIS_RESULT, "artifacts.artifact_obj_id", analysisArtifactObjIds, connection));
			}

			if (!dataArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.DATA_ARTIFACT, "artifacts.artifact_obj_id", dataArtifactObjIds, connection));
			}
			return artifacts;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting blackboard artifacts by attribute", ex);
		} finally {
			releaseSingleUserCaseReadLock();
		}
	}

	/**
	 * Get all blackboard artifacts that have an attribute of the given type and
	 * byte value. Does not include rejected artifacts.
	 *
	 * @param attrType attribute of this attribute type to look for in the
	 *                 artifacts
	 * @param value    value of the attribute of the attrType type to look for
	 *
	 * @return a list of blackboard artifacts with such an attribute
	 *
	 * @throws TskCoreException exception thrown if a critical error occurred
	 *                          within tsk core and artifacts could not be
	 *                          queried
	 *
	 * @deprecated Do not use.
	 */
	@Deprecated
	public List<BlackboardArtifact> getBlackboardArtifacts(BlackboardAttribute.ATTRIBUTE_TYPE attrType, byte value) throws TskCoreException {

		acquireSingleUserCaseReadLock();
		try (CaseDbConnection connection = connections.getConnection(); Statement statement = connection.createStatement();
				ResultSet resultSet = connection.executeQuery(statement, "SELECT DISTINCT arts.artifact_id AS artifact_id, " //NON-NLS
						+ " arts.obj_id AS obj_id, arts.artifact_obj_id AS artifact_obj_id, arts.data_source_obj_id AS data_source_obj_id, arts.artifact_type_id AS artifact_type_id, "
						+ " types.type_name AS type_name, types.display_name AS display_name, "
						+ " arts.review_status_id AS review_status_id "//NON-NLS
						+ " FROM blackboard_artifacts AS arts, blackboard_attributes AS attrs, blackboard_artifact_types AS types " //NON-NLS
						+ " WHERE arts.artifact_id = attrs.artifact_id " //NON-NLS
						+ " AND attrs.attribute_type_id = " + attrType.getTypeID() //NON-NLS
						+ " AND attrs.value_byte = " + value //NON-NLS
						+ " AND types.artifact_type_id=arts.artifact_type_id "
						+ " AND arts.review_status_id !=" + BlackboardArtifact.ReviewStatus.REJECTED.getID());) {
			List<Long> analysisArtifactObjIds = new ArrayList<>();
			List<Long> dataArtifactObjIds = new ArrayList<>();
			while (resultSet.next()) {
				BlackboardArtifact.Type type = blackboard.getArtifactType(resultSet.getInt("artifact_type_id"));
				if (type.getCategory() == BlackboardArtifact.Category.ANALYSIS_RESULT) {
					analysisArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				} else {
					dataArtifactObjIds.add(resultSet.getLong("artifact_obj_id"));
				}
			}

			ArrayList<BlackboardArtifact> artifacts = new ArrayList<>();
			if (!analysisArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.ANALYSIS_RESULT, "artifacts.artifact_obj_id", analysisArtifactObjIds, connection));
			}

			if (!dataArtifactObjIds.isEmpty()) {
				artifacts.addAll(getArtifactsForValues(BlackboardArtifact.Category.DATA_ARTIFACT, "artifacts.artifact_obj_id", dataArtifactObjIds, connection));
			}
			return artifacts;
		} catch (SQLException ex) {
			throw new TskCoreException("Error getting blackboard artifacts by attribute", ex);
		} finally {
			releaseSingleUserCaseReadLock();
		}
	}

}

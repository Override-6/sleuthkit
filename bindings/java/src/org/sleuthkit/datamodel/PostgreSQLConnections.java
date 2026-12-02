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

import com.mchange.v2.c3p0.ComboPooledDataSource;
import java.beans.PropertyVetoException;
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;

/**
 * Handles the initial setup of PostgreSQL database connections, as well as
 * overriding getPooledConnection()
 */
final class PostgreSQLConnections extends ConnectionPool {

	PostgreSQLConnections(CaseDbConnectionInfo info, String dbName) throws PropertyVetoException, UnsupportedEncodingException {
		
		ComboPooledDataSource comboPooledDataSource = new ComboPooledDataSource();
		comboPooledDataSource.setDriverClass("org.postgresql.Driver"); //loads the jdbc driver
		
		String connectionURL = "jdbc:postgresql://" + info.getHost() + ":" + Integer.valueOf(info.getPort()) + "/"
				+ URLEncoder.encode(dbName, StandardCharsets.UTF_8.toString());
		if (info.isSslEnabled()) {
			if (info.isSslVerify()) {
				if (info.getCustomSslValidationClassName().isBlank()) {
					connectionURL += CaseDatabaseFactory.SSL_VERIFY_DEFAULT_URL;
				} else {
					// use custom SSL certificate validation class
					connectionURL += CaseDatabaseFactory.getCustomPostrgesSslVerificationUrl(info.getCustomSslValidationClassName());
				}
			} else {
				connectionURL += CaseDatabaseFactory.SSL_NONVERIFY_URL;
			}
			// SSL constants already lead with "?ssl=true&..." — append with &.
			connectionURL += "&reWriteBatchedInserts=true";
		} else {
			connectionURL += "?reWriteBatchedInserts=true";
		}
		comboPooledDataSource.setJdbcUrl(connectionURL);
		comboPooledDataSource.setUser(info.getUserName());
		comboPooledDataSource.setPassword(info.getPassword());
		comboPooledDataSource.setAcquireIncrement(2);
		comboPooledDataSource.setInitialPoolSize(5);
		comboPooledDataSource.setMinPoolSize(5);
		/*
		 * NOTE: max pool size and max statements are related. If you
		 * increase max pool size, then also increase statements.
		 */
		comboPooledDataSource.setMaxPoolSize(20);
		comboPooledDataSource.setMaxStatements(200);
		comboPooledDataSource.setMaxStatementsPerConnection(20);
		setPooledDataSource(comboPooledDataSource);
	}

	@Override
	public CaseDbConnection getPooledConnection() throws SQLException {
		return new PostgreSQLConnection(getPooledDataSource().getConnection());
	}
}

/*
 * This Source Code Form is subject to the terms of the Mozilla Public License,
 * v. 2.0. If a copy of the MPL was not distributed with this file, You can
 * obtain one at http://mozilla.org/MPL/2.0/. OpenMRS is also distributed under
 * the terms of the Healthcare Disclaimer located at http://openmrs.org/license.
 *
 * Copyright (C) OpenMRS Inc. OpenMRS is a registered trademark and the OpenMRS
 * graphic logo is a trademark of OpenMRS Inc.
 */
package org.openmrs.contrib.keycloak.smart.auth.provider;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Collections;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.ClientModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Tests how the patient-selection authenticator behaves when its execution has no configuration.
 */
public class SmartLaunchAuthenticatorConfigTest {

	/**
	 * An execution added to a flow without saving a configuration has a null config, which must leave
	 * the launch to the next authenticator rather than fail the login.
	 */
	@Test
	public void authenticate_shouldReportAttemptedWhenTheExecutionHasNoConfig() {
		AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
		AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
		ClientModel client = mock(ClientModel.class);
		when(context.getAuthenticationSession()).thenReturn(authSession);
		when(context.getAuthenticatorConfig()).thenReturn(null);
		when(authSession.getClientNote(OIDCLoginProtocol.SCOPE_PARAM)).thenReturn("openid launch/patient");
		when(authSession.getClient()).thenReturn(client);
		when(client.getClientScopes(true)).thenReturn(Collections.emptyMap());

		new SmartLaunchAuthenticator().authenticate(context);

		verify(context).attempted();
		verify(context, never()).success();
		verify(context, never()).challenge(any());
		verify(authSession, never()).setAuthNote(anyString(), anyString());
	}
}

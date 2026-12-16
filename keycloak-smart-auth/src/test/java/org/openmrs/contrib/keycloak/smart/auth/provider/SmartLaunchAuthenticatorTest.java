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
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.common.util.Base64;
import org.keycloak.common.util.Time;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.JavaAlgorithm;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.MacSignatureSignerContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Tests the patient-selection authenticator's handling of a missing configuration and of the token
 * OpenMRS returns after a patient is chosen.
 */
public class SmartLaunchAuthenticatorTest {

	private static final String SECRET = "c21hcnQtbGF1bmNoLXNlY3JldA==";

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

	/** The token travels in a query string, so an expired one must not be replayable. */
	@Test
	public void action_shouldRefuseAnExpiredToken() throws Exception {
		AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
		AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
		RealmModel realm = mock(RealmModel.class);
		UriInfo uriInfo = mock(UriInfo.class);
		LoginFormsProvider forms = mock(LoginFormsProvider.class);
		MultivaluedMap<String, String> query = new MultivaluedHashMap<>();
		query.putSingle(SmartLaunchAuthenticator.QUERY_PARAM_APP_TOKEN, expiredToken());

		AuthenticatorConfigModel config = new AuthenticatorConfigModel();
		Map<String, String> values = new HashMap<>();
		values.put(SmartLaunchAuthenticatorFactory.CONFIG_EXTERNAL_SMART_LAUNCH_SECRET_KEY, SECRET);
		config.setConfig(values);

		when(context.getAuthenticationSession()).thenReturn(authSession);
		when(context.getRealm()).thenReturn(realm);
		when(context.getUriInfo()).thenReturn(uriInfo);
		when(context.getAuthenticatorConfig()).thenReturn(config);
		when(context.form()).thenReturn(forms);
		when(forms.setError(anyString())).thenReturn(forms);
		when(forms.createErrorPage(any())).thenReturn(mock(Response.class));
		when(realm.getName()).thenReturn("openmrs");
		when(uriInfo.getQueryParameters()).thenReturn(query);
		when(authSession.getAuthNote(SmartLaunchAuthenticator.SMART_PATIENT_SELECTION)).thenReturn("true");

		new SmartLaunchAuthenticator().action(context);

		verify(context).failure(eq(AuthenticationFlowError.INTERNAL_ERROR), any());
		verify(context, never()).success();
		verify(authSession, never()).setUserSessionNote(anyString(), anyString());
	}

	private static String expiredToken() throws Exception {
		JsonWebToken token = new JsonWebToken();
		token.subject("jdoe");
		token.exp((long) Time.currentTime() - 60);
		token.setOtherClaims("patient", "6a1b2c3d-0000-4444-8888-abcdefabcdef");

		KeyWrapper key = new KeyWrapper();
		key.setAlgorithm(Algorithm.HS256);
		key.setSecretKey(new SecretKeySpec(Base64.decode(SECRET), JavaAlgorithm.HS256));
		return new JWSBuilder().type("JWT").jsonContent(token).sign(new MacSignatureSignerContext(key));
	}
}

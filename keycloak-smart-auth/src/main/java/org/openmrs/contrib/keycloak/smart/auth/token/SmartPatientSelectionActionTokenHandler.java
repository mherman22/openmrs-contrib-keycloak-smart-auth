/*
 * This Source Code Form is subject to the terms of the Mozilla Public License,
 * v. 2.0. If a copy of the MPL was not distributed with this file, You can
 * obtain one at http://mozilla.org/MPL/2.0/. OpenMRS is also distributed under
 * the terms of the Healthcare Disclaimer located at http://openmrs.org/license.
 *
 * Copyright (C) OpenMRS Inc. OpenMRS is a registered trademark and the OpenMRS
 * graphic logo is a trademark of OpenMRS Inc.
 */
package org.openmrs.contrib.keycloak.smart.auth.token;

import static org.keycloak.services.resources.LoginActionsService.AUTHENTICATE_PATH;

import jakarta.ws.rs.core.Response;

import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authentication.actiontoken.AbstractActionTokenHandler;
import org.keycloak.authentication.actiontoken.ActionTokenContext;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.services.messages.Messages;
import org.openmrs.contrib.keycloak.smart.auth.provider.SmartLaunchAuthenticator;

/**
 * Handles the action token a standalone launch issues before sending the clinician to choose a
 * patient. When OpenMRS sends the browser back with it, the handler marks the authentication session
 * as returning from patient selection and resumes the realm's browser flow, so
 * {@link SmartLaunchAuthenticator} reads the chosen context.
 */
public class SmartPatientSelectionActionTokenHandler extends AbstractActionTokenHandler<SmartPatientSelectionActionToken> {

	public SmartPatientSelectionActionTokenHandler() {
		super(
				SmartPatientSelectionActionToken.TOKEN_TYPE,
				SmartPatientSelectionActionToken.class,
				Messages.INVALID_REQUEST,
				EventType.EXECUTE_ACTION_TOKEN,
				Errors.INVALID_REQUEST
		);
	}

	@Override
	public Response handleToken(SmartPatientSelectionActionToken token,
			ActionTokenContext<SmartPatientSelectionActionToken> tokenContext) {
		tokenContext.getAuthenticationSession().setAuthNote(SmartLaunchAuthenticator.SMART_PATIENT_SELECTION, "true");
		return tokenContext.processFlow(true, AUTHENTICATE_PATH, tokenContext.getRealm().getBrowserFlow(), null,
				new AuthenticationProcessor());
	}
}

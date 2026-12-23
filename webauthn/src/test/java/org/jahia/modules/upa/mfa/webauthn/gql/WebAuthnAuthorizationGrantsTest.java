package org.jahia.modules.upa.mfa.webauthn.gql;

import org.junit.Test;

import java.io.InputStream;
import java.util.Scanner;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * The shipped API authorization must grant the root query field. Without it, only privileged users
 * can call it under Jahia's default security profile, and a signed-in user cannot read their own
 * status. The Cypress stack runs with the {@code open} profile, which hides the omission.
 */
public class WebAuthnAuthorizationGrantsTest {

    private static final String GRANTS =
            "/META-INF/configurations/org.jahia.bundles.api.authorization-mfa-factors-webauthn.yml";

    @Test
    public void rootQueryField_isGranted() throws Exception {
        try (InputStream in = getClass().getResourceAsStream(GRANTS)) {
            assertNotNull(GRANTS, in);
            String yaml = new Scanner(in, "UTF-8").useDelimiter("\\A").next();
            assertTrue(yaml.contains("- api: \"graphql.Query.mfaWebauthn\""));
        }
    }
}

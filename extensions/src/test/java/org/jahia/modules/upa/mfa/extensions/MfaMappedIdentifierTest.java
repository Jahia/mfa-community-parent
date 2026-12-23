package org.jahia.modules.upa.mfa.extensions;

import org.jahia.modules.external.ExternalProviderInitializerService;
import org.jahia.modules.external.id.MappingServices;
import org.junit.Test;

import javax.jcr.RepositoryException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

/** The call to the mapping service goes through its public interface, with the arguments in order. */
public class MfaMappedIdentifierTest {

    @Test
    public void passesTheExternalPathFirstAndTheProviderKeySecond() throws Exception {
        assertEquals("external=/ab/cd/ef/carol provider=ldap.lab.users",
                MfaUserNodeCheck.mappedIdentifier(MappingServices.echoing(), "ldap.lab.users", "/ab/cd/ef/carol"));
    }

    @Test
    public void refusesAServiceThatDoesNotImplementTheInterface() {
        try {
            MfaUserNodeCheck.mappedIdentifier(new Object(), "ldap.lab.users", "/ab/cd/ef/carol");
            fail("read a service of another type");
        } catch (RepositoryException expected) {
            // the caller decides nothing
        }
    }

    @Test
    public void givesBackTheRepositoryErrorOfTheService() {
        ExternalProviderInitializerService failing = (externalId, providerKey) -> {
            throw new RepositoryException("database down");
        };
        try {
            MfaUserNodeCheck.mappedIdentifier(failing, "ldap.lab.users", "/ab/cd/ef/carol");
            fail("decided without the mapping");
        } catch (RepositoryException expected) {
            assertEquals("database down", expected.getMessage());
        }
    }
}

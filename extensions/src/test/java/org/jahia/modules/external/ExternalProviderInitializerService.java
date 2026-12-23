package org.jahia.modules.external;

import javax.jcr.RepositoryException;

/** The public interface of the external-provider module, with the one method that the factors call. */
public interface ExternalProviderInitializerService {
    String getInternalIdentifier(String externalId, String providerKey) throws RepositoryException;
}

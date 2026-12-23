package org.jahia.modules.external.id;

import org.jahia.modules.external.ExternalProviderInitializerService;

/** Gives an implementation of the mapping service whose class is not public, as another bundle can. */
public final class MappingServices {

    private MappingServices() {
    }

    public static ExternalProviderInitializerService echoing() {
        return new Echo();
    }

    static final class Echo implements ExternalProviderInitializerService {
        @Override
        public String getInternalIdentifier(String externalId, String providerKey) {
            return "external=" + externalId + " provider=" + providerKey;
        }
    }
}

package org.jahia.modules.upa.mfa.webauthn;

import org.jahia.modules.upa.mfa.extensions.MfaRecordMaintenance;
import org.jahia.services.content.DefaultEventListener;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.annotations.Reference;

import java.util.Map;

/**
 * Runs the background work on the record tree of the factor ({@link MfaRecordMaintenance}): the
 * copy of the state on user nodes, the removal of that state when the configuration asks for it,
 * and the removal of the records of removed local users.
 */
@Component(immediate = true, configurationPid = "org.jahia.modules.mfa.extensions")
public class WebAuthnRecordUpkeep {

    private JahiaUserManagerService userManagerService;
    private MfaRecordMaintenance maintenance;
    private ServiceRegistration<DefaultEventListener> listener;

    @Reference
    public void setUserManagerService(JahiaUserManagerService userManagerService) {
        this.userManagerService = userManagerService;
    }

    @Activate
    public void activate(BundleContext context, Map<String, Object> properties) {
        maintenance = new MfaRecordMaintenance(WebAuthnRecords.tree(userManagerService), "webauthn");
        listener = context.registerService(DefaultEventListener.class, maintenance.removalListener(WebAuthnRecordUpkeep.class), null);
        maintenance.start(properties);
    }

    @Modified
    public void modified(Map<String, Object> properties) {
        maintenance.update(properties);
    }

    @Deactivate
    public void deactivate() {
        if (listener != null) {
            listener.unregister();
            listener = null;
        }
        if (maintenance != null) {
            maintenance.stop();
            maintenance = null;
        }
    }
}

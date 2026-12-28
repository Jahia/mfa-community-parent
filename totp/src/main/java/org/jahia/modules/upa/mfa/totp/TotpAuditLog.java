package org.jahia.modules.upa.mfa.totp;

import org.jahia.modules.upa.mfa.extensions.MfaAuditLogBase;
import org.jahia.modules.upa.mfa.extensions.MfaSecurityEvents;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.osgi.service.component.annotations.ReferencePolicyOption;

import java.util.Map;

/**
 * The event log of the TOTP factor (enroll, confirm, verify, disable, regenerate, administrator
 * reset, lockout). Events are {@code upaTotp:auditEvent} nodes in the dated tree
 * {@code /settings/mfaTotpEvents}, written by a system session, and read back (newest first, by
 * site) for the reporting UI. The upkeep of {@link MfaAuditLogBase} moves the events that release
 * 0.4 wrote to {@code /settings/mfaTotpAuditLog} into the tree, and removes the events older than
 * {@code eventRetentionDays}.
 * <p>
 * The recording, the reading, the 500-row cap and the upkeep live in the shared
 * {@link MfaAuditLogBase}; this subclass only supplies the distinct {@code upaTotp:} namespace.
 * Recording is best-effort: a failure is logged but never breaks the operation that it records.
 * Codes and secrets are never written to an event.
 */
@Component(service = TotpAuditLog.class, immediate = true, configurationPid = "org.jahia.modules.mfa.extensions")
public class TotpAuditLog extends MfaAuditLogBase {

    private static final String LOG_PATH = "/settings/mfaTotpAuditLog";
    private static final String LOG_NODE_NAME = "mfaTotpAuditLog";
    private static final String NT_LOG = "upaTotp:auditLog";
    private static final String NT_EVENT = "upaTotp:auditEvent";
    private static final String EVENT_ROOT_NAME = "mfaTotpEvents";
    private static final String NT_EVENT_ROOT = "upaTotp:eventRoot";
    private static final String NT_EVENT_FOLDER = "upaTotp:eventFolder";
    private static final String PROP_MOVED_AT = "upaTotp:movedAt";

    static final String PROP_EVENT_TYPE = "upaTotp:eventType";
    static final String PROP_OUTCOME = "upaTotp:outcome";
    static final String PROP_USER_ID = "upaTotp:userId";
    static final String PROP_SITE_KEY = "upaTotp:siteKey";
    static final String PROP_TIMESTAMP = "upaTotp:timestamp";
    static final String PROP_DETAIL = "upaTotp:detail";

    @Override protected String logPath()        { return LOG_PATH; }
    @Override protected String logNodeName()    { return LOG_NODE_NAME; }
    @Override protected String logNodeType()    { return NT_LOG; }
    @Override protected String eventNodeType()  { return NT_EVENT; }
    @Override protected String eventRootName()  { return EVENT_ROOT_NAME; }
    @Override protected String eventRootType()  { return NT_EVENT_ROOT; }
    @Override protected String eventFolderType() { return NT_EVENT_FOLDER; }
    @Override protected String propMovedAt()    { return PROP_MOVED_AT; }
    @Override protected String propEventType()  { return PROP_EVENT_TYPE; }
    @Override protected String propOutcome()    { return PROP_OUTCOME; }
    @Override protected String propUserId()     { return PROP_USER_ID; }
    @Override protected String propSiteKey()    { return PROP_SITE_KEY; }
    @Override protected String propTimestamp()  { return PROP_TIMESTAMP; }
    @Override protected String propDetail()     { return PROP_DETAIL; }
    @Override protected String factorLabel()    { return "TOTP"; }

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC,
            policyOption = ReferencePolicyOption.GREEDY)
    protected void bindSecurityEvents(MfaSecurityEvents securityEvents) {
        setSecurityEvents(securityEvents);
    }

    protected void unbindSecurityEvents(MfaSecurityEvents securityEvents) {
        clearSecurityEvents(securityEvents);
    }

    @Activate
    @Modified
    protected void activate(Map<String, Object> properties) {
        startMaintenance(properties);
    }

    @Deactivate
    protected void deactivate() {
        stopMaintenance();
    }
}

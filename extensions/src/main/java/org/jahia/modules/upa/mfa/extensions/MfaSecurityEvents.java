package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRSessionFactory;
import org.jahia.services.usermanager.JahiaUser;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.osgi.service.component.annotations.ReferencePolicyOption;
import org.osgi.service.event.Event;
import org.osgi.service.event.EventAdmin;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Posts the events of the factors on the OSGi event bus, for a module that keeps a security log, such
 * as Security Event Log. The topic is {@value #TOPIC_PREFIX} followed by the event type. All factors
 * use the same types, and the field {@code factor} names the factor.
 * <p>
 * The delivery is asynchronous, and nobody has to listen: with no consumer the event is dropped. A
 * failure to post never breaks the operation that it reports. An event never holds a code, a secret or
 * the identifier of a passkey.
 */
@Component(service = MfaSecurityEvents.class, immediate = true)
public class MfaSecurityEvents {

    public static final String TOPIC_PREFIX = "org/jahia/community/security/audit/";

    private static final Logger logger = LoggerFactory.getLogger(MfaSecurityEvents.class);

    private static final String CATEGORY = "mfa";
    private static final String OUTCOME_SUCCESS = "success";
    private static final String OUTCOME_DENIED = "denied";
    private static final String DETAIL_INLINE_LOGIN = "inlineLogin";

    private static final String ACTOR = "actor";
    private static final String TARGET = "target";
    private static final String REASON = "reason";

    private static final String ENROLLMENT_REQUIRED = "MFA_ENROLLMENT_REQUIRED";
    private static final String CHECK_REFUSED = "MFA_CHECK_REFUSED";

    /** An event that a client can repeat at will is posted at most once in this time for a user and a factor. */
    static final long REPEAT_INTERVAL_MILLIS = 60_000L;
    /** The most entries that the limit of repeated events remembers. */
    private static final int MAX_REPEATABLE = 10_000;

    /**
     * The characters that can break a line or change how a reader shows it: control characters, format
     * characters, and the line and paragraph separators of Unicode.
     */
    private static final Pattern UNSAFE_CHARACTERS = Pattern.compile("[\\p{Cc}\\p{Cf}\\u2028\\u2029]");

    private final AtomicReference<EventAdmin> eventAdmin = new AtomicReference<>();
    private final Supplier<String> currentUser;
    private final LongSupplier clock;
    private final Map<String, Long> lastPosts = new ConcurrentHashMap<>();

    public MfaSecurityEvents() {
        this(null, MfaSecurityEvents::currentUserName, System::currentTimeMillis);
    }

    /** For the tests. */
    MfaSecurityEvents(EventAdmin eventAdmin, Supplier<String> currentUser, LongSupplier clock) {
        this.eventAdmin.set(eventAdmin);
        this.currentUser = currentUser;
        this.clock = clock;
    }

    /** Optional: the factors must work even if the event bus is not there. */
    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC,
            policyOption = ReferencePolicyOption.GREEDY)
    protected void bindEventAdmin(EventAdmin service) {
        eventAdmin.set(service);
    }

    /** Clears the bus only if it is still this one: OSGi can give the new bus before it takes the old one away. */
    protected void unbindEventAdmin(EventAdmin service) {
        eventAdmin.compareAndSet(service, null);
    }

    /**
     * Posts an event of the log of a factor. The first five parameters after the factor are the ones
     * of {@link MfaAuditLogBase#recordEvent}.
     *
     * @param factor        the name of the factor, such as {@code totp}
     * @param clientAddress the address of the client, or null when it is not known
     */
    void post(String factor, String action, String outcome, String userId, String siteKey, String detail,
              String clientAddress) {
        Map<String, Object> properties = new HashMap<>();
        String type = describe(action, outcome, userId, detail, properties);
        if (type == null) {
            logger.warn("The {} event {} has no security event type: it is not posted", factor, action);
            return;
        }
        if (ENROLLMENT_REQUIRED.equals(type) && isRepeated(type, factor, userId)) {
            return;
        }
        put(properties, "site", siteKey);
        put(properties, "sourceIp", clientAddress);
        send(type, factor, outcome, properties);
    }

    /** Posts that a factor refused to check a code, because the user made too many attempts. */
    void postRefusedCheck(String factor, String userId, String clientAddress) {
        if (isRepeated(CHECK_REFUSED, factor, userId)) {
            return;
        }
        Map<String, Object> properties = new HashMap<>();
        put(properties, ACTOR, userId);
        put(properties, REASON, "tooManyAttempts");
        put(properties, "sourceIp", clientAddress);
        send(CHECK_REFUSED, factor, OUTCOME_DENIED, properties);
    }

    /** Fills the fields that depend on the action, and returns the event type, or null for an unknown action. */
    private String describe(String action, String outcome, String userId, String detail, Map<String, Object> properties) {
        put(properties, ACTOR, userId);
        switch (action) {
            case "verify":
                put(properties, "method", detail);
                return OUTCOME_SUCCESS.equals(outcome) ? "MFA_CHECK_SUCCESS" : "MFA_CHECK_FAILURE";
            case "confirmEnroll":
            case "register":
                put(properties, TARGET, userId);
                properties.put("duringLogin", DETAIL_INLINE_LOGIN.equals(detail));
                return "MFA_FACTOR_ENROLLED";
            case "disable":
            case "deregister":
                put(properties, TARGET, userId);
                return "MFA_FACTOR_REMOVED";
            case "regenerateBackupCodes":
                put(properties, TARGET, userId);
                return "MFA_BACKUP_CODES_CHANGED";
            case "reset":
                // The log of the factor names the user of the factor: the administrator is the current user.
                properties.remove(ACTOR);
                put(properties, ACTOR, administrator());
                put(properties, TARGET, userId);
                return "MFA_FACTOR_RESET";
            case "enrollmentRequired":
            case "registrationRequired":
                put(properties, REASON, detail);
                return ENROLLMENT_REQUIRED;
            case "setSiteSettings":
                put(properties, "settings", detail);
                return "MFA_SITE_SETTINGS_CHANGED";
            default:
                return null;
        }
    }

    /** Tells if this event was already posted for the user and the factor a short time ago. */
    private boolean isRepeated(String type, String factor, String userId) {
        String key = type + '/' + factor + '/' + userId;
        long now = clock.getAsLong();
        if (lastPosts.size() >= MAX_REPEATABLE) {
            lastPosts.values().removeIf(last -> now - last >= REPEAT_INTERVAL_MILLIS);
            if (lastPosts.size() >= MAX_REPEATABLE) {
                lastPosts.clear();
            }
        }
        // compute() is atomic for a key: two requests of one user cannot both post the event.
        boolean[] first = {false};
        lastPosts.compute(key, (k, last) -> {
            first[0] = last == null || now - last >= REPEAT_INTERVAL_MILLIS;
            return first[0] ? now : last;
        });
        return !first[0];
    }

    private void send(String type, String factor, String outcome, Map<String, Object> properties) {
        EventAdmin admin = eventAdmin.get();
        if (admin == null) {
            return;
        }
        properties.put("category", CATEGORY);
        properties.put("outcome", outcome);
        properties.put("factor", factor);
        try {
            admin.postEvent(new Event(TOPIC_PREFIX + type, properties));
        } catch (RuntimeException e) {
            logger.warn("Cannot post the security event {}: {}", type, e.toString());
        }
    }

    /** Leaves out a missing value, and puts a space in place of each control or format character. */
    private static void put(Map<String, Object> properties, String name, String value) {
        if (value != null && !value.isEmpty()) {
            properties.put(name, UNSAFE_CHARACTERS.matcher(value).replaceAll(" "));
        }
    }

    /** The name of the user of this thread, or null when there is none or it cannot be read. */
    private String administrator() {
        try {
            return currentUser.get();
        } catch (RuntimeException e) {
            logger.warn("Cannot read the current user for a security event: {}", e.toString());
            return null;
        }
    }

    private static String currentUserName() {
        JahiaUser user = JCRSessionFactory.getInstance().getCurrentUser();
        return user == null ? null : user.getName();
    }
}

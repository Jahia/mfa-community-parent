package org.jahia.modules.upa.mfa.webauthn.gql;

import com.yubico.webauthn.data.ByteArray;
import graphql.annotations.annotationTypes.GraphQLDescription;
import graphql.annotations.annotationTypes.GraphQLField;
import graphql.annotations.annotationTypes.GraphQLName;
import graphql.annotations.annotationTypes.GraphQLNonNull;
import graphql.schema.DataFetchingEnvironment;
import org.apache.commons.lang3.StringUtils;
import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.modules.graphql.provider.dxm.osgi.annotations.GraphQLOsgiService;
import org.jahia.modules.graphql.provider.dxm.util.ContextUtil;
import org.jahia.modules.upa.mfa.MfaService;
import org.jahia.modules.upa.mfa.MfaSession;
import org.jahia.modules.upa.mfa.extensions.MfaEnrollmentProof;
import org.jahia.modules.upa.mfa.extensions.MfaAdminAccess;
import org.jahia.modules.upa.mfa.extensions.MfaFactorDirectory;
import org.jahia.modules.upa.mfa.extensions.MfaForeignFactorDrain;
import org.jahia.modules.upa.mfa.extensions.MfaGlobalPolicy;
import org.jahia.modules.upa.mfa.extensions.MfaGraphqlAuth;
import org.jahia.modules.upa.mfa.extensions.MfaPreAuthGuard;
import org.jahia.modules.upa.mfa.gql.Result;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnAuditLog;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnCredentialStore;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnManagementRateLimiter;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnService;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnSiteSettingsStore;
import org.jahia.services.usermanager.JahiaUser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.inject.Inject;
import javax.jcr.RepositoryException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.jahia.modules.upa.mfa.webauthn.WebAuthnFactorProvider.FACTOR_TYPE;

/**
 * GraphQL mutation surface for the WebAuthn factor:
 * login ceremony ({@code prepare} / {@code verify}), self-service registration management
 * ({@code startRegistration} / {@code finishRegistration} / {@code renameCredential} /
 * {@code deleteCredential}), and site administration ({@code setSiteSettings} /
 * {@code resetUserWebauthn}).
 * <p>
 * {@code prepare} / {@code verify} go through {@link MfaService} so UPA's lockout applies. The
 * self-service registration ceremony stores its transient challenge on the HTTP session between
 * the two calls (the user is already authenticated). Admin operations are gated by
 * {@link WebAuthnAdminAccess}.
 */
@GraphQLName("MfaWebauthnFactorMutation")
@GraphQLDescription("Mutations for the WebAuthn MFA factor")
public class WebAuthnFactorMutation {

    private static final Logger logger = LoggerFactory.getLogger(WebAuthnFactorMutation.class);

    private static final String ERROR_PREFIX = "factor.webauthn.";
    private static final String ERROR_NOT_AUTHENTICATED = "factor.webauthn.not_authenticated";
    private static final String ERROR_INTERNAL = "factor.webauthn.internal_error";
    private static final String ERROR_NO_REGISTRATION_STATE = "factor.webauthn.no_registration_state";
    private static final String ERROR_REGISTRATION_FAILED = "factor.webauthn.registration_failed";
    private static final String ERROR_LOCKED_OUT = "factor.webauthn.locked_out";
    private static final String ERROR_RESET_REQUIRED = "factor.webauthn.reset_required";
    private static final String OUTCOME_SUCCESS = "success";

    /** HTTP session attribute holding the transient registration challenge (creation options JSON). */
    static final String REGISTRATION_STATE_ATTR = "upa.mfa.webauthn.registrationState";

    private MfaService mfaService;
    private WebAuthnService webAuthnService;
    private WebAuthnCredentialStore credentialStore;
    private WebAuthnSiteSettingsStore siteSettingsStore;
    private WebAuthnAuditLog auditLog;
    private MfaGlobalPolicy globalPolicy;
    private MfaFactorDirectory factorDirectory;
    private WebAuthnManagementRateLimiter rateLimiter;
    private MfaEnrollmentProof enrollmentProof;
    private MfaForeignFactorDrain foreignFactorDrain;

    @Inject @GraphQLOsgiService
    public void setMfaService(MfaService mfaService) { this.mfaService = mfaService; }

    @Inject @GraphQLOsgiService
    public void setForeignFactorDrain(MfaForeignFactorDrain foreignFactorDrain) { this.foreignFactorDrain = foreignFactorDrain; }

    @Inject @GraphQLOsgiService
    public void setGlobalPolicy(MfaGlobalPolicy globalPolicy) { this.globalPolicy = globalPolicy; }

    @Inject @GraphQLOsgiService
    public void setFactorDirectory(MfaFactorDirectory factorDirectory) { this.factorDirectory = factorDirectory; }

    @Inject @GraphQLOsgiService
    public void setRateLimiter(WebAuthnManagementRateLimiter rateLimiter) { this.rateLimiter = rateLimiter; }

    @Inject
    @GraphQLOsgiService
    public void setEnrollmentProof(MfaEnrollmentProof enrollmentProof) { this.enrollmentProof = enrollmentProof; }

    @Inject @GraphQLOsgiService
    public void setWebAuthnService(WebAuthnService webAuthnService) { this.webAuthnService = webAuthnService; }

    @Inject @GraphQLOsgiService
    public void setCredentialStore(WebAuthnCredentialStore credentialStore) { this.credentialStore = credentialStore; }

    @Inject @GraphQLOsgiService
    public void setSiteSettingsStore(WebAuthnSiteSettingsStore siteSettingsStore) { this.siteSettingsStore = siteSettingsStore; }

    @Inject @GraphQLOsgiService
    public void setAuditLog(WebAuthnAuditLog auditLog) { this.auditLog = auditLog; }

    // --- Login ceremony ------------------------------------------------------------------

    @GraphQLField
    @GraphQLName("prepare")
    @GraphQLDescription("Start a WebAuthn assertion; returns the navigator.credentials.get() options.")
    public WebAuthnPreparation prepare(DataFetchingEnvironment environment) {
        HttpServletRequest request = ContextUtil.getHttpServletRequest(environment.getGraphQlContext());
        HttpServletResponse response = ContextUtil.getHttpServletResponse(environment.getGraphQlContext());
        MfaSession session = mfaService.prepareFactor(FACTOR_TYPE, request, response);
        auditLog.reportIfSuspended(session, request);
        Object prep = session.getOrCreateFactorState(FACTOR_TYPE).getPreparationResult();
        String optionsJson = null;
        boolean skipped = false;
        if (prep instanceof org.jahia.modules.upa.mfa.webauthn.WebAuthnPreparationResult) {
            org.jahia.modules.upa.mfa.webauthn.WebAuthnPreparationResult result =
                    (org.jahia.modules.upa.mfa.webauthn.WebAuthnPreparationResult) prep;
            optionsJson = result.getClientOptionsJson();
            skipped = result.isSkipped();
        }
        return new WebAuthnPreparation(session, optionsJson, skipped);
    }

    @GraphQLField
    @GraphQLName("verify")
    @GraphQLDescription("Finish a WebAuthn assertion with the navigator.credentials.get() response JSON.")
    public Result verify(
            @GraphQLName("assertion") @GraphQLNonNull String assertion,
            DataFetchingEnvironment environment) {
        HttpServletRequest request = ContextUtil.getHttpServletRequest(environment.getGraphQlContext());
        HttpServletResponse response = ContextUtil.getHttpServletResponse(environment.getGraphQlContext());
        // Through the drain wrapper: a genuine verification must also release any FOREIGN
        // enforced factor (e.g. UPA's email_code) that cannot skip itself.
        MfaSession session = foreignFactorDrain.verifyFactor(FACTOR_TYPE, assertion, request, response);
        auditLog.reportIfSuspended(session, request);
        return new Result(session);
    }

    // --- Self-service registration -------------------------------------------------------

    @GraphQLField
    @GraphQLName("startRegistration")
    @GraphQLDescription("Begin registering a new authenticator; returns navigator.credentials.create() options. "
            + "A signed-in user must supply currentPassword; without it the error is "
            + "factor.webauthn.password_required, and the client asks the user for it and calls again. "
            + "A registration in the middle of a login needs none.")
    public WebAuthnRegistrationOptionsResult startRegistration(
            @GraphQLName("currentPassword")
            @GraphQLDescription("The current password of the signed-in user: the proof of identity "
                    + "that starts a self-service registration.") String currentPassword,
            DataFetchingEnvironment environment) {
        HttpServletRequest request = ContextUtil.getHttpServletRequest(environment.getGraphQlContext());
        JahiaUser user = currentNonGuestUser();
        boolean preAuth = (user == null);
        String userId = preAuth ? requirePreAuthRegistrationSubject(request) : user.getName();
        if (preAuth && rateLimiter.isLockedOut(userId)) {
            auditLog.reportRefusedCheck(userId, request);
            throw new DataFetchingException(ERROR_LOCKED_OUT);
        }
        if (!preAuth) {
            // A signed-in user gives the proof of identity of a self-service registration.
            requirePassword(user, currentPassword, request);
        }
        try {
            if (credentialStore.waitsForReset(userId)) {
                throw new DataFetchingException(ERROR_RESET_REQUIRED);
            }
            ByteArray userHandle = credentialStore.userHandleFor(userId)
                    .orElseThrow(() -> new DataFetchingException(ERROR_INTERNAL));
            WebAuthnService.RegistrationCeremony ceremony =
                    webAuthnService.startRegistration(userId, userId, userHandle);
            request.getSession(true).setAttribute(REGISTRATION_STATE_ATTR, new WebAuthnRegistrationState(
                    ceremony.getRequestJson(), userId, preAuth, System.currentTimeMillis()));
            return new WebAuthnRegistrationOptionsResult(ceremony.getClientOptionsJson());
        } catch (IOException | RepositoryException e) {
            logger.warn("Failed to start WebAuthn registration for {}: {}", userId, e.getMessage());
            throw new DataFetchingException(ERROR_INTERNAL);
        }
    }

    @GraphQLField
    @GraphQLName("finishRegistration")
    @GraphQLDescription("Finish registering an authenticator with the navigator.credentials.create() response JSON.")
    public WebAuthnStatusResult finishRegistration(
            @GraphQLName("response") @GraphQLNonNull String response,
            @GraphQLName("nickname") String nickname,
            DataFetchingEnvironment environment) {
        HttpServletRequest request = ContextUtil.getHttpServletRequest(environment.getGraphQlContext());
        JahiaUser user = currentNonGuestUser();
        boolean preAuth = (user == null);
        String userId = preAuth ? requirePreAuthRegistrationSubject(request) : user.getName();
        if (preAuth && rateLimiter.isLockedOut(userId)) {
            auditLog.reportRefusedCheck(userId, request);
            throw new DataFetchingException(ERROR_LOCKED_OUT);
        }
        HttpSession http = request.getSession(false);
        String requestJson = takePendingRegistration(http, userId, preAuth);
        try {
            WebAuthnService.RegistrationOutcome outcome = webAuthnService.finishRegistration(requestJson, response);
            String handle = credentialStore.userHandleFor(userId).map(ByteArray::getBase64Url).orElse(null);
            credentialStore.addCredential(userId, WebAuthnCredentialStore.NewCredential.builder()
                    .credentialIdB64(outcome.getCredentialIdB64())
                    .publicKeyCoseB64(outcome.getPublicKeyCoseB64())
                    .signCount(outcome.getSignCount())
                    .userHandleB64(handle)
                    .transports(outcome.getTransports())
                    .aaguid(outcome.getAaguidB64())
                    .nickname(nickname)
                    .build());
            // Reported here: what follows can fail, and the passkey is already there.
            auditLog.reportEvent("register", OUTCOME_SUCCESS, userId, null, preAuth ? "inlineLogin" : null, request);
            credentialStore.clearGrace(userId);
            if (preAuth) {
                rateLimiter.recordSuccess(userId);
            }
            // On the pre-auth path the session is NOT completed here: registration produces an
            // attestation, while login needs an assertion — the client immediately runs the
            // standard prepare → navigator.credentials.get() → verify ceremony to finish signing in.
            return new WebAuthnStatusResult(loadCredentialResults(userId));
        } catch (com.yubico.webauthn.exception.RegistrationFailedException e) {
            if (preAuth) {
                rateLimiter.recordFailure(userId);
            }
            logger.warn("WebAuthn registration rejected for {}: {}", userId, e.getMessage());
            throw new DataFetchingException(ERROR_REGISTRATION_FAILED);
        } catch (IOException | RepositoryException e) {
            logger.warn("Failed to finish WebAuthn registration for {}: {}", userId, e.getMessage());
            throw new DataFetchingException(ERROR_INTERNAL);
        }
    }

    /**
     * Takes the pending registration out of the HTTP session and returns its ceremony. A finish uses
     * the pending registration once, whatever its outcome. The ceremony is returned only within
     * the lifetime of the registration, for the user and the mode that started it.
     */
    private static String takePendingRegistration(HttpSession http, String userId, boolean preAuth) {
        Object pending = http == null ? null : http.getAttribute(REGISTRATION_STATE_ATTR);
        if (pending != null) {
            http.removeAttribute(REGISTRATION_STATE_ATTR);
        }
        if (!(pending instanceof WebAuthnRegistrationState)) {
            throw new DataFetchingException(ERROR_NO_REGISTRATION_STATE);
        }
        WebAuthnRegistrationState state = (WebAuthnRegistrationState) pending;
        if (!state.take()) {
            logger.warn("Refused a WebAuthn registration finish for {}: another finish used the registration", userId);
            throw new DataFetchingException(ERROR_NO_REGISTRATION_STATE);
        }
        if (!state.belongsTo(userId, preAuth)) {
            logger.warn("Refused a WebAuthn registration finish for {}: it was started for another user or mode", userId);
            throw new DataFetchingException(ERROR_NO_REGISTRATION_STATE);
        }
        if (state.isExpiredAt(System.currentTimeMillis()) || StringUtils.isBlank(state.getRequestJson())) {
            logger.warn("Refused a WebAuthn registration finish for {}: the registration expired", userId);
            throw new DataFetchingException(ERROR_NO_REGISTRATION_STATE);
        }
        return state.getRequestJson();
    }

    @GraphQLField
    @GraphQLName("renameCredential")
    @GraphQLDescription("Rename one of the current user's registered authenticators.")
    public boolean renameCredential(
            @GraphQLName("credentialId") @GraphQLNonNull String credentialId,
            @GraphQLName("nickname") @GraphQLNonNull String nickname,
            DataFetchingEnvironment environment) {
        String userId = requireUser().getName();
        try {
            return credentialStore.renameCredential(userId, credentialId, nickname);
        } catch (RepositoryException e) {
            throw new DataFetchingException(ERROR_INTERNAL);
        }
    }

    @GraphQLField
    @GraphQLName("deleteCredential")
    @GraphQLDescription("Remove one of the current user's registered authenticators. The user gives the same "
            + "proof as for the start of a registration: currentPassword. Without it the error is "
            + "factor.webauthn.password_required, and the client asks the user for it and calls again.")
    public boolean deleteCredential(
            @GraphQLName("credentialId") @GraphQLNonNull String credentialId,
            @GraphQLName("currentPassword")
            @GraphQLDescription("The current password of the signed-in user: the proof of identity "
                    + "that removes a passkey.") String currentPassword,
            DataFetchingEnvironment environment) {
        JahiaUser user = requireUser();
        HttpServletRequest request = ContextUtil.getHttpServletRequest(environment.getGraphQlContext());
        // The proof of the start of a registration. On a platform whose policy
        // enrollment.requireCurrentPassword is false, require() asks for nothing: there, a removal
        // rests on the signed-in session alone, as a registration does.
        requirePassword(user, currentPassword, request);
        String userId = user.getName();
        try {
            boolean removed = credentialStore.deleteCredential(userId, credentialId);
            if (removed) {
                auditLog.reportEvent("deregister", OUTCOME_SUCCESS, userId, auditSiteKey(request), null, request);
            }
            return removed;
        } catch (RepositoryException e) {
            throw new DataFetchingException(ERROR_INTERNAL);
        }
    }

    /** Asks for the current password, and reports a refusal that comes from too many attempts. */
    private void requirePassword(JahiaUser user, String currentPassword, HttpServletRequest request) {
        try {
            enrollmentProof.require(user, currentPassword, rateLimiter, ERROR_PREFIX);
        } catch (DataFetchingException e) {
            if (ERROR_LOCKED_OUT.equals(e.getMessage())) {
                auditLog.reportRefusedCheck(user.getName(), request);
            }
            throw e;
        }
    }

    /** The site under which a self-service event is recorded: the one of the MFA session, or empty. */
    private String auditSiteKey(HttpServletRequest request) {
        MfaSession session = request == null ? null : mfaService.getMfaSession(request);
        if (session != null && session.getContext() != null
                && StringUtils.isNotBlank(session.getContext().getSiteKey())) {
            return session.getContext().getSiteKey();
        }
        return "";
    }

    // --- Site administration -------------------------------------------------------------

    @GraphQLField
    @GraphQLName("setSiteSettings")
    @GraphQLDescription("Set the per-site WebAuthn policy (enabled / enabledGroups). Enforcement is global "
            + "(org.jahia.modules.mfa.extensions). Caller must be a site admin.")
    public WebAuthnSiteSettingsResult setSiteSettings(
            @GraphQLName("siteKey") @GraphQLNonNull String siteKey,
            @GraphQLName("enabled") @GraphQLNonNull Boolean enabled,
            @GraphQLName("enabledGroups") List<String> enabledGroups,
            DataFetchingEnvironment environment) {
        if (StringUtils.isBlank(siteKey)) {
            throw new DataFetchingException("siteKey must not be blank");
        }
        // Authorization gate (site admin). No JCR write anymore - persistence is the per-site .cfg.
        WebAuthnAdminAccess.requireSiteAdmin(siteKey);
        try {
            siteSettingsStore.save(siteKey, new WebAuthnSiteSettingsStore.WebAuthnSiteSettings(
                    enabled, enabledGroups));
            auditLog.reportEvent("setSiteSettings", OUTCOME_SUCCESS, currentUserName(), siteKey,
                    "enabled=" + enabled + ", enabledGroups=" + enabledGroups,
                    ContextUtil.getHttpServletRequest(environment.getGraphQlContext()));
            return new WebAuthnSiteSettingsResult(siteKey, enabled, enabledGroups);
        } catch (IOException e) {
            logger.warn("Failed to save WebAuthn site settings for {}: {}", siteKey, e.getMessage());
            throw new DataFetchingException(ERROR_INTERNAL);
        }
    }

    @GraphQLField
    @GraphQLName("resetUserWebauthn")
    @GraphQLDescription("Admin recovery: clear ALL of a user's WebAuthn credentials. Caller must be a site "
            + "admin on the given site AND a server administrator: every user that can hold a passkey in "
            + "this module is a platform user, so the site alone never authorizes the subject.")
    public boolean resetUserWebauthn(
            @GraphQLName("userId") @GraphQLNonNull String userId,
            @GraphQLName("siteKey") @GraphQLNonNull String siteKey,
            DataFetchingEnvironment environment) {
        if (StringUtils.isBlank(userId)) {
            throw new DataFetchingException("userId must not be blank");
        }
        // Authorize the SUBJECT, not just the site: the writes below run against a system session on
        // an unconstrained userId, so site administration alone would let the admin of any minor site
        // strip root's second factor. The gate also RESOLVES the subject, with the very lookup the
        // store below uses, and every write goes through that resolved id - authorization and action
        // cannot land on two different accounts, and a userId the store could never find is reported
        // instead of returning a misleading "true".
        MfaAdminAccess.Subject subject = WebAuthnAdminAccess.requireAdminForUser(userId, siteKey);
        String target = subject.getUserId();
        String admin = currentUserName();
        try {
            credentialStore.deleteAll(target);
            // Reported here: what follows can fail, and the passkeys are already gone.
            auditLog.reportEvent("reset", OUTCOME_SUCCESS, target, siteKey,
                    "by=" + admin + ", path=" + subject.getUserPath(),
                    ContextUtil.getHttpServletRequest(environment.getGraphQlContext()));
            credentialStore.clearGrace(target);
            rateLimiter.recordSuccess(target); // clear any management lockout too (mirrors TOTP's resetUserMfa)
            return true;
        } catch (RepositoryException e) {
            logger.warn("Failed to reset WebAuthn for {}: {}", target, e.getMessage());
            throw new DataFetchingException(ERROR_INTERNAL);
        }
    }

    // --- helpers -------------------------------------------------------------------------

    private List<WebAuthnCredentialResult> loadCredentialResults(String userId) throws RepositoryException {
        List<WebAuthnCredentialResult> out = new ArrayList<>();
        credentialStore.listCredentials(userId).forEach(c -> out.add(new WebAuthnCredentialResult(c)));
        return out;
    }

    private static JahiaUser requireUser() {
        JahiaUser user = currentNonGuestUser();
        if (user == null) {
            throw new DataFetchingException(ERROR_NOT_AUTHENTICATED);
        }
        return user;
    }

    private static JahiaUser currentNonGuestUser() {
        return MfaGraphqlAuth.currentNonGuestUser();
    }

    /**
     * The pre-authentication inline-registration guard. Delegates to the shared
     * {@link MfaPreAuthGuard#requireEnrollmentSubject} (the anti-takeover barrier: a caller who
     * only proved the password must never add an authenticator to an account that already owns an
     * enforced factor).
     *
     * @return the MFA-session user id (the registration subject)
     */
    private String requirePreAuthRegistrationSubject(HttpServletRequest request) {
        return MfaPreAuthGuard.requireEnrollmentSubject(request, FACTOR_TYPE, ERROR_PREFIX,
                mfaService, globalPolicy, factorDirectory);
    }

    private static String currentUserName() {
        return MfaGraphqlAuth.currentUserName();
    }
}

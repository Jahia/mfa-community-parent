package org.jahia.modules.upa.mfa.totp;

import org.jahia.services.usermanager.JahiaUserManagerService;
import org.jahia.modules.upa.mfa.extensions.MfaGlobalPolicy;
import org.jahia.modules.upa.mfa.extensions.MfaRecordTree;
import org.jahia.modules.upa.mfa.MfaService;
import org.jahia.modules.upa.mfa.MfaSession;
import org.jahia.modules.upa.mfa.MfaSessionContext;
import org.jahia.modules.upa.mfa.PreparationContext;
import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRPropertyWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.jcr.RepositoryException;
import javax.servlet.http.HttpServletRequest;
import java.io.Serializable;
import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A record that the copy failed closed: TOTP counts as set up for the user, accepts no code and no
 * new enrollment, and an administrator reset gives the user a clean record.
 */
public class TotpFailedClosedRecordTest {

    private static final String USER = "alice";

    private JCRNodeWrapper record;
    private JCRPropertyWrapper copyFailed;
    private TotpUserStore store;

    @Before
    public void setUp() throws Exception {
        record = mock(JCRNodeWrapper.class);
        copyFailed = mock(JCRPropertyWrapper.class);
        when(copyFailed.getBoolean()).thenReturn(true);
        JCRPropertyWrapper enrolled = mock(JCRPropertyWrapper.class);
        when(enrolled.getBoolean()).thenReturn(true);
        when(record.hasProperty(TotpUserStore.PROP_COPY_FAILED)).thenReturn(true);
        when(record.getProperty(TotpUserStore.PROP_COPY_FAILED)).thenReturn(copyFailed);
        when(record.hasProperty(TotpUserStore.PROP_ENROLLED)).thenReturn(true);
        when(record.getProperty(TotpUserStore.PROP_ENROLLED)).thenReturn(enrolled);
        store = new TotpUserStore() {
            @Override
            MfaRecordTree records() {
                return new MfaRecordTree(TotpRecords.SPEC, null) {
                    @Override
                    public JCRNodeWrapper find(JCRSessionWrapper session, String userId) {
                        return USER.equals(userId) ? record : null;
                    }

                    @Override
                    public JCRNodeWrapper getOrCreate(JCRSessionWrapper session, String userId) {
                        return find(session, userId);
                    }
                };
            }

            @Override
            public boolean isMemberOfAnyGroup(String userId, java.util.Collection<String> groupNames) {
                return true;
            }
        };
        store.setUserManagerService(mock(JahiaUserManagerService.class));
        TotpSecretCipher cipher = new TotpSecretCipher();
        cipher.activate(Collections.singletonMap("secret.encryption.key",
                java.util.Base64.getEncoder().encodeToString(new byte[32])));
        store.setSecretCipher(cipher);
    }

    @Test
    public void countsAsEnrolledAndAcceptsNoCode() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            assertTrue(store.isEnrolled(USER));
            assertTrue(store.load(USER).isEnrolled());
            assertNull(store.load(USER).getSecretBase32());
            assertFalse(store.verifyAndConsumeTotp(USER, new TotpService(), "123456", 1_000_000_000L, 1).isPresent());
        }
    }

    @Test
    public void refusesANewEnrollmentUntilAReset() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            store.saveEnrollment(USER, "JBSWY3DPEHPK3PXP", Collections.emptyList(), 1L);
            fail("an enrollment replaced a failed-closed record");
        } catch (RepositoryException expected) {
            verify(record, never()).setProperty(anyString(), anyString());
        }
    }

    @Test
    public void anAdministratorResetRemovesTheMark() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            store.disable(USER);
        }
        verify(copyFailed).remove();
        verify(record).setProperty(TotpUserStore.PROP_ENROLLED, false);
    }

    @Test
    public void signInAsksForTheFactorUnderEnforcementWithAGracePeriod() throws Exception {
        assertFalse(isSkipped(prepareUnder("totp", "7")));
    }

    @Test
    public void signInAsksForTheFactorUnderEnforcementWithNoGracePeriod() throws Exception {
        assertFalse(isSkipped(prepareUnder("totp", "0")));
    }

    private Serializable prepareUnder(String enforced, String graceDays) throws Exception {
        MfaGlobalPolicy policy = new MfaGlobalPolicy();
        Map<String, Object> props = new HashMap<>();
        props.put("enforcedFactors", enforced);
        props.put("graceDays", graceDays);
        policy.activate(props);
        MfaSession session = new MfaSession(new MfaSessionContext(USER, Locale.ENGLISH, null, false, Arrays.asList("totp", "webauthn")));
        TotpFactorProvider provider = new TotpFactorProvider();
        provider.setTotpService(new TotpService());
        provider.setUserStore(store);
        provider.setSiteSettingsStore(new TotpSiteSettingsStore());
        provider.setAuditLog(new TotpAuditLog() {
            @Override
            public void recordEvent(String eventType, String outcome, String userId, String siteKey, String detail) {
                // no-op
            }
        });
        provider.setGlobalPolicy(policy);
        provider.setMfaService((MfaService) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{MfaService.class},
                (proxy, method, args) -> "getMfaSession".equals(method.getName()) ? session : null));
        provider.activate();
        HttpServletRequest request = (HttpServletRequest) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{HttpServletRequest.class}, (proxy, method, args) -> null);
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            return provider.prepare(new PreparationContext(session.getContext(), request, null));
        }
    }

    private static boolean isSkipped(Serializable prep) {
        return prep instanceof TotpPreparationResult && ((TotpPreparationResult) prep).isSkipped();
    }

    private static MockedStatic<JCRTemplate> systemSessions() throws Exception {
        JCRSessionWrapper session = mock(JCRSessionWrapper.class);
        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any())).thenAnswer(inv -> inv.getArgument(0, JCRCallback.class).doInJCR(session));
        MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class);
        statics.when(JCRTemplate::getInstance).thenReturn(template);
        return statics;
    }
}

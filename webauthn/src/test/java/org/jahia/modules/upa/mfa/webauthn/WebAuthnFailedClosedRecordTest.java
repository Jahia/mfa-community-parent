package org.jahia.modules.upa.mfa.webauthn;

import org.jahia.modules.upa.mfa.MfaService;
import org.jahia.modules.upa.mfa.MfaSession;
import org.jahia.modules.upa.mfa.MfaSessionContext;
import org.jahia.modules.upa.mfa.PreparationContext;
import org.jahia.modules.upa.mfa.extensions.MfaGlobalPolicy;
import org.jahia.modules.upa.mfa.extensions.MfaRecordTree;
import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRNodeIteratorWrapper;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRPropertyWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.jcr.RepositoryException;
import javax.servlet.http.HttpServletRequest;
import java.io.Serializable;
import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

import static org.junit.Assert.assertFalse;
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
 * A record that the copy failed closed: WebAuthn counts as set up for the user, lists and accepts
 * no passkey, refuses a new one, and an administrator reset gives the user a clean record.
 */
public class WebAuthnFailedClosedRecordTest {

    private static final String USER = "alice";

    private JCRNodeWrapper record;
    private JCRPropertyWrapper copyFailed;
    private WebAuthnCredentialStore store;

    @Before
    public void setUp() throws Exception {
        record = mock(JCRNodeWrapper.class);
        copyFailed = mock(JCRPropertyWrapper.class);
        when(copyFailed.getBoolean()).thenReturn(true);
        when(record.hasProperty(WebAuthnCredentialStore.PROP_COPY_FAILED)).thenReturn(true);
        when(record.getProperty(WebAuthnCredentialStore.PROP_COPY_FAILED)).thenReturn(copyFailed);
        when(record.getNodes()).thenAnswer(inv -> emptyNodes());
        store = new WebAuthnCredentialStore() {
            @Override
            MfaRecordTree records() {
                return new MfaRecordTree(WebAuthnRecords.SPEC, null) {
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
            public long getOrStartGraceMillis(String userId, long nowMillis) {
                return nowMillis;
            }

            @Override
            public boolean isMemberOfAnyGroup(String userId, java.util.Collection<String> groupNames,
                                              org.jahia.services.usermanager.JahiaGroupManagerService groupManagerService) {
                return true;
            }
        };
        store.setUserManagerService(mock(JahiaUserManagerService.class));
    }

    @Test
    public void countsAsRegisteredAndListsNoPasskey() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            assertTrue(store.hasCredentials(USER));
            assertTrue(store.listCredentials(USER).isEmpty());
        }
    }

    @Test
    public void refusesANewPasskeyUntilAReset() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            store.addCredential(USER, WebAuthnCredentialStore.NewCredential.builder()
                    .credentialIdB64("Y3JlZA").publicKeyCoseB64("cHVi").signCount(0L).build());
            fail("a passkey was added to a failed-closed record");
        } catch (RepositoryException expected) {
            verify(record, never()).addNode(anyString(), anyString());
        }
    }

    @Test
    public void waitsForAResetBeforeARegistrationStarts() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            assertTrue(store.waitsForReset(USER));
            assertFalse(store.waitsForReset("bob"));
        }
    }

    @Test
    public void anAdministratorResetRemovesTheMark() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            store.deleteAll(USER);
        }
        verify(copyFailed).remove();
    }

    @Test
    public void signInAsksForTheFactorUnderEnforcementWithAGracePeriod() throws Exception {
        assertFalse(isSkipped(prepareUnder("7")));
    }

    @Test
    public void signInAsksForTheFactorUnderEnforcementWithNoGracePeriod() throws Exception {
        assertFalse(isSkipped(prepareUnder("0")));
    }

    private Serializable prepareUnder(String graceDays) throws Exception {
        MfaGlobalPolicy policy = new MfaGlobalPolicy();
        Map<String, Object> props = new HashMap<>();
        props.put("enforcedFactors", "webauthn");
        props.put("graceDays", graceDays);
        policy.activate(props);
        MfaSession session = new MfaSession(new MfaSessionContext(USER, Locale.ENGLISH, null, false, Arrays.asList("totp", "webauthn")));
        WebAuthnFactorProvider provider = new WebAuthnFactorProvider();
        provider.setWebAuthnService(new WebAuthnService() {
            @Override
            public AssertionCeremony startAssertion(String username) {
                return new AssertionCeremony("{}", "{}");
            }
        });
        provider.setCredentialStore(store);
        provider.setSiteSettingsStore(new WebAuthnSiteSettingsStore());
        provider.setAuditLog(new WebAuthnAuditLog() {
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
        return prep instanceof WebAuthnPreparationResult && ((WebAuthnPreparationResult) prep).isSkipped();
    }

    private static JCRNodeIteratorWrapper emptyNodes() {
        JCRNodeIteratorWrapper it = mock(JCRNodeIteratorWrapper.class);
        when(it.hasNext()).thenReturn(false);
        return it;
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

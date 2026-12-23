package org.jahia.modules.upa.mfa.webauthn;

import com.yubico.webauthn.data.ByteArray;
import org.jahia.modules.upa.mfa.extensions.MfaRecordTree;
import org.jahia.modules.upa.mfa.extensions.MfaUserNodeCheck;
import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.decorator.JCRUserNode;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.jcr.RepositoryException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

/**
 * A passkey sign-in reaches the first read of a user with no sign-in. When that read saves nothing
 * for now, the tree writes its ERROR line once per node, so the store writes no WARN line and no
 * stack trace for it; any other failed read keeps its WARN line with the stack trace.
 */
public class WebAuthnHandleReadLogTest {

    private static final String HANDLE = "aa000000-0000-0000-0000-0000000000ab";

    private JCRSessionWrapper session;
    private MfaRecordTree tree;
    private WebAuthnCredentialStore store;
    private final List<String> warnings = new ArrayList<>();
    private final List<Throwable> traces = new ArrayList<>();
    private final List<String> debugs = new ArrayList<>();

    @Before
    public void setUp() throws Exception {
        session = mock(JCRSessionWrapper.class);
        tree = mock(MfaRecordTree.class);
        when(tree.findByKey(any(), anyString())).thenReturn(null);
        when(tree.isCopied(any())).thenReturn(false);
        JCRUserNode user = mock(JCRUserNode.class);
        when(user.getUsername()).thenReturn("alice");
        when(session.getNodeByIdentifier(HANDLE)).thenReturn(user);
        store = new WebAuthnCredentialStore() {
            @Override
            MfaRecordTree records() {
                return tree;
            }
        };
        store.setReadLines((message, e) -> {
            warnings.add(message);
            traces.add(e);
        }, debugs::add);
    }

    @Test
    public void writesNoWarningForAFirstReadThatSavesNothingForNow() throws Exception {
        when(tree.find(any(), anyString())).thenThrow(new MfaRecordTree.NoRecordForNowException("not given for now"));

        signInByHandleTwice();

        assertEquals(warnings.toString(), 0, warnings.size());
        assertEquals(4, debugs.size());
    }

    @Test
    public void writesNoWarningWhenTheUserManagerFindsNoUserOfTheNodeForNow() throws Exception {
        when(tree.find(any(), anyString())).thenThrow(new MfaUserNodeCheck.UnresolvedUserException("/users/ab/cd/ef/alice", "alice"));

        signInByHandleTwice();

        assertEquals(warnings.toString(), 0, warnings.size());
    }

    @Test
    public void keepsTheWarningWithItsStackTraceForAnyOtherCause() throws Exception {
        when(tree.find(any(), anyString())).thenThrow(new RepositoryException("the repository does not answer"));

        signInByHandleTwice();

        assertEquals(4, warnings.size());
        traces.forEach(t -> assertNotNull("a stack trace", t));
    }

    /** Two sign-ins by handle, each of which reads the user and then the passkey. */
    private void signInByHandleTwice() throws Exception {
        ByteArray handle = new ByteArray(HANDLE.getBytes(StandardCharsets.UTF_8));
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            for (int i = 0; i < 2; i++) {
                assertFalse(store.getUsernameForUserHandle(handle).isPresent());
                assertFalse(store.lookup(ByteArray.fromBase64Url("Y3JlZA"), handle).isPresent());
            }
        }
    }

    private MockedStatic<JCRTemplate> systemSessions() throws Exception {
        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any())).thenAnswer(inv -> inv.getArgument(0, JCRCallback.class).doInJCR(session));
        MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class);
        statics.when(JCRTemplate::getInstance).thenReturn(template);
        return statics;
    }
}

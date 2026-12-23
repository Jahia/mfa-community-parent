package org.jahia.modules.upa.mfa.webauthn;

import com.yubico.webauthn.data.ByteArray;
import org.jahia.modules.upa.mfa.extensions.MfaRecordTree;
import org.jahia.modules.upa.mfa.extensions.MfaUserNodeCheck;
import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRNodeIteratorWrapper;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRPropertyWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.JCRWorkspaceWrapper;
import org.jahia.services.content.QueryManagerWrapper;
import org.jahia.services.query.QueryResultWrapper;
import org.jahia.services.query.QueryWrapper;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.mockito.MockedStatic;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

/**
 * A node of the record type that stands outside the record tree is never read as a record: a
 * sign-in by the handle of such a node finds no user and no passkey, and its passkeys count for no
 * user, before and after the end of the copy.
 */
@RunWith(Parameterized.class)
public class WebAuthnHandleResolutionTest {

    private static final String ROOT = "/settings/" + WebAuthnRecords.ROOT_NAME;
    private static final String OUTSIDE = "aa000000-0000-0000-0000-0000000000ee";
    private static final String PASSKEY_ID = "Y3JlZA";

    @Parameterized.Parameters(name = "copy ended: {0}")
    public static Collection<Object[]> copyEnded() {
        return Arrays.asList(new Object[][]{{false}, {true}});
    }

    private final boolean copied;
    private JCRSessionWrapper session;
    private JCRNodeWrapper outside;
    private JCRNodeWrapper passkey;
    private WebAuthnCredentialStore store;

    public WebAuthnHandleResolutionTest(boolean copied) {
        this.copied = copied;
    }

    @Before
    public void setUp() throws Exception {
        session = mock(JCRSessionWrapper.class);
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.nodeExists(ROOT)).thenReturn(true);
        when(session.getNode(ROOT)).thenReturn(root);
        when(root.hasProperty(WebAuthnRecords.PROP_COPIED_AT)).thenReturn(copied);
        when(session.nodeExists(MfaRecordTree.recordPath(ROOT, OUTSIDE))).thenReturn(false);

        // A node of the record type, with the name of another user, below a user node.
        outside = mock(JCRNodeWrapper.class);
        when(outside.isNodeType(WebAuthnRecords.NT_RECORD)).thenReturn(true);
        when(outside.getPath()).thenReturn("/users/ab/cd/ef/alice/r");
        when(outside.getName()).thenReturn("r");
        when(outside.getIdentifier()).thenReturn(OUTSIDE);
        JCRPropertyWrapper userName = mock(JCRPropertyWrapper.class);
        when(userName.getString()).thenReturn("root");
        when(outside.hasProperty(WebAuthnRecords.PROP_USER_NAME)).thenReturn(true);
        when(outside.getProperty(WebAuthnRecords.PROP_USER_NAME)).thenReturn(userName);
        when(session.getNodeByIdentifier(OUTSIDE)).thenReturn(outside);

        passkey = mock(JCRNodeWrapper.class);
        when(passkey.isNodeType(WebAuthnCredentialStore.NT_CREDENTIAL)).thenReturn(true);
        when(passkey.getParent()).thenReturn(outside);
        stringProperty(passkey, WebAuthnCredentialStore.PROP_CREDENTIAL_ID, PASSKEY_ID);
        stringProperty(passkey, WebAuthnCredentialStore.PROP_PUBLIC_KEY_COSE, "cHVi");
        stringProperty(passkey, WebAuthnCredentialStore.PROP_USER_HANDLE,
                new ByteArray(OUTSIDE.getBytes(StandardCharsets.UTF_8)).getBase64Url());
        JCRNodeIteratorWrapper children = nodes(Collections.singletonList(passkey));
        when(outside.getNodes()).thenReturn(children);

        QueryManagerWrapper queries = mock(QueryManagerWrapper.class);
        when(queries.createQuery(anyString(), anyString())).thenAnswer(inv -> {
            QueryWrapper query = mock(QueryWrapper.class);
            QueryResultWrapper result = mock(QueryResultWrapper.class);
            JCRNodeIteratorWrapper found = nodes(Collections.singletonList(passkey));
            when(result.getNodes()).thenReturn(found);
            when(query.execute()).thenReturn(result);
            return query;
        });
        JCRWorkspaceWrapper workspace = mock(JCRWorkspaceWrapper.class);
        when(workspace.getQueryManager()).thenReturn(queries);
        when(session.getWorkspace()).thenReturn(workspace);
        javax.jcr.ValueFactory values = mock(javax.jcr.ValueFactory.class);
        when(values.createValue(anyString())).thenReturn(mock(javax.jcr.Value.class));
        when(session.getValueFactory()).thenReturn(values);

        MfaUserNodeCheck check = mock(MfaUserNodeCheck.class);
        when(check.check(any())).thenReturn(null);
        when(check.isAtUserPlace(any())).thenReturn(false);
        store = new WebAuthnCredentialStore() {
            @Override
            MfaUserNodeCheck userNodeCheck() {
                return check;
            }
        };
    }

    @Test
    public void findsNoUserForTheHandleOfANodeOutsideTheTree() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            assertFalse(store.getUsernameForUserHandle(handle()).isPresent());
        }
    }

    @Test
    public void findsNoPasskeyForTheHandleOfANodeOutsideTheTree() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            assertFalse(store.lookup(new ByteArray(PASSKEY_ID.getBytes(StandardCharsets.UTF_8)), handle()).isPresent());
            assertFalse(store.lookup(ByteArray.fromBase64Url(PASSKEY_ID), handle()).isPresent());
        }
    }

    @Test
    public void countsNoPasskeyBelowANodeOutsideTheTree() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            assertEquals(Collections.emptySet(), store.lookupAll(ByteArray.fromBase64Url(PASSKEY_ID)));
        }
    }

    private static ByteArray handle() {
        return new ByteArray(OUTSIDE.getBytes(StandardCharsets.UTF_8));
    }

    private static void stringProperty(JCRNodeWrapper node, String name, String value) throws Exception {
        JCRPropertyWrapper property = mock(JCRPropertyWrapper.class);
        when(property.getString()).thenReturn(value);
        when(node.hasProperty(name)).thenReturn(true);
        when(node.getProperty(name)).thenReturn(property);
    }

    private static JCRNodeIteratorWrapper nodes(List<JCRNodeWrapper> list) {
        Iterator<JCRNodeWrapper> it = list.iterator();
        JCRNodeIteratorWrapper nodes = mock(JCRNodeIteratorWrapper.class);
        when(nodes.hasNext()).thenAnswer(inv -> it.hasNext());
        when(nodes.nextNode()).thenAnswer(inv -> it.next());
        when(nodes.next()).thenAnswer(inv -> it.next());
        return nodes;
    }

    private MockedStatic<JCRTemplate> systemSessions() throws Exception {
        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any())).thenAnswer(inv -> inv.getArgument(0, JCRCallback.class).doInJCR(session));
        MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class);
        statics.when(JCRTemplate::getInstance).thenReturn(template);
        return statics;
    }
}

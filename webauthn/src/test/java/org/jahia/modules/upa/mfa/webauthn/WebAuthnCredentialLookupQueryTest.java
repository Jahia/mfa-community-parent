package org.jahia.modules.upa.mfa.webauthn;

import com.yubico.webauthn.data.ByteArray;
import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRNodeIteratorWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.JCRWorkspaceWrapper;
import org.jahia.services.content.QueryManagerWrapper;
import org.jahia.services.query.QueryResultWrapper;
import org.jahia.services.query.QueryWrapper;
import org.jahia.modules.upa.mfa.extensions.MfaUserNodeCheck;
import org.jahia.services.content.JCRNodeWrapper;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import javax.jcr.UnsupportedRepositoryOperationException;

import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@code lookupAll} must work with an external provider mounted (LDAP users, VFS...): those reject
 * bind variables, and the lookup then answered "no such credential" without looking.
 */
public class WebAuthnCredentialLookupQueryTest {

    @Test
    public void lookupAll_usesNoBindVariable() throws Exception {
        String sql = lookupAllSql(false);
        assertTrue(sql, sql.endsWith("= '" + ID.getBase64Url() + "'"));
    }

    @Test
    public void lookupAll_usesNoBindVariableInTheRecordTreeAfterTheCopy() throws Exception {
        String sql = lookupAllSql(true);
        assertTrue(sql, sql.endsWith("= '" + ID.getBase64Url() + "' AND ISDESCENDANTNODE([" + ROOT + "])"));
    }

    private static final ByteArray ID = new ByteArray(new byte[]{1, 2, 3, (byte) 0xff});
    private static final String ROOT = "/settings/" + WebAuthnRecords.ROOT_NAME;

    /** Runs lookupAll on a query that refuses bind variables, before or after the end of the copy. */
    private static String lookupAllSql(boolean copied) throws Exception {
        ByteArray id = ID;
        QueryResultWrapper result = mock(QueryResultWrapper.class);
        JCRNodeIteratorWrapper noNodes = mock(JCRNodeIteratorWrapper.class);
        when(result.getNodes()).thenReturn(noNodes);
        QueryWrapper query = mock(QueryWrapper.class);
        when(query.execute()).thenReturn(result);
        doThrow(new UnsupportedRepositoryOperationException()).when(query).bindValue(anyString(), any());
        QueryManagerWrapper queryManager = mock(QueryManagerWrapper.class);
        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        when(queryManager.createQuery(sql.capture(), any())).thenReturn(query);
        JCRWorkspaceWrapper workspace = mock(JCRWorkspaceWrapper.class);
        when(workspace.getQueryManager()).thenReturn(queryManager);
        JCRSessionWrapper session = mock(JCRSessionWrapper.class);
        when(session.getWorkspace()).thenReturn(workspace);
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.nodeExists(ROOT)).thenReturn(true);
        when(session.getNode(ROOT)).thenReturn(root);
        when(root.hasProperty(WebAuthnRecords.PROP_COPIED_AT)).thenReturn(copied);
        MfaUserNodeCheck check = mock(MfaUserNodeCheck.class);
        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any())).thenAnswer(inv ->
                inv.getArgument(0, JCRCallback.class).doInJCR(session));
        try (MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class)) {
            statics.when(JCRTemplate::getInstance).thenReturn(template);
            new WebAuthnCredentialStore() {
                @Override
                MfaUserNodeCheck userNodeCheck() {
                    return check;
                }
            }.lookupAll(id);
        }
        verify(query).execute();
        return sql.getValue();
    }
}

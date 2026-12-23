package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRNodeIteratorWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.JCRWorkspaceWrapper;
import org.jahia.services.content.QueryManagerWrapper;
import org.jahia.services.query.QueryResultWrapper;
import org.jahia.services.query.QueryWrapper;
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
import static org.mockito.Mockito.when;

/**
 * The audit query must work with an external provider mounted (LDAP users, VFS...): Jahia runs the
 * query on every provider, and the external ones reject bind variables. The mocked query does too.
 */
public class MfaAuditLogBaseQueryTest {

    @Test
    public void recentEvents_usesNoBindVariable() throws Exception {
        assertTrue(sqlFor("support-tools").contains("WHERE [t:siteKey] = 'support-tools' ORDER BY [t:timestamp] DESC"));
    }

    @Test
    public void recentEvents_escapesTheSiteKey() throws Exception {
        assertTrue(sqlFor("a' OR 'x'='x").contains("[t:siteKey] = 'a'' OR ''x''=''x' ORDER BY"));
    }

    private static String sqlFor(String siteKey) throws Exception {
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
        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any())).thenAnswer(inv ->
                inv.getArgument(0, JCRCallback.class).doInJCR(session));
        try (MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class)) {
            statics.when(JCRTemplate::getInstance).thenReturn(template);
            new TestAuditLog().recentEvents(siteKey, 10);
        }
        return sql.getValue();
    }

    private static class TestAuditLog extends MfaAuditLogBase {
        @Override protected String logPath()        { return "/settings/testAuditLog"; }
        @Override protected String logNodeName()    { return "testAuditLog"; }
        @Override protected String logNodeType()    { return "t:auditLog"; }
        @Override protected String eventNodeType()  { return "t:auditEvent"; }
        @Override protected String propEventType()  { return "t:eventType"; }
        @Override protected String propOutcome()    { return "t:outcome"; }
        @Override protected String propUserId()     { return "t:userId"; }
        @Override protected String propSiteKey()    { return "t:siteKey"; }
        @Override protected String propTimestamp()  { return "t:timestamp"; }
        @Override protected String propDetail()     { return "t:detail"; }
        @Override protected String factorLabel()    { return "TEST"; }
    }
}

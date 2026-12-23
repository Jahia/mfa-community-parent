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
import java.util.List;

import static org.junit.Assert.assertEquals;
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
        List<String> queries = sqlFor("support-tools");
        // One query for the event tree, one for the log of release 0.4.
        assertEquals(2, queries.size());
        for (String sql : queries) {
            assertTrue(sql, sql.contains("WHERE e.[t:siteKey] = 'support-tools' AND ISDESCENDANTNODE("));
            assertTrue(sql, sql.endsWith("ORDER BY e.[t:timestamp] DESC"));
        }
    }

    @Test
    public void recentEvents_escapesTheSiteKey() throws Exception {
        List<String> queries = sqlFor("a' OR 'x'='x");
        assertEquals(2, queries.size());
        for (String sql : queries) {
            assertTrue(sql, sql.contains("e.[t:siteKey] = 'a'' OR ''x''=''x' AND ISDESCENDANTNODE("));
        }
    }

    private static List<String> sqlFor(String siteKey) throws Exception {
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
        when(session.nodeExists(anyString())).thenReturn(true);
        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any())).thenAnswer(inv ->
                inv.getArgument(0, JCRCallback.class).doInJCR(session));
        try (MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class)) {
            statics.when(JCRTemplate::getInstance).thenReturn(template);
            new TestAuditLog().recentEvents(siteKey, 10);
        }
        return sql.getAllValues();
    }

    private static class TestAuditLog extends MfaAuditLogBase {
        @Override protected String logPath()        { return "/settings/testAuditLog"; }
        @Override protected String logNodeName()    { return "testAuditLog"; }
        @Override protected String logNodeType()    { return "t:auditLog"; }
        @Override protected String eventRootName()  { return "testEvents"; }
        @Override protected String eventRootType()  { return "t:eventRoot"; }
        @Override protected String eventFolderType() { return "t:eventFolder"; }
        @Override protected String propMovedAt()    { return "t:movedAt"; }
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

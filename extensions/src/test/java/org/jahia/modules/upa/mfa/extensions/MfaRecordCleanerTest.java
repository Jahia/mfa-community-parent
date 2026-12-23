package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeIteratorWrapper;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRPropertyWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.junit.Before;
import org.junit.Test;

import javax.jcr.ItemNotFoundException;
import javax.jcr.RepositoryException;
import javax.jcr.Session;
import java.util.Collections;
import java.util.Arrays;
import java.util.Iterator;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Records of removed local users go; records of external users and of moved users stay. */
public class MfaRecordCleanerTest {

    private static final String ROOT = "/settings/mfaTestUsers";
    private static final String KEY = "3f2a9c41-7b1e-4d0a-9e55-0c1d2e3f4a5b";
    private static final MfaRecordTree.Spec SPEC = new MfaRecordTree.Spec("mfaTestUsers", "upaTest:recordRoot",
            "upaTest:recordFolder", "upaTest:userRecord", "upaTest:userName", "upaTest:userProvider");

    private JCRSessionWrapper session;
    private Session source;
    private MfaRecordCleaner cleaner;

    @Before
    public void setUp() {
        session = mock(JCRSessionWrapper.class);
        source = mock(Session.class);
        cleaner = new MfaRecordCleaner(new MfaRecordTree(SPEC, null), s -> source);
    }

    @Test
    public void keepsTheRecordWhenTheRepositoryGivesNoAnswerAboutTheUserNode() throws Exception {
        JCRNodeWrapper record = storedRecord("default");
        // The Jahia session reports a provider error as a missing node; the repository session does not.
        when(session.getNodeByIdentifier(KEY)).thenThrow(new ItemNotFoundException(KEY, new RepositoryException("provider error")));
        when(source.getNodeByIdentifier(KEY)).thenThrow(new RepositoryException("provider error"));

        try {
            cleaner.removeIfUserRemoved(session, KEY);
            fail("decided without an answer");
        } catch (RepositoryException expected) {
            verify(record, never()).remove();
            verify(session, never()).save();
        }
    }

    @Test
    public void sweepKeepsTheRecordWhenTheRepositoryGivesNoAnswerAboutTheUserNode() throws Exception {
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.nodeExists(ROOT)).thenReturn(true);
        when(session.getNode(ROOT)).thenReturn(root);
        JCRNodeWrapper kept = record("aa000000-0000-0000-0000-000000000001", "default");
        when(session.getNodeByIdentifier("aa000000-0000-0000-0000-000000000001"))
                .thenThrow(new ItemNotFoundException("x", new RepositoryException("provider error")));
        when(source.getNodeByIdentifier("aa000000-0000-0000-0000-000000000001"))
                .thenThrow(new RepositoryException("provider error"));
        JCRNodeWrapper folderAa = folder(folder(kept));
        when(root.hasNode("aa")).thenReturn(true);
        when(root.getNode("aa")).thenReturn(folderAa);

        try {
            cleaner.sweep(session, 0xaa, 10);
            fail("decided without an answer");
        } catch (RepositoryException expected) {
            verify(kept, never()).remove();
        }
    }

    @Test
    public void theListenerKeepsTheRecordWhenTheRepositoryGivesNoAnswer() throws Exception {
        JCRNodeWrapper record = storedRecord("default");
        when(session.getNodeByIdentifier(KEY)).thenThrow(new ItemNotFoundException(KEY, new RepositoryException("provider error")));
        when(source.getNodeByIdentifier(KEY)).thenThrow(new RepositoryException("provider error"));

        assertEquals(0, MfaRecordMaintenance.removeRecords(cleaner, session, Collections.singletonList(KEY), "test"));

        verify(record, never()).remove();
    }

    @Test
    public void removesTheRecordOfALocalUserWhoseNodeIsGone() throws Exception {
        JCRNodeWrapper record = storedRecord("default");
        when(source.getNodeByIdentifier(KEY)).thenThrow(new ItemNotFoundException(KEY));

        assertTrue(cleaner.removeIfUserRemoved(session, KEY));

        verify(record).remove();
        verify(session).save();
    }

    @Test
    public void keepsTheRecordOfAUserNodeThatMoved() throws Exception {
        JCRNodeWrapper record = storedRecord("default");
        when(source.getNodeByIdentifier(KEY)).thenReturn(mock(javax.jcr.Node.class));

        assertFalse(cleaner.removeIfUserRemoved(session, KEY));
        verify(record, never()).remove();
    }

    @Test
    public void keepsTheRecordOfAnExternalUserWhoseNodeIsNotFound() throws Exception {
        JCRNodeWrapper record = storedRecord("ldap.lab");
        when(source.getNodeByIdentifier(KEY)).thenThrow(new ItemNotFoundException(KEY));

        assertFalse(cleaner.removeIfUserRemoved(session, KEY));
        verify(record, never()).remove();
    }

    @Test
    public void ignoresANodeIdentifierThatIsNoKey() throws Exception {
        assertFalse(cleaner.removeIfUserRemoved(session, "cafe/../x"));
        verify(session, never()).nodeExists(anyString());
    }

    @Test
    public void sweepsAtMostTheGivenNumberOfRecordsAndSaysWhereToGoOn() throws Exception {
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.nodeExists(ROOT)).thenReturn(true);
        when(session.getNode(ROOT)).thenReturn(root);
        JCRNodeWrapper gone = record("aa000000-0000-0000-0000-000000000001", "default");
        JCRNodeWrapper kept = record("aa000000-0000-0000-0000-000000000002", "default");
        when(source.getNodeByIdentifier("aa000000-0000-0000-0000-000000000001"))
                .thenThrow(new ItemNotFoundException("gone"));
        when(source.getNodeByIdentifier("aa000000-0000-0000-0000-000000000002"))
                .thenReturn(mock(javax.jcr.Node.class));
        JCRNodeWrapper folderAa = folder(folder(gone, kept));
        when(root.hasNode("aa")).thenReturn(true);
        when(root.getNode("aa")).thenReturn(folderAa);
        when(root.hasNode("ab")).thenReturn(true);

        int next = cleaner.sweep(session, 0xaa, 2);

        assertEquals("the next sweep starts after the folder that reached the limit", 0xab, next);
        verify(gone).remove();
        verify(kept, never()).remove();
        verify(root, never()).getNode("ab");
    }

    @Test
    public void sweepsNothingWithoutATree() throws Exception {
        assertEquals(7, cleaner.sweep(session, 7, 100));
        verify(session, never()).save();
    }

    private JCRNodeWrapper storedRecord(String provider) throws Exception {
        JCRNodeWrapper record = record(KEY, provider);
        String path = MfaRecordTree.recordPath(ROOT, KEY);
        when(session.nodeExists(path)).thenReturn(true);
        when(session.getNode(path)).thenReturn(record);
        return record;
    }

    private static JCRNodeWrapper record(String key, String provider) throws Exception {
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        when(record.getName()).thenReturn(key);
        when(record.isNodeType("upaTest:userRecord")).thenReturn(true);
        JCRPropertyWrapper property = mock(JCRPropertyWrapper.class);
        when(property.getString()).thenReturn(provider);
        when(record.hasProperty("upaTest:userProvider")).thenReturn(true);
        when(record.getProperty("upaTest:userProvider")).thenReturn(property);
        return record;
    }

    private static JCRNodeWrapper folder(JCRNodeWrapper... children) throws Exception {
        JCRNodeWrapper folder = mock(JCRNodeWrapper.class);
        when(folder.getNodes()).thenAnswer(inv -> {
            Iterator<JCRNodeWrapper> it = Arrays.asList(children).iterator();
            JCRNodeIteratorWrapper nodes = mock(JCRNodeIteratorWrapper.class);
            when(nodes.hasNext()).thenAnswer(i -> it.hasNext());
            when(nodes.nextNode()).thenAnswer(i -> it.next());
            return nodes;
        });
        return folder;
    }
}

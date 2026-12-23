package org.jahia.modules.upa.mfa.webauthn;

import org.jahia.services.content.JCRNodeWrapper;
import org.junit.Test;
import org.mockito.InOrder;

import javax.jcr.Node;
import javax.jcr.NodeIterator;
import javax.jcr.Property;
import javax.jcr.PropertyIterator;
import javax.jcr.Value;
import java.util.Arrays;
import java.util.List;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Iterator;

import static org.junit.Assert.assertEquals;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The passkeys of a user node of release 0.4 are copied below the record with their creation date. */
public class WebAuthnUserNodeStateTest {

    private static final long NOW = 1_800_000_000_000L;


    @Test
    public void copiesEachPasskeyWithItsNameItsPropertiesAndItsCreationDate() throws Exception {
        Calendar created = Calendar.getInstance();
        created.setTimeInMillis(1_700_000_000_000L);
        Value nickname = mock(Value.class);
        Property nicknameProperty = property(WebAuthnCredentialStore.PROP_NICKNAME, nickname);
        Node passkey = passkey("c-1", nicknameProperty);
        Property createdProperty = mock(Property.class);
        when(createdProperty.getDate()).thenReturn(created);
        when(passkey.hasProperty("jcr:created")).thenReturn(true);
        when(passkey.getProperty("jcr:created")).thenReturn(createdProperty);
        Node profile = mock(Node.class);
        Node user = userWith(passkey, profile);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        JCRNodeWrapper copy = mock(JCRNodeWrapper.class);
        when(record.addNode("c-1", WebAuthnCredentialStore.NT_CREDENTIAL)).thenReturn(copy);

        WebAuthnUserNodeState.INSTANCE.copy(user, record, NOW);

        verify(copy).setProperty(WebAuthnCredentialStore.PROP_NICKNAME, nickname);
        verify(copy).setProperty(WebAuthnCredentialStore.PROP_CREATED_AT, 1_700_000_000_000L);
        verify(record, never()).addNode(anyString());
    }

    @Test
    public void clearsThePasskeysThenThePropertiesThenTheMixins() throws Exception {
        Node passkey = passkey("c-1");
        Node user = userWith(passkey);
        Property grace = mock(Property.class);
        when(user.hasProperty(WebAuthnCredentialStore.PROP_GRACE_STARTED_AT)).thenReturn(true);
        when(user.getProperty(WebAuthnCredentialStore.PROP_GRACE_STARTED_AT)).thenReturn(grace);
        when(user.isNodeType(WebAuthnCredentialStore.MIXIN_USER_SETTINGS)).thenReturn(true);

        WebAuthnUserNodeState.INSTANCE.clear(user);

        InOrder order = inOrder(passkey, grace, user);
        order.verify(passkey).remove();
        order.verify(grace).remove();
        order.verify(user).removeMixin(WebAuthnCredentialStore.MIXIN_USER_SETTINGS);
        verify(user, never()).removeMixin("upaWebauthn:lockout");
    }

    private static Node passkey(String name, Property... properties) throws Exception {
        Node passkey = mock(Node.class);
        when(passkey.getName()).thenReturn(name);
        when(passkey.isNodeType(WebAuthnCredentialStore.NT_CREDENTIAL)).thenReturn(true);
        Iterator<Property> it = Arrays.asList(properties).iterator();
        PropertyIterator props = mock(PropertyIterator.class);
        when(props.hasNext()).thenAnswer(i -> it.hasNext());
        when(props.nextProperty()).thenAnswer(i -> it.next());
        when(passkey.getProperties("upaWebauthn:*")).thenReturn(props);
        return passkey;
    }

    private static Property property(String name, Value value) throws Exception {
        Property property = mock(Property.class);
        when(property.getName()).thenReturn(name);
        when(property.getValue()).thenReturn(value);
        return property;
    }

    private static Node userWith(Node... children) throws Exception {
        Node user = mock(Node.class);
        when(user.getNodes()).thenAnswer(inv -> {
            Iterator<Node> it = Arrays.asList(children).iterator();
            NodeIterator nodes = mock(NodeIterator.class);
            when(nodes.hasNext()).thenAnswer(i -> it.hasNext());
            when(nodes.nextNode()).thenAnswer(i -> it.next());
            return nodes;
        });
        return user;
    }

    @Test
    public void failsARecordClosedWithNoPasskey() throws Exception {
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);

        WebAuthnUserNodeState.INSTANCE.failClosed(record, org.jahia.modules.upa.mfa.extensions.MfaUserNodeState.Carried.EVERYTHING, 5000L);

        verify(record).setProperty(WebAuthnCredentialStore.PROP_COPY_FAILED, true);
        verify(record, never()).addNode(anyString(), anyString());
    }

    @Test
    public void failsARecordClosedAsRegisteredWhenTheNodeCarriedAPasskeyChildOnly() throws Exception {
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        Node user = userWith(passkey("c-1"));

        WebAuthnUserNodeState.INSTANCE.failClosed(record, WebAuthnUserNodeState.INSTANCE.carried(user), 5000L);

        verify(record).setProperty(WebAuthnCredentialStore.PROP_COPY_FAILED, true);
    }

    @Test
    public void failsARecordClosedAsRegisteredWhenTheNodeCarriedTheSettingsMixin() throws Exception {
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        Node user = userWith();
        when(user.isNodeType(WebAuthnCredentialStore.MIXIN_USER_SETTINGS)).thenReturn(true);

        WebAuthnUserNodeState.INSTANCE.failClosed(record, WebAuthnUserNodeState.INSTANCE.carried(user), 5000L);

        verify(record).setProperty(WebAuthnCredentialStore.PROP_COPY_FAILED, true);
    }

    @Test
    public void keepsALockoutForOneWindowWhenTheNodeCarriedNoPasskey() throws Exception {
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        Node user = userWith();
        when(user.isNodeType("upaWebauthn:lockout")).thenReturn(true);

        WebAuthnUserNodeState.INSTANCE.failClosed(record, WebAuthnUserNodeState.INSTANCE.carried(user), 5000L);

        verify(record, never()).setProperty(org.mockito.ArgumentMatchers.eq(WebAuthnCredentialStore.PROP_COPY_FAILED),
                org.mockito.ArgumentMatchers.anyBoolean());
        verify(record).setProperty(WebAuthnManagementRateLimiter.PROP_FAILED_ATTEMPTS,
                (long) org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase.MAX_FAILURES);
        verify(record).setProperty(WebAuthnManagementRateLimiter.PROP_WINDOW_START, 5000L);
    }

    @Test
    public void refusesToCopyAPasskeyWithABinaryValueWithoutReadingIt() throws Exception {
        Property key = mock(Property.class);
        when(key.getName()).thenReturn("upaWebauthn:publicKey");
        when(key.getType()).thenReturn(javax.jcr.PropertyType.BINARY);
        Node user = userWith(passkey("c-1", key));
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        when(record.addNode(anyString(), anyString())).thenReturn(mock(JCRNodeWrapper.class));

        try {
            WebAuthnUserNodeState.INSTANCE.copy(user, record, NOW);
            org.junit.Assert.fail("a binary value was copied");
        } catch (javax.jcr.ValueFormatException expected) {
            verify(key, never()).getValue();
            verify(key, never()).getBinary();
        }
    }

    @Test
    public void refusesToCopyMorePasskeysThanTheBound() throws Exception {
        Node[] passkeys = new Node[WebAuthnUserNodeState.MAX_PASSKEYS + 1];
        for (int i = 0; i < passkeys.length; i++) {
            passkeys[i] = passkey("c-" + i);
        }
        Node user = userWith(passkeys);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        when(record.addNode(anyString(), anyString())).thenReturn(mock(JCRNodeWrapper.class));

        try {
            WebAuthnUserNodeState.INSTANCE.copy(user, record, NOW);
            org.junit.Assert.fail("passkeys beyond the bound were copied");
        } catch (javax.jcr.ValueFormatException expected) {
            verify(record, never()).addNode(anyString(), anyString());
        }
    }

    @Test
    public void readsNoPasskeyPastTheBoundBeforeItRefusesTheCopy() throws Exception {
        Node passkey = passkey("c-1");
        Node user = mock(Node.class);
        int[] read = {0};
        NodeIterator nodes = mock(NodeIterator.class);
        when(nodes.hasNext()).thenReturn(true);
        when(nodes.nextNode()).thenAnswer(i -> {
            if (++read[0] > WebAuthnUserNodeState.MAX_PASSKEYS + 1) {
                throw new AssertionError("a passkey past the bound was read");
            }
            return passkey;
        });
        when(user.getNodes()).thenReturn(nodes);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);

        try {
            WebAuthnUserNodeState.INSTANCE.copy(user, record, NOW);
            org.junit.Assert.fail("passkeys beyond the bound were copied");
        } catch (javax.jcr.ValueFormatException expected) {
            verify(record, never()).addNode(anyString(), anyString());
        }
    }

    @Test
    public void removesEachPasskeyAsItReadsIt() throws Exception {
        Node first = passkey("c-1");
        Node second = passkey("c-2");
        Node user = mock(Node.class);
        Iterator<Node> it = Arrays.asList(first, second).iterator();
        NodeIterator nodes = mock(NodeIterator.class);
        when(nodes.hasNext()).thenAnswer(i -> it.hasNext());
        when(nodes.nextNode()).thenAnswer(i -> it.next());
        when(user.getNodes()).thenReturn(nodes);

        WebAuthnUserNodeState.INSTANCE.clear(user);

        InOrder order = inOrder(nodes, first, second);
        order.verify(nodes).nextNode();
        order.verify(first).remove();
        order.verify(nodes).nextNode();
        order.verify(second).remove();
    }

    @Test
    public void takesAGraceStartAWindowStartAndAnAttemptCountWithinTheirBounds() throws Exception {
        long max = org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase.MAX_FAILURES;
        Node user = userWith();
        withLong(user, WebAuthnCredentialStore.PROP_GRACE_STARTED_AT, NOW + 400L * 86_400_000L);
        withLong(user, WebAuthnManagementRateLimiter.PROP_WINDOW_START, NOW + 60_000L);
        withLong(user, WebAuthnManagementRateLimiter.PROP_FAILED_ATTEMPTS, 1_000L);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);

        WebAuthnUserNodeState.INSTANCE.copy(user, record, NOW);

        verify(record).setProperty(WebAuthnCredentialStore.PROP_GRACE_STARTED_AT, NOW);
        verify(record).setProperty(WebAuthnManagementRateLimiter.PROP_WINDOW_START, NOW);
        verify(record).setProperty(WebAuthnManagementRateLimiter.PROP_FAILED_ATTEMPTS, max);
    }

    @Test
    public void keepsAGraceStartBeforeTheCopyAndANegativeCountBecomesZero() throws Exception {
        Node user = userWith();
        withLong(user, WebAuthnCredentialStore.PROP_GRACE_STARTED_AT, NOW - 5L);
        withLong(user, WebAuthnManagementRateLimiter.PROP_FAILED_ATTEMPTS, -2L);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);

        WebAuthnUserNodeState.INSTANCE.copy(user, record, NOW);

        verify(record).setProperty(WebAuthnCredentialStore.PROP_GRACE_STARTED_AT, NOW - 5L);
        verify(record).setProperty(WebAuthnManagementRateLimiter.PROP_FAILED_ATTEMPTS, 0L);
    }

    private static void withLong(Node user, String name, long value) throws Exception {
        Property property = mock(Property.class);
        when(property.getName()).thenReturn(name);
        when(property.getLong()).thenReturn(value);
        when(property.getLengths()).thenReturn(new long[]{13});
        when(property.getLength()).thenReturn(13L);
        when(user.hasProperty(name)).thenReturn(true);
        when(user.getProperty(name)).thenReturn(property);
    }

    @Test
    public void removesManyPasskeysInBoundedSavesUntilNoneIsLeft() throws Exception {
        int bound = WebAuthnUserNodeState.PASSKEYS_PER_SAVE;
        List<Node> children = new ArrayList<>();
        for (int i = 0; i < bound * 2 + bound / 2; i++) {
            Node passkey = passkey("c-" + i);
            org.mockito.Mockito.doAnswer(inv -> children.remove(passkey)).when(passkey).remove();
            children.add(passkey);
        }
        Node user = mock(Node.class);
        when(user.getNodes()).thenAnswer(inv -> {
            Iterator<Node> it = new ArrayList<>(children).iterator();
            NodeIterator nodes = mock(NodeIterator.class);
            when(nodes.hasNext()).thenAnswer(i -> it.hasNext());
            when(nodes.nextNode()).thenAnswer(i -> it.next());
            return nodes;
        });
        javax.jcr.Session session = mock(javax.jcr.Session.class);
        int[] pendingAtSave = {0};
        int[] saves = {0};
        int total = children.size();
        org.mockito.Mockito.doAnswer(inv -> {
            saves[0]++;
            pendingAtSave[0] = total - children.size();
            return null;
        }).when(session).save();
        when(user.getSession()).thenReturn(session);

        WebAuthnUserNodeState.INSTANCE.clear(user);

        assertEquals(0, children.size());
        assertEquals("one save per full bound, the caller saves the rest", 2, saves[0]);
        assertEquals(bound * 2, pendingAtSave[0]);
    }

    @Test
    public void leavesTheMixinsOnANodeWhoseRemovalStopsOnTheWay() throws Exception {
        List<Node> children = new ArrayList<>();
        for (int i = 0; i < WebAuthnUserNodeState.PASSKEYS_PER_SAVE + 1; i++) {
            Node passkey = passkey("c-" + i);
            org.mockito.Mockito.doAnswer(inv -> children.remove(passkey)).when(passkey).remove();
            children.add(passkey);
        }
        Node user = mock(Node.class);
        when(user.getNodes()).thenAnswer(inv -> {
            Iterator<Node> it = new ArrayList<>(children).iterator();
            NodeIterator nodes = mock(NodeIterator.class);
            when(nodes.hasNext()).thenAnswer(i -> it.hasNext());
            when(nodes.nextNode()).thenAnswer(i -> it.next());
            return nodes;
        });
        when(user.isNodeType(anyString())).thenReturn(true);
        javax.jcr.Session session = mock(javax.jcr.Session.class);
        org.mockito.Mockito.doThrow(new javax.jcr.RepositoryException("the save stops")).when(session).save();
        when(user.getSession()).thenReturn(session);

        try {
            WebAuthnUserNodeState.INSTANCE.clear(user);
            org.junit.Assert.fail("the stopped save reaches the caller");
        } catch (javax.jcr.RepositoryException e) {
            assertEquals("the save stops", e.getMessage());
        }

        verify(user, never()).removeMixin(anyString());
    }
}

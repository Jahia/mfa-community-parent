package org.jahia.modules.upa.mfa.totp;

import org.jahia.services.content.JCRNodeWrapper;
import org.junit.Test;
import org.mockito.InOrder;

import javax.jcr.Node;
import javax.jcr.Property;
import javax.jcr.Value;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The TOTP state of a user node of release 0.4 is copied into the record with the same names. */
public class TotpUserNodeStateTest {

    private static final long NOW = 1_800_000_000_000L;


    @Test
    public void carriesTheThreeMixinsOfTheUserNode() {
        assertEquals(3, TotpUserNodeState.INSTANCE.mixins().size());
        assertTrue(TotpUserNodeState.INSTANCE.mixins().contains("upaTotp:lockout"));
        assertTrue(TotpUserNodeState.INSTANCE.mixins().contains(TotpUserStore.MIXIN_GRACE_TRACKING));
    }

    @Test
    public void copiesEachPropertyThatTheUserNodeHolds() throws Exception {
        Node user = mock(Node.class);
        Value enrolled = mock(Value.class);
        Value[] codes = {mock(Value.class), mock(Value.class)};
        Property enrolledProperty = mock(Property.class);
        when(enrolledProperty.getValue()).thenReturn(enrolled);
        Property codesProperty = mock(Property.class);
        when(codesProperty.isMultiple()).thenReturn(true);
        when(codesProperty.getValues()).thenReturn(codes);
        when(codesProperty.getLengths()).thenReturn(new long[]{64, 64});
        when(user.hasProperty(TotpUserStore.PROP_ENROLLED)).thenReturn(true);
        when(user.getProperty(TotpUserStore.PROP_ENROLLED)).thenReturn(enrolledProperty);
        when(user.hasProperty(TotpUserStore.PROP_BACKUP_CODES)).thenReturn(true);
        when(user.getProperty(TotpUserStore.PROP_BACKUP_CODES)).thenReturn(codesProperty);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);

        TotpUserNodeState.INSTANCE.copy(user, record, NOW);

        verify(record).setProperty(TotpUserStore.PROP_ENROLLED, enrolled);
        verify(record).setProperty(TotpUserStore.PROP_BACKUP_CODES, codes);
        verify(record, never()).setProperty(TotpUserStore.PROP_ENROLLED_AT, (Value) null);
    }

    @Test
    public void clearsThePropertiesBeforeTheMixins() throws Exception {
        Node user = mock(Node.class);
        Property counts = mock(Property.class);
        when(user.hasProperty(TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS)).thenReturn(true);
        when(user.getProperty(TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS)).thenReturn(counts);
        when(user.isNodeType("upaTotp:lockout")).thenReturn(true);

        TotpUserNodeState.INSTANCE.clear(user);

        InOrder order = inOrder(counts, user);
        order.verify(counts).remove();
        order.verify(user).removeMixin("upaTotp:lockout");
        verify(user, never()).removeMixin(TotpUserStore.MIXIN_USER_SETTINGS);
        verify(user, never()).setProperty(anyString(), any(Value.class));
    }

    @Test
    public void failsARecordClosedAsEnrolledWithNoSecret() throws Exception {
        JCRNodeWrapper record = org.mockito.Mockito.mock(JCRNodeWrapper.class);

        TotpUserNodeState.INSTANCE.failClosed(record, org.jahia.modules.upa.mfa.extensions.MfaUserNodeState.Carried.EVERYTHING, 5000L);

        org.mockito.Mockito.verify(record).setProperty(TotpUserStore.PROP_ENROLLED, true);
        org.mockito.Mockito.verify(record).setProperty(TotpUserStore.PROP_COPY_FAILED, true);
        org.mockito.Mockito.verify(record, org.mockito.Mockito.never()).setProperty(org.mockito.ArgumentMatchers.eq(TotpUserStore.PROP_SECRET), anyString());
    }

    @Test
    public void failsARecordClosedAsEnrolledWhenTheNodeCarriedAnEnrolment() throws Exception {
        JCRNodeWrapper record = org.mockito.Mockito.mock(JCRNodeWrapper.class);
        Node user = nodeWith(TotpUserStore.MIXIN_USER_SETTINGS);

        TotpUserNodeState.INSTANCE.failClosed(record, TotpUserNodeState.INSTANCE.carried(user), 5000L);

        org.mockito.Mockito.verify(record).setProperty(TotpUserStore.PROP_ENROLLED, true);
        org.mockito.Mockito.verify(record).setProperty(TotpUserStore.PROP_COPY_FAILED, true);
    }

    @Test
    public void keepsALockoutForOneWindowAndEndsTheGraceWhenTheNodeCarriedNoEnrolment() throws Exception {
        JCRNodeWrapper record = org.mockito.Mockito.mock(JCRNodeWrapper.class);
        Node user = nodeWith("upaTotp:lockout", TotpUserStore.MIXIN_GRACE_TRACKING);

        TotpUserNodeState.INSTANCE.failClosed(record, TotpUserNodeState.INSTANCE.carried(user), 5000L);

        org.mockito.Mockito.verify(record, never()).setProperty(org.mockito.ArgumentMatchers.eq(TotpUserStore.PROP_ENROLLED),
                org.mockito.ArgumentMatchers.anyBoolean());
        org.mockito.Mockito.verify(record, never()).setProperty(org.mockito.ArgumentMatchers.eq(TotpUserStore.PROP_COPY_FAILED),
                org.mockito.ArgumentMatchers.anyBoolean());
        org.mockito.Mockito.verify(record).setProperty(TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS,
                (long) org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase.MAX_FAILURES);
        org.mockito.Mockito.verify(record).setProperty(TotpManagementRateLimiter.PROP_WINDOW_START, 5000L);
        org.mockito.Mockito.verify(record).setProperty(TotpUserStore.PROP_GRACE_STARTED_AT, TotpUserNodeState.GRACE_ENDED);
    }

    @Test
    public void writesNoLockoutWhenTheNodeCarriedNone() throws Exception {
        JCRNodeWrapper record = org.mockito.Mockito.mock(JCRNodeWrapper.class);
        Node user = nodeWith(TotpUserStore.MIXIN_GRACE_TRACKING);

        TotpUserNodeState.INSTANCE.failClosed(record, TotpUserNodeState.INSTANCE.carried(user), 5000L);

        org.mockito.Mockito.verify(record, never()).setProperty(org.mockito.ArgumentMatchers.eq(TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS),
                org.mockito.ArgumentMatchers.anyLong());
        org.mockito.Mockito.verify(record).setProperty(TotpUserStore.PROP_GRACE_STARTED_AT, TotpUserNodeState.GRACE_ENDED);
    }

    private static Node nodeWith(String... mixins) throws Exception {
        Node user = mock(Node.class);
        for (String mixin : mixins) {
            when(user.isNodeType(mixin)).thenReturn(true);
        }
        return user;
    }

    @Test
    public void refusesToCopyABinaryValueWithoutReadingIt() throws Exception {
        Property secret = mock(Property.class);
        when(secret.getType()).thenReturn(javax.jcr.PropertyType.BINARY);
        Node user = mock(Node.class);
        when(user.hasProperty(TotpUserStore.PROP_SECRET)).thenReturn(true);
        when(user.getProperty(TotpUserStore.PROP_SECRET)).thenReturn(secret);

        assertCopyRefused(user);
        verify(secret, never()).getValue();
        verify(secret, never()).getBinary();
        verify(secret, never()).getString();
    }

    @Test
    public void refusesToCopyAValueLongerThanTheBound() throws Exception {
        Property secret = mock(Property.class);
        when(secret.getType()).thenReturn(javax.jcr.PropertyType.STRING);
        when(secret.getLength()).thenReturn((long) org.jahia.modules.upa.mfa.extensions.MfaUserNodeState.MAX_VALUE_LENGTH + 1);
        Node user = mock(Node.class);
        when(user.hasProperty(TotpUserStore.PROP_SECRET)).thenReturn(true);
        when(user.getProperty(TotpUserStore.PROP_SECRET)).thenReturn(secret);

        assertCopyRefused(user);
        verify(secret, never()).getValue();
    }

    @Test
    public void refusesToCopyMoreValuesThanTheBound() throws Exception {
        Property codes = mock(Property.class);
        when(codes.getType()).thenReturn(javax.jcr.PropertyType.STRING);
        when(codes.isMultiple()).thenReturn(true);
        when(codes.getLengths()).thenReturn(new long[org.jahia.modules.upa.mfa.extensions.MfaUserNodeState.MAX_VALUES + 1]);
        Node user = mock(Node.class);
        when(user.hasProperty(TotpUserStore.PROP_BACKUP_CODES)).thenReturn(true);
        when(user.getProperty(TotpUserStore.PROP_BACKUP_CODES)).thenReturn(codes);

        assertCopyRefused(user);
        verify(codes, never()).getValues();
    }

    private static void assertCopyRefused(Node user) throws Exception {
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        try {
            TotpUserNodeState.INSTANCE.copy(user, record, NOW);
            org.junit.Assert.fail("a value out of bounds was copied");
        } catch (javax.jcr.ValueFormatException expected) {
            verify(record, never()).setProperty(anyString(), any(Value.class));
            verify(record, never()).setProperty(anyString(), any(Value[].class));
        }
    }

    @Test
    public void takesAGraceStartAndAWindowStartAfterTheCopyAtTheTimeOfTheCopy() throws Exception {
        Node user = userWithTimes(TotpUserStore.PROP_GRACE_STARTED_AT, NOW + 400L * 86_400_000L,
                TotpManagementRateLimiter.PROP_WINDOW_START, NOW + 60_000L,
                TotpUserStore.PROP_ENROLLED_AT, NOW + 1L);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);

        TotpUserNodeState.INSTANCE.copy(user, record, NOW);

        verify(record).setProperty(TotpUserStore.PROP_GRACE_STARTED_AT, NOW);
        verify(record).setProperty(TotpManagementRateLimiter.PROP_WINDOW_START, NOW);
        verify(record).setProperty(TotpUserStore.PROP_ENROLLED_AT, NOW);
    }

    @Test
    public void keepsTimesBeforeTheCopyAsTheyAre() throws Exception {
        Node user = userWithTimes(TotpUserStore.PROP_GRACE_STARTED_AT, NOW - 5L,
                TotpManagementRateLimiter.PROP_WINDOW_START, NOW - 6L,
                TotpUserStore.PROP_ENROLLED_AT, NOW - 7L);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);

        TotpUserNodeState.INSTANCE.copy(user, record, NOW);

        verify(record).setProperty(TotpUserStore.PROP_GRACE_STARTED_AT, NOW - 5L);
        verify(record).setProperty(TotpManagementRateLimiter.PROP_WINDOW_START, NOW - 6L);
        verify(record).setProperty(TotpUserStore.PROP_ENROLLED_AT, NOW - 7L);
    }

    @Test
    public void takesAnAttemptCountBetweenZeroAndTheMaximum() throws Exception {
        long max = org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase.MAX_FAILURES;
        JCRNodeWrapper high = mock(JCRNodeWrapper.class);
        JCRNodeWrapper low = mock(JCRNodeWrapper.class);

        TotpUserNodeState.INSTANCE.copy(userWithTimes(TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS, 1_000L), high, NOW);
        TotpUserNodeState.INSTANCE.copy(userWithTimes(TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS, -3L), low, NOW);

        verify(high).setProperty(TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS, max);
        verify(low).setProperty(TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS, 0L);
    }

    /** A user node with one long property per pair of {@code nameAndValue}. */
    private static Node userWithTimes(Object... nameAndValue) throws Exception {
        Node user = mock(Node.class);
        for (int i = 0; i < nameAndValue.length; i += 2) {
            String name = (String) nameAndValue[i];
            Property property = mock(Property.class);
            when(property.getName()).thenReturn(name);
            when(property.getLong()).thenReturn((Long) nameAndValue[i + 1]);
            when(property.getLengths()).thenReturn(new long[]{13});
            when(property.getLength()).thenReturn(13L);
            when(user.hasProperty(name)).thenReturn(true);
            when(user.getProperty(name)).thenReturn(property);
        }
        return user;
    }
}

package org.jahia.modules.upa.mfa.totp;

import org.jahia.modules.upa.mfa.extensions.MfaRecordTree;
import org.jahia.services.usermanager.JahiaUserManagerService;

/** The names and node types of the record tree of the factor: {@code /settings/mfaTotpUsers}. */
public final class TotpRecords {

    public static final String ROOT_NAME = "mfaTotpUsers";
    public static final String NT_ROOT = "upaTotp:recordRoot";
    public static final String NT_FOLDER = "upaTotp:recordFolder";
    public static final String NT_RECORD = "upaTotp:userRecord";
    public static final String PROP_USER_NAME = "upaTotp:userName";
    public static final String PROP_USER_PROVIDER = "upaTotp:userProvider";
    public static final String PROP_COPIED_AT = "upaTotp:copiedAt";
    public static final String PROP_USER_NODES_CLEARED_AT = "upaTotp:userNodesClearedAt";

    public static final MfaRecordTree.Spec SPEC = new MfaRecordTree.Spec(ROOT_NAME, NT_ROOT, NT_FOLDER, NT_RECORD,
            PROP_USER_NAME, PROP_USER_PROVIDER, PROP_COPIED_AT, PROP_USER_NODES_CLEARED_AT);

    /** The record tree, with the copy of the state that release 0.4 keeps on user nodes. */
    public static MfaRecordTree tree(JahiaUserManagerService users) {
        return new MfaRecordTree(SPEC, users, TotpUserNodeState.INSTANCE);
    }

    private TotpRecords() {
    }
}

package org.jahia.modules.upa.mfa.webauthn;

import org.jahia.modules.upa.mfa.extensions.MfaRecordTree;
import org.jahia.services.usermanager.JahiaUserManagerService;

/** The names and node types of the record tree of the factor: {@code /settings/mfaWebauthnUsers}. */
public final class WebAuthnRecords {

    public static final String ROOT_NAME = "mfaWebauthnUsers";
    public static final String NT_ROOT = "upaWebauthn:recordRoot";
    public static final String NT_FOLDER = "upaWebauthn:recordFolder";
    public static final String NT_RECORD = "upaWebauthn:userRecord";
    public static final String PROP_USER_NAME = "upaWebauthn:userName";
    public static final String PROP_USER_PROVIDER = "upaWebauthn:userProvider";
    public static final String PROP_COPIED_AT = "upaWebauthn:copiedAt";
    public static final String PROP_USER_NODES_CLEARED_AT = "upaWebauthn:userNodesClearedAt";

    public static final MfaRecordTree.Spec SPEC = new MfaRecordTree.Spec(ROOT_NAME, NT_ROOT, NT_FOLDER, NT_RECORD,
            PROP_USER_NAME, PROP_USER_PROVIDER, PROP_COPIED_AT, PROP_USER_NODES_CLEARED_AT);

    /** The record tree, with the copy of the state that release 0.4 keeps on user nodes. */
    public static MfaRecordTree tree(JahiaUserManagerService users) {
        return new MfaRecordTree(SPEC, users, WebAuthnUserNodeState.INSTANCE);
    }

    private WebAuthnRecords() {
    }
}

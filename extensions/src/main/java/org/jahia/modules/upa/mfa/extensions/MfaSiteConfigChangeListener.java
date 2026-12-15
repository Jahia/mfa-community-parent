package org.jahia.modules.upa.mfa.extensions;

/**
 * Notified whenever the per-site MFA configuration changes (a {@code .cfg} is delivered, replayed,
 * removed, or saved through {@link MfaSiteConfigService}). It lets a consumer that caches a
 * configuration-derived answer drop that cache promptly instead of serving a stale one. It is an
 * extension point: no component of this repository implements it.
 * <p>
 * <b>OSGi wiring:</b> a listener may itself {@code @Reference} {@link MfaSiteConfigService}, so the
 * reverse edge — the config service calling listeners — MUST be an <em>optional/dynamic</em>
 * reference to avoid an activation cycle. The config service therefore binds listeners dynamically
 * and no-ops when none is present; it never depends on a listener to activate.
 */
public interface MfaSiteConfigChangeListener {

    /**
     * Called after the per-site configuration has changed. Implementations must be cheap and
     * non-blocking (it runs on the config-write path): drop a cached snapshot, do not perform I/O.
     */
    void onSiteConfigChanged();
}
